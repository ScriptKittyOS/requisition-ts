// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// src/gate.ts: the SDK flow against the fake (requisition-aws tests/test_client_store_gate.py,
// test_cosign.py, test_newer_routes.py).
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client, RequisitionError, RequisitionRefused } from "../src/client.ts";
import { Gate, RecordInvalid, StaleExecute, type Sanction } from "../src/gate.ts";
import { Store } from "../src/store.ts";
import { KeyRegistry } from "../src/keys.ts";
import { ArgsSchema, IntakeRefusal } from "../src/canonical.ts";
import { FakeRequisition, type FakeOptions } from "./support/fake-requisition.ts";
import { ACT_TYPE, Clock, SEED_SCHEMA, argumentsObject, refundArgs } from "./support/clock.ts";

let dir: string;
let clock: Clock;
let fake: FakeRequisition;
let client: Client;
let gate: Gate;
const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());

async function setup(o: FakeOptions = {}, g: { requirePq?: boolean; keys?: boolean } = {}) {
  dir = mkdtempSync(join(tmpdir(), "requisition-ts-gate-"));
  clock = new Clock();
  fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null }, now: clock.now, ...o });
  await fake.start();
  client = new Client({ baseUrl: fake.baseUrl, credential: fake.credential, principal: fake.principal, timeoutMs: 5000 });
  const keys = g.keys === false ? null : KeyRegistry.fromBytes(fake.keyFileBytes(), { acceptSigners: null });
  gate = new Gate(client, new Store(join(dir, "store.db"), clock.fn), { approvalBaseUrl: "http://127.0.0.1:4000", keys, clock: clock.fn, requirePq: g.requirePq ?? false });
}
beforeEach(async () => setup());
afterEach(async () => {
  await fake.stop();
  rmSync(dir, { recursive: true, force: true });
});

async function sanctioned(): Promise<Sanction> {
  const s = await gate.propose(ACT_TYPE, args);
  fake.approve(s.requestId);
  return gate.awaitDecision(s, args, { deadlineMs: 2000, pollMs: 5 });
}

test("propose is deduplicated on act_hash: a second propose finds the open request", async () => {
  const a = await gate.propose(ACT_TYPE, args);
  const b = await gate.propose(ACT_TYPE, args);
  assert.equal(a.requestId, b.requestId);
  assert.equal(a.filedNow, true);
  assert.equal(b.filedNow, false);
  assert.equal(fake.calls.filter((c) => c.method === "POST" && c.path === "/v1/sanction-requests").length, 1);
  assert.equal(a.status, "pending");
  assert.equal(a.approvalUrl, "http://127.0.0.1:4000/approvals");
});

test("awaitDecision polls until sanctioned and checks the statement binds what was proposed", async () => {
  const s = await gate.propose(ACT_TYPE, args);
  fake.autoApproveAfter = 3;
  const done = await gate.awaitDecision(s, args, { deadlineMs: 2000, pollMs: 5 });
  assert.equal(done.status, "sanctioned");
  assert.match(done.statementId!, /^[0-9a-f]{64}$/);
  assert.equal(done.approvalUrl, `http://127.0.0.1:4000/approvals/${done.approvalId}`);
});

test("awaitDecision answers pending at its deadline, never sanctioned", async () => {
  const s = await gate.propose(ACT_TYPE, args);
  const still = await gate.awaitDecision(s, args, { deadlineMs: 60, pollMs: 10 });
  assert.equal(still.status, "pending");
});

test("a refused request is answered refused and leaves dedupe", async () => {
  const s = await gate.propose(ACT_TYPE, args);
  fake.refuse(s.requestId);
  const r = await gate.awaitDecision(s, args, { deadlineMs: 500, pollMs: 5 });
  assert.equal(r.status, "refused");
  assert.equal(r.refusedCode, "approval_expired_at_execution");
  assert.notEqual((await gate.propose(ACT_TYPE, args)).requestId, s.requestId);
});

test("a stored request the server no longer knows is filed anew", async () => {
  const s = await gate.propose(ACT_TYPE, args);
  fake.requests.delete(s.requestId);
  const again = await gate.propose(ACT_TYPE, args);
  assert.notEqual(again.requestId, s.requestId);
});

test("intake refusal sends nothing", async () => {
  await assert.rejects(gate.propose(ACT_TYPE, { ...args, args: refundArgs({ account: "sk-live-123" }) }, { schema: new ArgsSchema(SEED_SCHEMA) }),
    (e: any) => e instanceof IntakeRefusal && e.code === "display_value_redactable");
  await assert.rejects(gate.propose(ACT_TYPE, { ...args, extra: 1 }, { schema: new ArgsSchema(SEED_SCHEMA) }), IntakeRefusal);
  assert.equal(fake.calls.length, 0);
});

test("execute: an allow, runnable before exec_not_after; then the statement is spent and dedupe is closed", async () => {
  const s = await sanctioned();
  const d = await gate.execute(s, args, "key-1");
  assert.equal(d.allowed, true);
  assert.equal(d.signatureChecked, true);
  assert.equal(gate.runnable(d), true);
  clock.advance(61);
  assert.equal(gate.runnable(d), false, "not after exec_not_after");
  const deny = await gate.execute(s, args, "key-2");
  assert.equal(deny.verdict, "deny");
  assert.equal(deny.code, "statement_spent");
  assert.equal(gate.store.openProposal(s.actHash), null);
});

test("an exact retry replays the stored body verbatim (same nonce, same not_after) and answers the stored allow", async () => {
  const s = await sanctioned();
  const d1 = await gate.execute(s, args, "key-1");
  clock.advance(5);
  const d2 = await gate.replayStored("key-1", args);
  assert.equal(d2!.replayed, true);
  assert.equal(d2!.decision.receipt_hash, d1.decision.receipt_hash);
  const bodies = fake.calls.filter((c) => c.path === "/v1/execute").map((c) => c.body.toString());
  assert.equal(bodies[0], bodies[1]);
  assert.equal(await gate.replayStored("never-stored", args), null);
});

test("a stored not_after in the past fails closed (StaleExecute), nothing sent", async () => {
  const s = await sanctioned();
  await gate.execute(s, args, "key-1");
  clock.advance(121);
  const before = fake.calls.length;
  await assert.rejects(gate.replayStored("key-1", args), StaleExecute);
  assert.equal(fake.calls.length, before);
});

test("a tampered decision (verdict flipped, other nonce, or bad signature) is RecordInvalid", async () => {
  const s = await sanctioned();
  fake.responseTamper = (a) => ({ ...a, verdict: a.verdict === "allow" ? "deny" : "allow" });
  await assert.rejects(gate.execute(s, args, "key-1"), RecordInvalid);
  fake.responseTamper = null;
  fake.corruptSignatures = true;
  await assert.rejects(gate.execute(s, args, "key-2"), RecordInvalid);
});

test("a statement for other arguments is RecordInvalid", async () => {
  const s = await gate.propose(ACT_TYPE, args);
  fake.approve(s.requestId);
  const other = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs({ amount_minor: 9999 }));
  await assert.rejects(gate.read({ ...s }, other), RecordInvalid);
});

test("a key file that does not hold the signing key refuses the statement", async () => {
  const s = await gate.propose(ACT_TYPE, args);
  const otherFake = new FakeRequisition();
  const g2 = new Gate(client, gate.store, { approvalBaseUrl: "http://x", keys: KeyRegistry.fromBytes(otherFake.keyFileBytes(), { acceptSigners: null }), clock: clock.fn });
  fake.approve(s.requestId);
  await assert.rejects(g2.read(s, args), RecordInvalid);
});

test("requirePq without a key file is a construction error", async () => {
  assert.throws(() => new Gate(client, gate.store, { approvalBaseUrl: "http://x", keys: null, requirePq: true }), /key file/);
});

test("require-PQ: an Ed25519-only allow is refused; a co-signed allow passes with pqChecked", async () => {
  await fake.stop(); rmSync(dir, { recursive: true, force: true });
  await setup({}, { requirePq: true });
  const s = await gate.propose(ACT_TYPE, args);
  fake.approve(s.requestId);
  await assert.rejects(gate.awaitDecision(s, args, { deadlineMs: 500, pollMs: 5 }), RecordInvalid);
  await fake.stop(); rmSync(dir, { recursive: true, force: true });
  await setup({ cosign: "signed" }, { requirePq: true });
  const d = await gate.execute(await sanctioned(), args, "key-1");
  assert.equal(d.pqChecked, true);
});

test("a stripped or retargeted co-signature is RecordInvalid", async () => {
  await fake.stop(); rmSync(dir, { recursive: true, force: true });
  await setup({ cosign: "signed" });
  const s = await sanctioned();
  fake.cosignTamper = (c) => ({ ...c, signed_payload: c.signed_payload + " " });
  await assert.rejects(gate.execute(s, args, "key-1"), RecordInvalid);
  fake.cosignTamper = null;
  fake.responseTamper = (a) => { const { cosignature: _drop, ...rest } = a; return rest; };
  await assert.rejects(gate.execute(s, args, "key-2"), RecordInvalid);
});

test("with adoptOpenRequests, a lost local store adopts the pending request through the act_hash lookup instead of filing again", async () => {
  await fake.stop(); rmSync(dir, { recursive: true, force: true });
  await setup({ newerRoutes: true });
  await client.findByActHash("0".repeat(96)); // learn the feature
  const s = await gate.propose(ACT_TYPE, args);
  const fresh = new Gate(client, new Store(join(dir, "fresh.db"), clock.fn), { approvalBaseUrl: "http://x", keys: gate.keys, clock: clock.fn,
    adoptOpenRequests: true, warn: () => {} });
  const again = await fresh.propose(ACT_TYPE, args);
  assert.equal(again.requestId, s.requestId);
  assert.equal(again.filedNow, false);
});

test("the outcome is reported after the act; never throws; unsupported when the route is absent", async () => {
  const d0 = await gate.execute(await sanctioned(), args, "key-1");
  assert.equal(await gate.reportOutcome(d0, true, "refund sent"), "unsupported");
  await fake.stop(); rmSync(dir, { recursive: true, force: true });
  await setup({ newerRoutes: true, cosign: "signed" });
  const d = await gate.execute(await sanctioned(), args, "key-1");
  assert.equal(await gate.reportOutcome(d, true, "refund sent"), "recorded");
  assert.equal(gate.outcomeRecords.length, 1);
  fake.down = true;
  assert.match(await gate.reportOutcome(d, true, "refund sent"), /^not recorded: /);
});

test("the outcome record's co-signature is read by the one rule: inside the record, beside it, none, or two (not recorded)", async () => {
  await fake.stop(); rmSync(dir, { recursive: true, force: true });
  await setup({ newerRoutes: true, cosign: "signed" });
  const d = await gate.execute(await sanctioned(), args, "key-1");
  const real = client.reportOutcome.bind(client);
  const first = await real(d.statementId, d.decision.receipt_hash, "succeeded", "0".repeat(64));
  const { record, cosignature: cos } = JSON.parse(JSON.stringify(first));
  assert.ok(cos && typeof cos.signature === "string");
  const forged = { ...cos, signature: Buffer.alloc(4627, 1).toString("base64") };
  const answered = async (answer: unknown) => {
    (client as any).reportOutcome = async () => answer;
    try { return await gate.reportOutcome(d, true, "refund sent"); } finally { (client as any).reportOutcome = real; }
  };
  const kept = () => JSON.parse(JSON.stringify(gate.outcomeRecords.at(-1)!.cosignature));
  assert.equal(await answered({ record: { ...record, cosignature: cos } }), "recorded");
  assert.deepEqual(kept(), cos);
  assert.equal(await answered({ record: { ...record, cosignature: cos }, cosignature: { ...cos } }), "recorded");
  assert.deepEqual(kept(), cos);
  assert.equal(await answered({ record, cosignature: false }), "recorded");
  assert.equal(gate.outcomeRecords.at(-1)!.cosignature, null);
  const before = gate.outcomeRecords.length;
  assert.equal(await answered({ record: { ...record, cosignature: forged }, cosignature: cos }),
    "not recorded: the answer carries two co-signatures for the outcome record");
  assert.equal(gate.outcomeRecords.length, before);
});

test("claim: the first claim of an allow is admitted and persisted; a second claim is refused approval_already_used (the position memory checks the approval first)", async () => {
  const s = await sanctioned();
  const d = await gate.execute(s, args, "key-1");
  gate.claim(d, s, { tool: "payments_refund_send" });
  assert.ok(gate.store.get("ran", d.statementId));
  assert.throws(() => gate.claim(d, s, { tool: "payments_refund_send" }), (e: any) => e instanceof RequisitionError && (e as any).code === "approval_already_used");
});

test("an unsigned refusal is RequisitionRefused with the server's code", async () => {
  fake.actTypes = {};
  await assert.rejects(gate.propose(ACT_TYPE, args), (e: any) => e instanceof RequisitionRefused && e.code === "act_type_unknown");
});
