// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// One approval, one effect, across instances. Requisition answers an exact retry of an execute with the same signed
// decision bytes and the same `release_id`; only the unsigned member `replayed` changes from false to true
// (Requisition states the rule for a gate: pass a call through only on `replayed: false`). The rule here:
// an allow is acted on only when the answer says `replayed` is exactly the boolean false, or this instance's own
// store already holds the release for that `release_id` (it received the first answer and has not yet acted). A
// missing, null or non-boolean `replayed`, or a missing `release_id`, is a refusal, never a forward.
// Two instances of one deployment are two proxies with the same proxy_id and separate store files.
// Since 0.2.1 a proxy keeps its proposals per caller and never adopts a request through Requisition's act-hash lookup
// (the lookup answers every request of the principal and cannot tell callers apart), so a second instance's PROXY no
// longer finds the first instance's request: it asks for its own (tested below). The one path left on which two
// stores hold one approval is the SDK used without a caller, which still adopts through the lookup; the second
// instance takes that path here (`viaLookup`, its Gate built with adoptOpenRequests: true, which is off by default and
// which a proxy refuses), so the release rule is still what decides.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { actHash } from "../src/canonical.ts";
import { Client } from "../src/client.ts";
import { Gate, argumentsObject } from "../src/gate.ts";
import { Store, StoreError, idempotencyKey } from "../src/store.ts";
import { KeyRegistry } from "../src/keys.ts";
import { ToolRegistry } from "../src/registry.ts";
import { McpProxy } from "../src/mcp/proxy.ts";
import { FakeRequisition } from "./support/fake-requisition.ts";
import { FakeUpstream } from "./support/fake-upstream.ts";
import { harness, call, inProcess, type Harness } from "./support/proxy-harness.ts";
import { ACT_TYPE, SEED_SCHEMA, TOOL, refundArgs } from "./support/clock.ts";
import { ROOT } from "./support/vectors.ts";

const ARGS = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());
type Instance = { proxy: McpProxy; gate: Gate; sdk: Gate; store: Store; done: () => void };

/** Another instance of the harness's deployment: the same proxy_id, Requisition, upstream and clock; its OWN store
 * (or, with `storeFile`, a new process's Store, Gate and proxy on a store file that already exists: a restart). */
function instance(h: Harness, storeFile?: string): Instance {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-instance-"));
  const client = new Client({ baseUrl: h.fake.baseUrl, credential: h.fake.credential, principal: h.fake.principal, timeoutMs: 5000 });
  const store = new Store(storeFile ?? join(dir, "store.db"), h.clock.fn, { busyTimeoutMs: 5000 });
  const gate = new Gate(client, store, { approvalBaseUrl: "http://127.0.0.1:4000", keys: KeyRegistry.fromBytes(h.fake.keyFileBytes(), { acceptSigners: null }), clock: h.clock.fn, requirePq: false });
  const registry = new ToolRegistry();
  registry.register(TOOL, ACT_TYPE, SEED_SCHEMA);
  const proxy = new McpProxy({ gate, registry, upstream: inProcess(h.up), proxyId: "proxy-1", agentName: "refund-agent", session: "s-1", upstreamTimeoutMs: 2000 });
  // the SDK without a caller, on the same store, told to adopt open requests through the act-hash lookup (a proxy refuses such a Gate)
  const sdk = new Gate(client, store, { approvalBaseUrl: "http://127.0.0.1:4000", keys: KeyRegistry.fromBytes(h.fake.keyFileBytes(), { acceptSigners: null }), clock: h.clock.fn, requirePq: false,
    adoptOpenRequests: true, warn: () => {} });
  return { proxy, gate, sdk, store, done: () => { store.close(); rmSync(dir, { recursive: true, force: true }); } };
}

const result = (reply: { body: any }) => reply.body.result;
const text = (reply: { body: any }) => result(reply).content[0].text as string;
const code = (reply: { body: any }) => result(reply)._meta?.requisition?.code;
/** The proxy's idempotency key (and so the execute nonce) for JSON-RPC id `rpcId` of caller-a on proxy-1. */
const keyOf = (rpcId: number) => idempotencyKey("requisition-ts/mcp-proxy", "proxy-1", "caller-a", rpcId, actHash(ACT_TYPE, ARGS));
const approveAll = (h: Harness) => { for (const id of h.fake.requests.keys()) h.fake.approve(id); };
const schemaOf = (p: McpProxy) => p.o.registry.get(TOOL)!.schema;

/** The options the proxy proposes with, for a test that drives the proxy's own flow through the Gate. */
const asProxy = (p: McpProxy) => ({ schema: schemaOf(p), caller: p.proposalCaller("caller-a"), tool: TOOL });

/** Instance `inst` reaching the deployment's request the only way that remains (see the header): the SDK without a
 * caller, which adopts an open request of the principal through the act-hash lookup. It does with the answer what the
 * proxy does: an allow that is released and runnable is claimed and forwarded once to the same upstream. The answer has
 * the proxy's shape (isError, the text, _meta.requisition.code). */
async function viaLookup(inst: Instance, h: Harness, rpcId: number): Promise<{ body: any }> {
  const reply = (isError: boolean, said: string, meta: Record<string, unknown> = {}) =>
    ({ body: { result: { isError, content: [{ type: "text", text: said }], _meta: { requisition: meta } } } });
  try {
    let decision = await inst.gate.replayStored(keyOf(rpcId), ARGS);
    if (decision === null) {
      const s = await inst.sdk.propose(ACT_TYPE, ARGS, { schema: schemaOf(inst.proxy) });
      if (s.status !== "sanctioned") return reply(true, `awaiting approval ${s.requestId}; the tool did not run`, { status: s.status, request_id: s.requestId });
      decision = await inst.gate.execute(s, ARGS, keyOf(rpcId));
    }
    if (!decision.allowed || !inst.gate.runnable(decision)) return reply(true, `not runnable (${decision.code}); the tool did not run`, { code: decision.code });
    inst.gate.claim(decision, null, { tool: TOOL, key: keyOf(rpcId), form: "sdk" });
    const out = h.up.handle({ jsonrpc: "2.0", id: "sdk", method: "tools/call", params: { name: TOOL, arguments: refundArgs() } });
    return reply(false, JSON.stringify(out));
  } catch (error: any) {
    return reply(true, `${error?.message}; the tool did not run`, { code: error?.code });
  }
}

/** Exactly one of the answers is the tool's result; every other one is an error that names the replayed release. */
function assertOneForward(h: Harness, answers: Array<{ body: any }>): void {
  assert.equal(h.up.executions.length, 1, `upstream executions for ONE approval: ${h.up.executions.length}`);
  assert.equal(h.fake.spent.size, 1);
  const ran = answers.filter((a) => result(a).isError !== true);
  const refused = answers.filter((a) => result(a).isError === true);
  assert.equal(ran.length, 1, answers.map(text).join(" | "));
  for (const a of refused) {
    assert.equal(code(a), "release_replayed", text(a));
    assert.match(text(a), /replayed/);
    assert.match(text(a), /the tool did not run/);
  }
}

/** Every release this store holds (in whichever place the store keeps them). */
const releases = (store: Store): unknown[] => [...(store as any).entries("releases").map(([, v]: [string, unknown]) => v),
  ...store.entries("executes").map(([, v]) => v.release).filter((r) => r !== undefined)];
/** Nothing of an answer was written: no release anywhere, and the stored execute holds no answer. */
function assertNothingWritten(store: Store): void {
  assert.deepEqual(releases(store), [], "no release is written");
  for (const [, v] of store.entries("executes")) assert.equal(v.response, null, "no answer is stored");
}
/** The store file's bytes on disk (the database and its write-ahead log). */
const storeBytes = (h: Harness): number => ["store.db", "store.db-wal"].map((f) => join(h.dir, f))
  .reduce((n, f) => n + (existsSync(f) ? statSync(f).size : 0), 0);
const LIMIT = 1024 * 1024;
/** A forged first answer: the signed payload changed by `edit`, its receipt hash recomputed (its signature no longer verifies). */
function forge(a: Record<string, any>, edit: (payload: string) => string, extra: Record<string, unknown> = {}): Record<string, any> {
  const payload = edit(a.decision.signed_payload as string);
  assert.notEqual(payload, a.decision.signed_payload);
  const hash = createHash("sha256").update(payload, "utf8").digest("hex");
  return { ...a, replayed: false, receipt_hash: hash, decision: { ...a.decision, signed_payload: payload, receipt_hash: hash }, ...extra };
}

// --- the finding: two instances, separate stores, one approval ------------------------------------------------------

test("two instances, separate stores, cold (the second first sees the call after approval): the tool runs ONCE; the other answer is a refusal", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  const two = instance(h);
  try {
    assert.match(text(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)), /awaiting approval/);
    approveAll(h);
    // the window: instance 2 reads "sanctioned, unspent" (through the act-hash lookup) before instance 1 executes
    const seen = await two.sdk.propose(ACT_TYPE, ARGS, { schema: schemaOf(two.proxy) });
    assert.equal(seen.status, "sanctioned");
    const answers = [await h.proxy.handleMessage(call(7, refundArgs()), h.ctx), await viaLookup(two, h, 7)];
    assert.equal(h.fake.requests.size, 1, "one request, one approval");
    assertOneForward(h, answers);
    assert.equal(result(answers[0]).isError, false, "the instance that got the first answer runs the tool");
  } finally { two.done(); await h.done(); }
});

test("two instances, separate stores, both PROXIES: the second never finds the first one's request (no act-hash lookup for a caller); it asks for its own", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  const two = instance(h);
  try {
    const first = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.match(text(first), /awaiting approval/);
    h.fake.approve(result(first)._meta.requisition.request_id); // only the request instance 1 filed is approved
    const other = await two.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.match(text(other), /awaiting approval/);
    assert.notEqual(result(other)._meta.requisition.request_id, result(first)._meta.requisition.request_id);
    assert.equal(h.fake.requests.size, 2);
    const ran = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(ran).isError, false, text(ran));
    const still = await two.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.match(text(still), /awaiting approval/);
    assert.equal(h.up.executions.length, 1);
  } finally { two.done(); await h.done(); }
});

test("two instances, separate stores, warm (both saw the call before approval): the tool runs ONCE", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  const two = instance(h);
  try {
    assert.match(text(await h.proxy.handleMessage(call(7, refundArgs()), h.ctx)), /awaiting approval/);
    assert.match(text(await viaLookup(two, h, 7)), /awaiting approval/);
    assert.equal(h.fake.requests.size, 1, "one request, one approval");
    approveAll(h);
    const answers = [await viaLookup(two, h, 7), await h.proxy.handleMessage(call(7, refundArgs()), h.ctx)];
    assertOneForward(h, answers);
    assert.equal(result(answers[0]).isError, false, "the instance that got the first answer runs the tool");
  } finally { two.done(); await h.done(); }
});

test("two instances, separate stores, the same approved call delivered to both at once: the tool runs ONCE", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  const two = instance(h);
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    await viaLookup(two, h, 7);
    approveAll(h);
    const answers = await Promise.all([h.proxy.handleMessage(call(7, refundArgs()), h.ctx), viaLookup(two, h, 7)]);
    assertOneForward(h, answers);
  } finally { two.done(); await h.done(); }
});

test("an instance that received the allow and died before forwarding: another instance's retry is refused, and a new call needs a new approval", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  const two = instance(h);
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    await viaLookup(two, h, 7); // instance 2 knows the pending request too
    assert.equal(h.fake.requests.size, 1);
    approveAll(h);
    const sanction = await h.gate.propose(ACT_TYPE, ARGS, asProxy(h.proxy));
    const first = await h.gate.execute(sanction, ARGS, keyOf(7)); // instance 1 holds the allow, and stops here
    assert.equal(first.allowed, true);
    const retry = await viaLookup(two, h, 7);
    assert.equal(result(retry).isError, true);
    assert.equal(code(retry), "release_replayed", text(retry));
    assert.equal(h.up.executions.length, 0);
    const again = await viaLookup(two, h, 7); // the same call again: still refused
    assert.equal(result(again).isError, true);
    assert.equal(h.up.executions.length, 0);
    const fresh = await viaLookup(two, h, 8); // a new call files a new request
    assert.match(text(fresh), /awaiting approval/);
    assert.equal(h.fake.requests.size, 2);
    assert.equal(h.up.executions.length, 0);
  } finally { two.done(); await h.done(); }
});

test("the first answer is lost on the way (Requisition made the claim, the answer never arrived): the retry is refused, the tool never runs", async () => {
  // Stated consequence, not a control: this store cannot tell its own lost first answer from an answer another
  // instance received, so it refuses (fail closed) and the call needs a new approval.
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    h.fake.loseAnswerOnce.add("/v1/execute");
    const lost = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.match(text(lost), /Requisition unavailable; the tool did not run/);
    assert.equal(h.fake.spent.size, 1, "Requisition did decide: the statement is spent");
    const retry = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(retry).isError, true);
    assert.equal(code(retry), "release_replayed", text(retry));
    assert.equal(h.up.executions.length, 0);
    assert.match(text(await h.proxy.handleMessage(call(8, refundArgs()), h.ctx)), /awaiting approval/); // a new call, a new request
    assert.equal(h.fake.requests.size, 2);
  } finally { await h.done(); }
});

test("two instances, separate stores, the second gets the call in a later second: the tool runs ONCE (Requisition refuses the changed body)", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  const two = instance(h);
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    await viaLookup(two, h, 7);
    approveAll(h);
    const first = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(first).isError, false, text(first));
    h.clock.advance(2); // the second instance builds its execute body two seconds later: another not_after, the same nonce
    const second = await viaLookup(two, h, 7);
    assert.equal(result(second).isError, true, text(second));
    assert.match(text(second), /nonce_reused_with_different_body/);
    assert.match(text(second), /the tool did not run/);
    assert.equal(h.up.executions.length, 1);
    assert.equal(h.fake.spent.size, 1);
  } finally { two.done(); await h.done(); }
});

// --- a failure here, after the first answer arrived, does not use up the approval ------------------------------------

const isDecision = (record: any) => typeof record?.signed_payload === "string" && record.signed_payload.includes('"requisition.lab.decision.v0"');
/** One failure of a local step, on the first answer of the execute; the retry of the same call then runs the tool once. */
const TRANSIENT: Array<[string, (h: Harness) => void]> = [
  ["the store write of the answer fails once", (h) => {
    const store = h.store as any;
    const original = store.recordResponse.bind(store);
    let failed = false;
    store.recordResponse = (...a: unknown[]) => { if (!failed) { failed = true; throw new StoreError("store busy (injected)"); } return original(...a); };
  }],
  ["the key file cannot be read once (the decision's signature is not checked)", (h) => {
    const keys = h.gate.keys as any;
    const original = keys.check.bind(keys);
    let failed = false;
    keys.check = (e: unknown) => { if (!failed && isDecision(e)) { failed = true; return "key file unreadable (injected)"; } return original(e); };
  }],
  ["the position memory write of the decision fails once", (h) => {
    const store = h.store as any;
    const original = store.admit.bind(store);
    let failed = false;
    store.admit = (record: unknown, o?: unknown) => { if (!failed && isDecision(record)) { failed = true; throw new StoreError("store busy (injected)"); } return original(record, o); };
  }],
  ["closing the proposal fails once", (h) => {
    const store = h.store as any;
    const original = store.closeProposal.bind(store);
    let failed = false;
    store.closeProposal = (...a: unknown[]) => { if (!failed) { failed = true; throw new StoreError("store busy (injected)"); } return original(...a); };
  }],
];

for (const [name, inject] of TRANSIENT) {
  test(`the first answer arrived, then ${name}: the call fails closed, and its retry runs the tool exactly once`, async () => {
    const h = await harness({ fake: { newerRoutes: true } });
    const two = instance(h);
    try {
      await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
      await viaLookup(two, h, 7);
      approveAll(h);
      inject(h);
      const failed = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
      assert.equal(result(failed).isError, true, text(failed));
      assert.match(text(failed), /the tool did not run/);
      assert.equal(h.up.executions.length, 0);
      assert.equal(h.fake.spent.size, 1, "Requisition did decide");
      const retry = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
      assert.equal(result(retry).isError, false, text(retry));
      assert.equal(h.up.executions.length, 1);
      const other = await viaLookup(two, h, 7); // the other instance still never runs it
      assert.equal(result(other).isError, true);
      assert.equal(code(other), "release_replayed", text(other));
      await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
      assert.equal(h.up.executions.length, 1, "never a second run");
    } finally { two.done(); await h.done(); }
  });
}

test("the first answer arrived, then the key file cannot be read once and the process stops: started again on the same store, the retry runs the tool exactly once", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  const two = instance(h);
  let again: Instance | null = null;
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    await viaLookup(two, h, 7);
    approveAll(h);
    TRANSIENT[1][1](h);
    const failed = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(failed).isError, true, text(failed));
    assert.match(text(failed), /the tool did not run/);
    assert.equal(h.up.executions.length, 0);
    h.store.close(); // the process stops
    again = instance(h, join(h.dir, "store.db")); // a new Store, Gate and proxy (and key file read) on the same store file
    const retry = await again.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(retry).isError, false, text(retry));
    assert.equal(h.up.executions.length, 1);
    const other = await viaLookup(two, h, 7); // another store: never
    assert.equal(code(other), "release_replayed", text(other));
    const repeat = await again.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(repeat)._meta.requisition.replayed, true);
    assert.equal(h.up.executions.length, 1, "never a second run");
  } finally { again?.done(); two.done(); await h.done(); }
});

test("the store cannot write that it holds the release (the one write that cannot be made up for): the call and its retry are refused, the tool never runs", async () => {
  // Stated consequence: when the write of the release itself fails, this store has no record of the first answer.
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    const store = h.store as any;
    for (const method of ["holdRelease", "recordAnswer"]) {
      if (typeof store[method] !== "function") continue;
      const original = store[method].bind(store);
      let failed = false;
      store[method] = (...a: unknown[]) => { if (!failed) { failed = true; throw new StoreError("store busy (injected)"); } return original(...a); };
    }
    const failed = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.match(text(failed), /store is unavailable; the tool did not run/);
    const retry = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(retry).isError, true, text(retry));
    assert.equal(code(retry), "release_replayed", text(retry));
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

test("a forged first answer (another decision under the genuine release_id, after the call reached Requisition) plants nothing the genuine retry can ride: both are refused", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    let genuine = "";
    let releaseId = "";
    h.fake.responseTamper = (a) => {
      genuine = a.receipt_hash;
      releaseId = a.release_id;
      const payload = (a.decision.signed_payload as string).replace(/"decided_at":"[^"]*"/, '"decided_at":"2020-01-01T00:00:00Z"');
      const hash = createHash("sha256").update(payload, "utf8").digest("hex");
      return { ...a, replayed: false, receipt_hash: hash, decision: { ...a.decision, signed_payload: payload, receipt_hash: hash } };
    };
    const forged = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(forged).isError, true, text(forged)); // its signature does not verify
    assert.equal(h.up.executions.length, 0);
    h.fake.responseTamper = null; // now the genuine answer of the same nonce claim: the signed allow, replayed: true
    const retry = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(retry).isError, true, text(retry));
    assert.equal(code(retry), "release_replayed", text(retry)); // the forged payload's release is another row, never read
    assert.equal(h.up.executions.length, 0);
    assert.equal((h.store as any).heldRelease(releaseId, genuine), null, "no release is held for the genuine decision");
    assert.equal(releases(h.store).length, 1, "the forged payload's row, and nothing else");
  } finally { await h.done(); }
});

test("a forged first answer that does not bind the call that was sent writes no release: the genuine retry is refused (release_replayed)", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    h.fake.responseTamper = (a) => {
      const payload = (a.decision.signed_payload as string).replace(/"nonce":"[^"]*"/, '"nonce":"forged-nonce"');
      assert.notEqual(payload, a.decision.signed_payload);
      const hash = createHash("sha256").update(payload, "utf8").digest("hex");
      return { ...a, replayed: false, receipt_hash: hash, decision: { ...a.decision, signed_payload: payload, receipt_hash: hash } };
    };
    const forged = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(forged).isError, true, text(forged));
    assertNothingWritten(h.store);
    h.fake.responseTamper = null;
    const retry = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(code(retry), "release_replayed", text(retry));
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

test("a forged first answer injected while the call never reached Requisition does not block the genuine first answer: the tool runs ONCE", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  const two = instance(h);
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    await viaLookup(two, h, 7);
    approveAll(h);
    // the attacker answers in Requisition's place, and the request never arrives: Requisition holds no claim, spends nothing
    h.fake.responseTamper = (a) => {
      h.fake.claims.clear();
      h.fake.spent.clear();
      return forge(a, (p) => p.replace(/"decided_at":"[^"]*"/, '"decided_at":"2020-01-01T00:00:00Z"'));
    };
    const forged = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(forged).isError, true, text(forged));
    assert.equal(h.fake.spent.size, 0);
    h.fake.responseTamper = null; // the retry reaches Requisition: its genuine FIRST answer (replayed: false)
    const genuine = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(genuine).isError, false, text(genuine));
    assert.equal(h.up.executions.length, 1);
    const other = await viaLookup(two, h, 7); // another store: replayed: true, never written there
    assert.equal(code(other), "release_replayed", text(other));
    assert.deepEqual(releases(two.store), [], "a replayed: true answer never writes a release");
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(h.up.executions.length, 1, "never a second run");
    assert.equal(h.fake.spent.size, 1);
  } finally { two.done(); await h.done(); }
});

// --- what an answer nobody has authenticated yet can write is bounded ------------------------------------------------

test("a forged first answer with an 8 MiB release_id (and signed subject_id, receipt hash recomputed) writes nothing; the store does not grow", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    const before = storeBytes(h);
    const huge = "a".repeat(8 * LIMIT);
    h.fake.responseTamper = (a) => forge(a, (p) => p.replace(`"subject_id":"${a.release_id}"`, `"subject_id":"${huge}"`), { release_id: huge });
    const forged = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(forged).isError, true, text(forged));
    assert.equal(h.up.executions.length, 0);
    assertNothingWritten(h.store);
    assert.ok(storeBytes(h) - before < 256 * 1024, `the store grew by ${storeBytes(h) - before} bytes`);
  } finally { await h.done(); }
});

for (const [name, idOf] of [
  ["a 256 KiB release_id (under the read bound)", (_id: string) => "b".repeat(256 * 1024)],
  ["a release_id that is the claim's UUID in upper case", (id: string) => id.toUpperCase()],
  ["a release_id that is not a UUID", (_id: string) => "claim-1"],
] as Array<[string, (id: string) => string]>) {
  test(`a forged first answer with ${name}, named as the signed subject_id too, writes nothing (release_id must be a lower-case UUID)`, async () => {
    const h = await harness({ fake: { newerRoutes: true } });
    try {
      await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
      approveAll(h);
      h.fake.responseTamper = (a) => {
        const id = idOf(a.release_id);
        return forge(a, (p) => p.replace(`"subject_id":"${a.release_id}"`, `"subject_id":"${id}"`), { release_id: id });
      };
      const forged = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
      assert.equal(result(forged).isError, true, text(forged));
      assert.equal(h.up.executions.length, 0);
      assertNothingWritten(h.store);
    } finally { await h.done(); }
  });
}

test("an execute answer over 1 MiB (a genuine one, padded) is refused unread: the tool does not run, nothing is stored, the store does not grow", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    h.fake.responseTamper = (a) => ({ ...a, pad: "p".repeat(LIMIT) });
    const first = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.match(text(first), /Requisition unavailable; the tool did not run/);
    const before = storeBytes(h);
    const again = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.match(text(again), /Requisition unavailable; the tool did not run/);
    assert.equal(storeBytes(h), before, "the store did not grow");
    assert.ok(before < LIMIT, `the store holds ${before} bytes`);
    assert.equal(h.up.executions.length, 0);
    assertNothingWritten(h.store);
  } finally { await h.done(); }
});

test("control: a genuine execute answer just under 1 MiB (unsigned padding) is read and acted on once", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    let size = 0;
    h.fake.responseTamper = (a) => {
      const bare = Buffer.byteLength(JSON.stringify({ ...a, pad: "" }));
      const padded = { ...a, pad: "p".repeat(LIMIT - 16 - bare) };
      size = Buffer.byteLength(JSON.stringify(padded));
      return padded;
    };
    const answer = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(size, LIMIT - 16);
    assert.equal(result(answer).isError, false, text(answer));
    assert.equal(h.up.executions.length, 1);
  } finally { await h.done(); }
});

// --- controls: the legitimate cases still work ---------------------------------------------------------------------

test("control: a single instance forwards an approved call once", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    const answer = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(answer).isError, false, text(answer));
    assert.equal(h.up.executions.length, 1);
  } finally { await h.done(); }
});

test("control: the same instance retries after it received the allow but before it forwarded: the tool runs exactly once", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    const sanction = await h.gate.propose(ACT_TYPE, ARGS, asProxy(h.proxy));
    const first = await h.gate.execute(sanction, ARGS, keyOf(7)); // the first answer reached this store; nothing was forwarded
    assert.equal(first.allowed, true);
    assert.equal(h.up.executions.length, 0);
    const retry = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx); // Requisition answers replayed: true; this store holds the release
    assert.equal(result(retry).isError, false, text(retry));
    assert.equal(h.up.executions.length, 1);
    const executes = h.fake.calls.filter((c) => c.path === "/v1/execute");
    assert.equal(executes.length, 2);
    assert.equal(executes[0].body.toString(), executes[1].body.toString(), "an exact retry: the same bytes");
    const again = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx); // answered from the stored result
    assert.equal(result(again).isError, false);
    assert.equal(result(again)._meta.requisition.replayed, true);
    assert.equal(h.up.executions.length, 1, "never a second run");
  } finally { await h.done(); }
});

test("control: the instance stops after it received the allow and is started again on the same store: its retry runs the tool exactly once", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  let again: Instance | null = null;
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    const sanction = await h.gate.propose(ACT_TYPE, ARGS, asProxy(h.proxy));
    assert.equal((await h.gate.execute(sanction, ARGS, keyOf(7))).allowed, true); // the first answer is in the store; then the process stops
    h.store.close();
    again = instance(h, join(h.dir, "store.db")); // a new Store, Gate and proxy on the same store file
    const retry = await again.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(retry).isError, false, text(retry));
    assert.equal(h.up.executions.length, 1);
    const repeat = await again.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(repeat)._meta.requisition.replayed, true);
    assert.equal(h.up.executions.length, 1, "never a second run");
  } finally { again?.done(); await h.done(); }
});

test("control: a signed deny is answered as a deny on the first answer and on an exact retry", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    h.fake.forceDeny = "approval_revoked";
    const sanction = await h.gate.propose(ACT_TYPE, ARGS, asProxy(h.proxy));
    const first = await h.gate.execute(sanction, ARGS, "deny-key");
    const retry = await h.gate.replayStored("deny-key", ARGS);
    assert.deepEqual([first.verdict, first.code, retry!.verdict, retry!.code], ["deny", "approval_revoked", "deny", "approval_revoked"]);
    assert.equal(retry!.decision.receipt_hash, first.decision.receipt_hash);
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

// --- fail closed: an allow whose answer does not say, readably, that it is the first ----------------------------------

const UNREADABLE: Array<[string, (a: Record<string, any>) => void]> = [
  ["replayed missing", (a) => { delete a.replayed; }],
  ["replayed null", (a) => { a.replayed = null; }],
  ['replayed "false"', (a) => { a.replayed = "false"; }],
  ["replayed 0", (a) => { a.replayed = 0; }],
  ['replayed ""', (a) => { a.replayed = ""; }],
  ["replayed []", (a) => { a.replayed = []; }],
  ["replayed {}", (a) => { a.replayed = {}; }],
  ['replayed "true"', (a) => { a.replayed = "true"; }],
  ["replayed 1", (a) => { a.replayed = 1; }],
  ["release_id missing", (a) => { delete a.release_id; }],
  ["release_id null", (a) => { a.release_id = null; }],
  ['release_id ""', (a) => { a.release_id = ""; }],
  ["release_id 7", (a) => { a.release_id = 7; }],
  ["release_id and replayed missing (a server that does not send them)", (a) => { delete a.release_id; delete a.replayed; }],
];

for (const [name, change] of UNREADABLE) {
  test(`an allow whose answer has ${name} is refused, never forwarded; the retry is refused too`, async () => {
    const h = await harness({ fake: { newerRoutes: true } });
    try {
      await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
      approveAll(h);
      h.fake.responseTamper = (a) => { change(a); return a; };
      const answer = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
      assert.equal(result(answer).isError, true, text(answer));
      assert.equal(code(answer), "release_unreadable", text(answer));
      assert.match(text(answer), /the tool did not run/);
      assert.equal(h.up.executions.length, 0);
      h.fake.responseTamper = null; // the retry: Requisition now says replayed: true, and this store holds no release
      const retry = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
      assert.equal(result(retry).isError, true, text(retry));
      assert.equal(code(retry), "release_replayed", text(retry));
      assert.equal(h.up.executions.length, 0);
    } finally { await h.done(); }
  });
}

test("an allow whose release_id is not the nonce claim its signed decision names is refused, never forwarded", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    h.fake.responseTamper = (a) => ({ ...a, release_id: "00000000-0000-4000-8000-000000000000" });
    const answer = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(answer).isError, true, text(answer));
    assert.equal(code(answer), "release_mismatch", text(answer));
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

test("a replayed answer said to be the first (replayed: false) under another release_id than the one this store holds is refused", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    approveAll(h);
    const sanction = await h.gate.propose(ACT_TYPE, ARGS, asProxy(h.proxy));
    await h.gate.execute(sanction, ARGS, keyOf(7));
    h.fake.responseTamper = (a) => ({ ...a, replayed: true, release_id: "00000000-0000-4000-8000-000000000000" });
    const answer = await h.proxy.handleMessage(call(7, refundArgs()), h.ctx);
    assert.equal(result(answer).isError, true, text(answer));
    assert.equal(code(answer), "release_mismatch", text(answer));
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

// --- the SDK surface (Gate), for a consumer that is not the proxy --------------------------------------------------

test("Gate: the first answer is released; a second gate with its own store gets the retry and is refused (ReleaseRefused)", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  const two = instance(h);
  try {
    await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    approveAll(h);
    const s1 = await h.gate.propose(ACT_TYPE, ARGS, asProxy(h.proxy));
    const s2 = await two.sdk.propose(ACT_TYPE, ARGS, { schema: schemaOf(two.proxy) });
    assert.deepEqual([s1.status, s2.status, s1.requestId], ["sanctioned", "sanctioned", s2.requestId]);
    const d1 = await h.gate.execute(s1, ARGS, "one-key") as any;
    assert.equal(d1.allowed, true);
    assert.equal(d1.released, true);
    assert.equal(typeof d1.releaseId, "string");
    assert.equal(d1.releaseId, JSON.parse(d1.decision.signed_payload).subject_id);
    await assert.rejects(two.gate.execute(s2, ARGS, "one-key"),
      (e: any) => e.name === "ReleaseRefused" && e.code === "release_replayed" && /replayed/.test(e.message));
    await assert.rejects(two.gate.replayStored("one-key", ARGS), (e: any) => e.name === "ReleaseRefused" && e.code === "release_replayed");
    // the gate that holds the release: its own exact retry is the same allow, and the claim is single-use
    const d2 = await h.gate.replayStored("one-key", ARGS) as any;
    assert.equal(d2.allowed, true);
    assert.equal(d2.released, true);
    assert.equal(d2.releaseId, d1.releaseId);
    h.gate.claim(d2, s1, { tool: TOOL });
    assert.throws(() => h.gate.claim(d1, s1, { tool: TOOL }), (e: any) => e.name === "FenceRefused");
  } finally { two.done(); await h.done(); }
});

test("Gate: claim and runnable refuse an allow that does not carry a checked release", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    approveAll(h);
    const s = await h.gate.propose(ACT_TYPE, ARGS, asProxy(h.proxy));
    const d = await h.gate.execute(s, ARGS, "one-key") as any;
    for (const forged of [{ ...d, released: false }, { ...d, released: undefined }, { ...d, released: "true" }, { ...d, releaseId: null }]) {
      assert.equal(h.gate.runnable(forged), false);
      assert.throws(() => h.gate.claim(forged, s, { tool: TOOL }), (e: any) => e.name === "ReleaseRefused");
    }
    assert.equal(h.gate.runnable(d), true);
    h.gate.claim(d, s, { tool: TOOL }); // the checked one still claims
  } finally { await h.done(); }
});

// --- the command: a per-instance store is never run silently --------------------------------------------------------

type Run = { code: number | null; stderr: string; started: boolean };

function runBin(dir: string, cfg: Record<string, unknown>, n: number): Promise<Run> {
  const file = join(dir, `config-${n}.json`);
  writeFileSync(file, JSON.stringify(cfg));
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", file, "--stdio"], { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (exit) => resolve({ code: exit, stderr, started: exit === 0 })); // stdio with no input: a started command exits 0
  });
}

test("the command refuses to start unless the configuration says its store serves a single instance (allow_single_instance_store: true)", async () => {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-single-"));
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null } });
  await fake.start();
  try {
    writeFileSync(join(dir, "credential"), fake.credential, { mode: 0o600 });
    writeFileSync(join(dir, "keys.json"), fake.keyFileBytes());
    writeFileSync(join(dir, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
    let n = 0;
    const config = (extra: Record<string, unknown>) => ({
      requisition: { url: fake.baseUrl, credential_file: join(dir, "credential"), principal: fake.principal, keys_file: join(dir, "keys.json"),
        accept_signers: ["dev"], require_pq: false, approval_base_url: "http://127.0.0.1:4000" },
      store: join(dir, `store-${n}.db`), seed: join(dir, "seed.json"), tools: { [TOOL]: ACT_TYPE },
      agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", caller_id: "local", upstream: { url: "http://127.0.0.1:9/mcp" }, ...extra,
    });
    const absent = await runBin(dir, config({}), n++);
    assert.ok(!absent.started && absent.code === 78 && absent.stderr.includes("allow_single_instance_store"), JSON.stringify(absent));
    assert.match(absent.stderr, /one instance/);
    for (const v of [false, "true", "false", 1, 0, "", null, [], {}, "yes"]) {
      const r = await runBin(dir, config({ allow_single_instance_store: v }), n++);
      assert.ok(!r.started && r.code === 78 && r.stderr.includes("allow_single_instance_store"), JSON.stringify([v, r]));
    }
    const ok = await runBin(dir, config({ allow_single_instance_store: true }), n++);
    assert.ok(ok.started, JSON.stringify(ok));
    assert.match(ok.stderr, /SINGLE-INSTANCE STORE/); // said on every start, on stderr
  } finally {
    await fake.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- two operating-system processes ---------------------------------------------------------------------------------

test("two proxy processes (the command, --http), separate stores, the same call approved in each and sent to both at once: the tool runs ONCE", async () => {
  // Since 0.2.1 each process files its own request for the call (a caller's proposals are never found through the
  // act-hash lookup), so there are two approvals per round. The call is the same (the same caller and JSON-RPC id: the
  // same execute nonce), and Requisition makes one nonce claim per caller and nonce: one body is acted on, the other
  // refused, so the tool still runs once per round. This tests the nonce rule, not the release rule: the release rule
  // across two OS processes on ONE approval has its own test (release-processes: the proxy and an SDK process).
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-two-"));
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null }, newerRoutes: true });
  await fake.start();
  const up = new FakeUpstream();
  const upstreamUrl = await up.startHttp();
  const children: ChildProcess[] = [];
  const token = "tok_caller_a_0123456789";
  try {
    writeFileSync(join(dir, "credential"), fake.credential, { mode: 0o600 });
    writeFileSync(join(dir, "keys.json"), fake.keyFileBytes());
    writeFileSync(join(dir, "tokens.json"), JSON.stringify({ [createHash("sha256").update(token).digest("hex")]: "caller-a" }));
    writeFileSync(join(dir, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
    const start = (n: number): Promise<string> => {
      const file = join(dir, `config-${n}.json`);
      writeFileSync(file, JSON.stringify({
        requisition: { url: fake.baseUrl, credential_file: join(dir, "credential"), principal: fake.principal, keys_file: join(dir, "keys.json"),
          accept_signers: ["dev"], require_pq: false, approval_base_url: "http://127.0.0.1:4000" },
        store: join(dir, `store-${n}.db`), allow_single_instance_store: true, seed: join(dir, "seed.json"), tools: { [TOOL]: ACT_TYPE },
        agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", upstream: { url: upstreamUrl }, http: { tokens_file: join(dir, "tokens.json") },
      }));
      const child = spawn(process.execPath, [join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", file, "--http", "--port", "0"], { stdio: ["ignore", "ignore", "pipe"] });
      children.push(child);
      return new Promise((resolve, reject) => {
        let err = "";
        child.stderr!.on("data", (d: Buffer) => { err += d; const m = /listening on (\S+)/.exec(err); if (m) resolve(m[1]); });
        child.on("close", (exit) => reject(new Error(`proxy ${n} exited ${exit}: ${err}`)));
      });
    };
    const urls = await Promise.all([start(1), start(2)]);
    const headers = { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: "Bearer " + token,
      "mcp-protocol-version": "2026-07-28", "mcp-method": "tools/call", "mcp-name": TOOL };
    const post = async (url: string, id: number, args: Record<string, unknown>): Promise<any> =>
      (await fetch(url, { method: "POST", headers, body: JSON.stringify(call(id, args)) })).json();
    for (let round = 1; round <= 3; round++) {
      const args = refundArgs({ amount_minor: 1000 + round });
      const before = up.executions.length;
      for (const url of urls) assert.match((await post(url, round, args)).result.content[0].text, /awaiting approval/);
      for (const id of fake.requests.keys()) fake.approve(id);
      if (round > 1) await new Promise((r) => setTimeout(r, 1000 - (Date.now() % 1000) + 20)); // just after a second starts: both bodies carry one not_after
      const answers = await Promise.all(urls.map((url) => post(url, round, args)));
      const retries = await Promise.all(urls.map((url) => post(url, round, args)));
      const say = JSON.stringify([...answers, ...retries].map((a) => a.result?.content?.[0]?.text ?? a));
      assert.equal(up.executions.length - before, 1, `round ${round}: upstream executions for ONE call (two approvals, one nonce): ${up.executions.length - before} ${say}`);
      assert.equal(answers.filter((a) => a.result.isError === false).length, 1, say);
      for (const a of answers.filter((x) => x.result.isError !== false)) assert.match(a.result.content[0].text, /the tool did not run/, say);
    }
    assert.equal(fake.requests.size, 6, "each process asked for its own approval, per round");
    assert.equal(fake.spent.size, 3, "one statement acted on per round");
  } finally {
    const closed = children.map((c) => new Promise((r) => (c.exitCode !== null || c.signalCode !== null ? r(null) : c.on("close", r))));
    for (const c of children) c.kill("SIGTERM");
    await Promise.all(closed);
    await fake.stop();
    await up.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});
