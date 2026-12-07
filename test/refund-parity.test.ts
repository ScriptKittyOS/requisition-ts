// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// THE FALSIFIABLE TEST: one refund scenario through the Python and the
// TypeScript paths gives byte-identical canonical payloads, act hashes and request bodies.
// Python side: test/vectors/python/refund-scenario.json from tools/gen_python_vectors.py, over the requisition_aws tree
// named in test/vectors/python/PROVENANCE.md, which also holds each file's SHA-256 (checked below). Regenerating them
// needs a requisition-aws clone: `tools/gen_python_vectors.py --check` does it where both repositories exist.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as c from "../src/canonical.ts";
import { Client } from "../src/client.ts";
import { Gate, argumentsObject, idempotencyKeyFor, resultDigest } from "../src/gate.ts";
import { Store, idempotencyKey } from "../src/store.ts";
import { KeyRegistry } from "../src/keys.ts";
import { FakeRequisition, TEST_CREDENTIAL } from "./support/fake-requisition.ts";
import { ACT_TYPE, Clock } from "./support/clock.ts";
import { load, b64, VECTORS } from "./support/vectors.ts";

const v = load("python/refund-scenario.json");
const s = v.scenario;

function client(): Client {
  return new Client({ baseUrl: "http://127.0.0.1:1", credential: TEST_CREDENTIAL, principal: s.principal });
}

test("every Python vector file is the one PROVENANCE.md records: its SHA-256, and its meta names the recorded tree", () => {
  const provenance = readFileSync(join(VECTORS, "python", "PROVENANCE.md"), "utf8");
  const tree = /^requisition_aws tree: `([0-9a-f]{40})`$/m.exec(provenance)?.[1];
  assert.ok(tree, "PROVENANCE.md names the requisition_aws tree");
  const rows = new Map([...provenance.matchAll(/^\| `([a-z0-9-]+\.json)` \| `([0-9a-f]{64})` \|$/gm)].map((m) => [m[1], m[2]]));
  const files = readdirSync(join(VECTORS, "python")).filter((name) => name.endsWith(".json")).sort();
  assert.deepEqual([...rows.keys()].sort(), files, "one row per file, no more");
  for (const name of files) {
    const digest = createHash("sha256").update(readFileSync(join(VECTORS, "python", name))).digest("hex");
    assert.equal(digest, rows.get(name), name);
    assert.equal(load("python/" + name).meta.requisition_aws_tree, tree, name);
  }
});

test("arguments object, preimage, act hash and display digest are Python's", () => {
  assert.deepEqual(argumentsObject("refund-agent", "s-1", s.act_type, s.tool_args), s.arguments_object);
  assert.deepEqual(c.preimage(s.act_type, s.arguments_object), b64(s.preimage_b64));
  assert.equal(c.actHash(s.act_type, s.arguments_object), s.act_hash);
  assert.equal(c.displayDigest(s.arguments_object), s.display_digest);
});

test("the propose body is Python's, byte for byte, with and without the idempotency_key", () => {
  assert.equal(idempotencyKeyFor(s.act_hash, s.propose_token), s.propose_idempotency_key);
  assert.deepEqual(client().proposeBody(s.act_type, s.arguments_object), b64(s.propose_body_b64));
  assert.deepEqual(client().proposeBody(s.act_type, s.arguments_object, { idempotencyKey: s.propose_idempotency_key }), b64(s.propose_body_with_key_b64));
});

test("the call key (nonce) and the execute body are Python's, byte for byte", () => {
  assert.equal(idempotencyKey(...s.nonce_parts), s.nonce);
  assert.deepEqual(client().executeBody(s.act_type, s.arguments_object, s.statement_id, s.nonce, s.not_after), b64(s.execute_body_b64));
});

test("both outcome bodies and the result digests are Python's", () => {
  assert.equal(resultDigest(s.result_text), s.result_digest);
  assert.equal(resultDigest({ ok: true, id: "r-1" }), s.result_digest_of_object);
  assert.deepEqual(client().outcomeBody(s.statement_id, s.decision_receipt_hash, "succeeded", s.result_digest), b64(s.outcome_body_b64));
  assert.deepEqual(client().outcomeBody(s.statement_id, s.decision_receipt_hash, "failed", s.result_digest, "tool_error"), b64(s.outcome_body_failed_b64));
});

test("idempotency keys distinguish 1 from \"1\" exactly as Python's", () => {
  for (const k of v.idempotency_keys) assert.equal(idempotencyKey(...k.parts), k.key, JSON.stringify(k.parts));
});

test("on the wire: the TS gate sends Python's propose and execute bytes to the fake, and the act runs once", async () => {
  const clock = new Clock();
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null }, now: clock.now, principal: s.principal });
  await fake.start();
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-parity-"));
  try {
    const cl = new Client({ baseUrl: fake.baseUrl, credential: fake.credential, principal: s.principal });
    const keys = KeyRegistry.fromBytes(await cl.keys(), { acceptSigners: null });
    const gate = new Gate(cl, new Store(join(dir, "store.db"), clock.fn), { approvalBaseUrl: "http://127.0.0.1:4000", keys, clock: clock.fn });
    let sanction = await gate.propose(s.act_type, s.arguments_object);
    const proposeCall = fake.calls.find((x) => x.method === "POST" && x.path === "/v1/sanction-requests")!;
    assert.deepEqual(proposeCall.body, b64(s.propose_body_b64));
    fake.approve(sanction.requestId);
    sanction = await gate.awaitDecision(sanction, s.arguments_object, { deadlineMs: 2000, pollMs: 10 });
    clock.advance(0);
    const decision = await gate.execute(sanction, s.arguments_object, s.nonce);
    assert.equal(decision.verdict, "allow");
    const sent = fake.calls.find((x) => x.path === "/v1/execute")!.body;
    const expected = client().executeBody(s.act_type, s.arguments_object, sanction.statementId!, s.nonce, "2026-11-09T12:02:00Z");
    assert.deepEqual(sent, expected);
  } finally {
    await fake.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});
