// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The fakes work (GREEN from the start): every red elsewhere then fails on the SDK, never on a fake.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, verify as edVerify, createPublicKey } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import * as copy from "./support/canonical-copy.ts";
import { FakeRequisition, MLDSA_KEY_ID } from "./support/fake-requisition.ts";
import { FakeUpstream } from "./support/fake-upstream.ts";
import { ACT_TYPE, Clock, argumentsObject, refundArgs } from "./support/clock.ts";
import { load, b64 } from "./support/vectors.ts";

test("the fakes' encoder copy equals Requisition's own answers on the 1,500-term Elixir corpus", () => {
  const cases = load("elixir/enc_cases.json"), answers = load("elixir/enc_out.json");
  assert.equal(cases.length, 1500);
  cases.forEach((term: unknown, i: number) => assert.deepEqual(copy.encode(term), b64(answers[i]), `case ${i}`));
});

test("the fakes' encoder copy gives the Python refund scenario's act hash and display digest", () => {
  const s = load("python/refund-scenario.json").scenario;
  assert.equal(copy.actHash(s.act_type, s.arguments_object), s.act_hash);
  assert.equal(copy.displayDigest(s.arguments_object), s.display_digest);
});

test("the fake Requisition: propose, approve, statement, execute allow, replay spent; records verify", async () => {
  const clock = new Clock();
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null }, now: clock.now, cosign: "signed" });
  const base = await fake.start();
  try {
    const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());
    const auth = { authorization: "Bearer " + fake.credential, "content-type": "application/json" };
    const ah = copy.actHash(ACT_TYPE, args);
    const proposed: any = await (await fetch(base + "/v1/sanction-requests", { method: "POST", headers: auth,
      body: copy.encode({ principal: fake.principal, act_type: ACT_TYPE, act_hash: ah, act_hash_alg: copy.ACT_HASH_ALG, display: args }) })).json();
    assert.equal(proposed.status, "pending");
    fake.approve(proposed.request_id);
    const got = (await (await fetch(base + "/v1/sanction-requests/" + proposed.request_id, { headers: auth })).json()) as any;
    assert.equal(got.status, "sanctioned");
    const keys = JSON.parse((await (await fetch(base + "/v1/keys")).text()));
    const ed = keys.entries.find((e: any) => e.algorithm === "ed25519");
    const pub = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(ed.public_key, "base64")]), format: "der", type: "spki" });
    assert.ok(edVerify(null, Buffer.from(got.statement.signed_payload), pub, Buffer.from(got.statement.signature, "base64")));
    const ml = keys.entries.find((e: any) => e.key_id === MLDSA_KEY_ID);
    assert.ok(ml_dsa87.verify(Buffer.from(got.cosignature.signature, "base64"), Buffer.from(got.statement.signed_payload), Buffer.from(ml.public_key, "base64")));
    const exec = (nonce: string) => copy.encode({ principal: fake.principal, act_type: ACT_TYPE, act_hash: ah, act_hash_alg: copy.ACT_HASH_ALG,
      display_projection: args, statement_id: got.statement_id, nonce, not_after: "2026-11-09T12:02:00Z" });
    const allow = (await (await fetch(base + "/v1/execute", { method: "POST", headers: auth, body: exec("n1") })).json()) as any;
    assert.equal(allow.verdict, "allow");
    assert.equal(allow.exec_not_after, "2026-11-09T12:01:00Z");
    const again = (await (await fetch(base + "/v1/execute", { method: "POST", headers: auth, body: exec("n2") })).json()) as any;
    assert.equal(again.verdict, "deny");
    assert.equal(again.code, "statement_spent");
    assert.equal(createHash("sha256").update(again.decision.signed_payload).digest("hex"), again.receipt_hash);
  } finally {
    await fake.stop();
  }
});

test("the fake upstream answers modern tools/list with ttlMs and cacheScope and counts executions", () => {
  const up = new FakeUpstream();
  const meta = { "io.modelcontextprotocol/protocolVersion": "2026-07-28" };
  const list = up.handle({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: meta } })!;
  assert.equal(list.result.resultType, "complete");
  assert.equal(list.result.ttlMs, 60000);
  up.handle({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "payments_refund_send", arguments: refundArgs(), _meta: meta } });
  assert.equal(up.executions.length, 1);
});
