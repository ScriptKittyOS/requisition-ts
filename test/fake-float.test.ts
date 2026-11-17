// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The fake answers a float argument as Requisition's execute API is specified to: 400 float_refused, at propose (in
// display) and at execute (in display_projection), judged from the JSON text it receives (1.0 is a float there).
// Its check is its own: it does not use the code under test.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as copy from "./support/canonical-copy.ts";
import { FakeRequisition } from "./support/fake-requisition.ts";
import { ACT_TYPE, Clock, argumentsObject, refundArgs } from "./support/clock.ts";

function setup() {
  const clock = new Clock();
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null }, now: clock.now });
  const post = (path: string, text: string) =>
    fake.dispatch("POST", path, { authorization: "Bearer " + fake.credential }, Buffer.from(text, "utf8"));
  return { fake, post };
}

const display = (lexeme: string) =>
  JSON.stringify(argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs())).replace('"amount_minor":1250', '"amount_minor":' + lexeme);

function proposeText(fake: FakeRequisition, displayText: string): string {
  const head = JSON.stringify({ principal: fake.principal, act_type: ACT_TYPE, act_hash: "0".repeat(96), act_hash_alg: copy.ACT_HASH_ALG });
  return head.slice(0, -1) + ',"display":' + displayText + "}";
}

function executeText(fake: FakeRequisition, projectionText: string): string {
  const head = JSON.stringify({ principal: fake.principal, act_type: ACT_TYPE, act_hash: "0".repeat(96), act_hash_alg: copy.ACT_HASH_ALG,
    statement_id: "5".repeat(64), nonce: "n".repeat(32), not_after: "2026-11-09T12:02:00Z" });
  return head.slice(0, -1) + ',"display_projection":' + projectionText + "}";
}

test("the fake refuses a float argument at propose float_refused, from the lexeme (1250.0 included), and stores nothing", () => {
  const { fake, post } = setup();
  for (const lexeme of ["1250.0", "12.5", "1.25e3", "-0.0", "125E1"]) {
    const [status, body] = post("/v1/sanction-requests", proposeText(fake, display(lexeme)));
    assert.deepEqual([status, body], [400, { error: "float_refused" }], lexeme);
  }
  assert.equal(fake.requests.size, 0);
});

test("the fake refuses a float argument at execute float_refused and claims nothing", () => {
  const { fake, post } = setup();
  for (const lexeme of ["1250.0", "1.25e3"]) {
    const [status, body] = post("/v1/execute", executeText(fake, display(lexeme)));
    assert.deepEqual([status, body], [400, { error: "float_refused" }], lexeme);
  }
  assert.equal(fake.claims.size, 0);
  assert.equal(fake.spent.size, 0);
});

test("the fake answers an integer argument as before (the float check takes nothing else)", () => {
  const { fake, post } = setup();
  const [status, body] = post("/v1/sanction-requests", proposeText(fake, display("1250")));
  assert.deepEqual([status, body], [400, { error: "act_hash_derived_mismatch" }]);
});

test("the fake refuses a float itself at any depth, in an object or a list, at propose and at execute", () => {
  const { fake, post } = setup();
  for (const text of ['{"a":1.0}', '{"a":{"b":[0,{"c":-0.0}]}}', '{"a":[1,2.5e3]}']) {
    assert.deepEqual(post("/v1/sanction-requests", proposeText(fake, text)).slice(0, 2), [400, { error: "float_refused" }], text);
    assert.deepEqual(post("/v1/execute", executeText(fake, text)).slice(0, 2), [400, { error: "float_refused" }], text);
  }
  assert.deepEqual(post("/v1/sanction-requests", proposeText(fake, '{"a":[1,{"b":2}]}')).slice(0, 2), [400, { error: "act_hash_derived_mismatch" }]);
  assert.equal(fake.requests.size, 0);
  assert.equal(fake.claims.size, 0);
});
