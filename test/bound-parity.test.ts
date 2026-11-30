// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The members the TS gate binds are gate.py's (read with ast into test/vectors/python/bound.json), and a
// validly signed record that differs in ANY one of them is refused.
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "../src/client.ts";
import { Gate, RecordInvalid, STATEMENT_BOUND, DECISION_BOUND } from "../src/gate.ts";
import { Store } from "../src/store.ts";
import { KeyRegistry } from "../src/keys.ts";
import { FakeRequisition } from "./support/fake-requisition.ts";
import { ACT_TYPE, Clock, argumentsObject, refundArgs } from "./support/clock.ts";
import { load } from "./support/vectors.ts";

const bound = load("python/bound.json");
const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());
const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => { while (cleanups.length) await cleanups.pop()!(); });

async function setup() {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-bound-"));
  const clock = new Clock();
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null }, now: clock.now });
  await fake.start();
  cleanups.push(async () => { await fake.stop(); rmSync(dir, { recursive: true, force: true }); });
  const client = new Client({ baseUrl: fake.baseUrl, credential: fake.credential, principal: fake.principal });
  const gate = new Gate(client, new Store(join(dir, "s.db"), clock.fn), { approvalBaseUrl: "http://x", keys: KeyRegistry.fromBytes(fake.keyFileBytes(), { acceptSigners: null }), clock: clock.fn });
  return { fake, gate };
}

test("STATEMENT_BOUND and DECISION_BOUND are gate.py's lists, in order", () => {
  assert.deepEqual([...STATEMENT_BOUND], bound.statement_bound);
  assert.deepEqual([...DECISION_BOUND], bound.decision_bound);
  assert.deepEqual(bound.decision_also_checked, ["display_projection_digest", "exec_not_after"]);
});

for (const member of bound.statement_bound as string[]) {
  test(`a validly signed statement with another ${member} is RecordInvalid`, async () => {
    const { fake, gate } = await setup();
    const s = await gate.propose(ACT_TYPE, args);
    fake.metadataTamper = (kind, md) => (kind === "statement" ? { ...md, [member]: md[member] + "x" } : md);
    fake.approve(s.requestId);
    await assert.rejects(gate.read(s, args), RecordInvalid);
  });
}

for (const member of [...(bound.decision_bound as string[]), "display_projection_digest"]) {
  test(`a validly signed decision with another ${member} is RecordInvalid`, async () => {
    const { fake, gate } = await setup();
    let s = await gate.propose(ACT_TYPE, args);
    fake.approve(s.requestId);
    s = await gate.read(s, args);
    fake.metadataTamper = (kind, md) => (kind === "decision" ? { ...md, [member]: md[member] + "x" } : md);
    await assert.rejects(gate.execute(s, args, "key-" + member), RecordInvalid);
  });
}

test("a validly signed allow without exec_not_after is RecordInvalid; an unknown extra signed member is tolerated (as Python)", async () => {
  const { fake, gate } = await setup();
  let s = await gate.propose(ACT_TYPE, args);
  fake.approve(s.requestId);
  s = await gate.read(s, args);
  fake.metadataTamper = (kind, md) => { if (kind === "decision") { const { exec_not_after: _x, ...rest } = md; return rest; } return md; };
  await assert.rejects(gate.execute(s, args, "key-1"), RecordInvalid);
  const { fake: f2, gate: g2 } = await setup();
  let s2 = await g2.propose(ACT_TYPE, args);
  f2.metadataTamper = (_kind, md) => ({ ...md, audience: "executor-1" });
  f2.approve(s2.requestId);
  s2 = await g2.read(s2, args);
  assert.equal((await g2.execute(s2, args, "key-2")).allowed, true);
});
