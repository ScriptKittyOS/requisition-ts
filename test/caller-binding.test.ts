// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// An approval is spent only by the caller who asked for it. The proxy's proposals are kept per (caller, act_hash): a
// call from another caller never finds them, not in this store and not through Requisition's act-hash lookup (which
// answers every request of the principal and cannot tell the proxy's callers apart), even when its arguments are
// byte-identical; it gets its own new request. The caller is the one the transport verified (HTTP: the bearer token's
// entry in the tokens file; stdio: the configured caller_id), never text the client chooses.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { actHash } from "../src/canonical.ts";
import { argumentsObject } from "../src/gate.ts";
import { handleHttp, type HttpOptions } from "../src/mcp/http.ts";
import { harness, call } from "./support/proxy-harness.ts";
import { ACT_TYPE, TOOL, refundArgs } from "./support/clock.ts";

const A = { callerId: "caller-a", transport: "http" as const };
const B = { callerId: "caller-b", transport: "http" as const };
const result = (r: { body: any }) => r.body.result;
const md = (r: { body: any }) => result(r)._meta?.requisition ?? {};
const text = (r: { body: any }) => String(result(r).content?.[0]?.text);

for (const newerRoutes of [false, true]) {
  const how = newerRoutes ? "with the act-hash lookup route" : "without the act-hash lookup route";
  test(`${how}: an approval asked for by caller A is not spent by caller B with the same arguments; B gets its own request; A's retry runs (control)`, async () => {
    const h = await harness({ fake: { newerRoutes } });
    try {
      const first = await h.proxy.handleMessage(call(1, refundArgs()), A);
      assert.match(text(first), /awaiting approval/);
      const asked = md(first).request_id;
      h.fake.approve(asked);
      const b = await h.proxy.handleMessage(call(99, refundArgs()), B); // B never asked for anything
      assert.equal(result(b).isError, true, text(b));
      assert.equal(md(b).status, "pending", text(b));
      assert.notEqual(md(b).request_id, asked, "caller B never rides caller A's request");
      assert.equal(h.up.executions.length, 0, "the tool did not run on caller B's call");
      assert.equal(h.fake.requests.size, 2, "caller B's call filed its own request");
      // control: caller A's own retry is forwarded once, on A's approval
      const a = await h.proxy.handleMessage(call(2, refundArgs()), A);
      assert.equal(result(a).isError, false, text(a));
      assert.equal(h.up.executions.length, 1);
      // caller B's request is still pending, never approved: B still does not run
      const b2 = await h.proxy.handleMessage(call(100, refundArgs()), B);
      assert.equal(md(b2).status, "pending", text(b2));
      assert.equal(md(b2).request_id, md(b).request_id, "caller B's own request is found again for caller B");
      assert.equal(h.up.executions.length, 1);
    } finally { await h.done(); }
  });
}

test("control: the caller who asked runs its call once on its approval, from a later JSON-RPC id", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), A);
    h.fake.approve(md(first).request_id);
    const ran = await h.proxy.handleMessage(call(2, refundArgs()), A);
    assert.equal(result(ran).isError, false, text(ran));
    assert.equal(md(ran).request_id, md(first).request_id);
    assert.equal(h.up.executions.length, 1);
    const again = await h.proxy.handleMessage(call(3, refundArgs()), A); // a new call: a new approval
    assert.equal(md(again).status, "pending", text(again));
    assert.equal(h.up.executions.length, 1);
  } finally { await h.done(); }
});

test("caller B's own approval runs B's call;caller A's pending request is not used up by it", async () => {
  const h = await harness();
  try {
    const a = await h.proxy.handleMessage(call(1, refundArgs()), A);
    const b = await h.proxy.handleMessage(call(1, refundArgs()), B);
    assert.notEqual(md(a).request_id, md(b).request_id);
    h.fake.approve(md(b).request_id);
    const ranB = await h.proxy.handleMessage(call(2, refundArgs()), B);
    assert.equal(result(ranB).isError, false, text(ranB));
    const stillA = await h.proxy.handleMessage(call(2, refundArgs()), A);
    assert.equal(md(stillA).status, "pending", text(stillA));
    assert.equal(md(stillA).request_id, md(a).request_id);
    assert.equal(h.up.executions.length, 1);
  } finally { await h.done(); }
});

test("HTTP: callers are told apart by their bearer tokens; the second token's caller does not spend the first's approval", async () => {
  const h = await harness();
  const sha = (s: string) => createHash("sha256").update(s).digest("hex");
  const o: HttpOptions = { tokens: new Map([[sha("tok_a_0123456789"), "caller-a"], [sha("tok_b_0123456789"), "caller-b"]]) };
  const post = async (token: string, id: number) => JSON.parse((await handleHttp(h.proxy, "POST", "/mcp", {
    "content-type": "application/json", authorization: "Bearer " + token, "mcp-protocol-version": "2026-07-28", "mcp-method": "tools/call",
    "mcp-name": TOOL }, Buffer.from(JSON.stringify(call(id, refundArgs()))), o)).body.toString());
  try {
    const first = await post("tok_a_0123456789", 1);
    h.fake.approve(first.result._meta.requisition.request_id);
    const other = await post("tok_b_0123456789", 1);
    assert.equal(other.result.isError, true, JSON.stringify(other));
    assert.equal(other.result._meta.requisition.status, "pending");
    assert.equal(h.up.executions.length, 0);
    const own = await post("tok_a_0123456789", 2); // control
    assert.equal(own.result.isError, false, JSON.stringify(own));
    assert.equal(h.up.executions.length, 1);
  } finally { await h.done(); }
});

test("a proposal stored by 0.2.0 (keyed on the act hash alone) is matched by no caller after the upgrade: the call asks again", async () => {
  const h = await harness();
  try {
    // what 0.2.0 left in the store: an approved request under the bare act hash
    const ah = actHash(ACT_TYPE, argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs()));
    const old = await h.gate.propose(ACT_TYPE, argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs()));
    assert.ok(h.store.openProposal(ah), "the old row is keyed on the act hash alone");
    h.fake.approve(old.requestId);
    for (const ctx of [A, B]) {
      const r = await h.proxy.handleMessage(call(5, refundArgs()), ctx);
      assert.equal(md(r).status, "pending", text(r));
      assert.notEqual(md(r).request_id, old.requestId, "the old row is not matched");
    }
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

test("Gate: proposals with a caller are kept per (caller, act_hash): the same caller finds its own, another caller files anew", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());
    const a1 = await h.gate.propose(ACT_TYPE, args, { caller: "caller-a" });
    const a2 = await h.gate.propose(ACT_TYPE, args, { caller: "caller-a" });
    assert.equal(a1.requestId, a2.requestId);
    h.fake.approve(a1.requestId);
    const b = await h.gate.propose(ACT_TYPE, args, { caller: "caller-b" });
    assert.notEqual(b.requestId, a1.requestId);
    assert.equal(b.status, "pending");
    assert.equal(b.filedNow, true);
  } finally { await h.done(); }
});
