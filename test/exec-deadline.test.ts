// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// An allow is acted on only before its signed exec_not_after. Between the allow and the forward the proxy makes slow
// steps (the upstream's tool listing, up to the upstream timeout each); the deadline is checked again immediately
// before the single-use claim, after every one of them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { harness, call } from "./support/proxy-harness.ts";
import { refundArgs } from "./support/clock.ts";

const result = (r: { body: any }) => r.body.result;
const text = (r: { body: any }) => String(result(r).content?.[0]?.text);

test("exec_not_after passes while the upstream lists its tools after the allow: the tool does not run and the approval is not claimed", async () => {
  const h = await harness();
  try {
    h.up.ttl = false; // the listing carries no ttlMs: every definition lookup lists again
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    h.fake.approve(result(first)._meta.requisition.request_id);
    let late = 0;
    h.up.listHook = () => { if (h.fake.claims.size > 0 && late++ === 0) h.clock.advance(3600); }; // the first listing after the allow is slow
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(late > 0, true, "a listing was made after the allow");
    assert.equal(result(r).isError, true, text(r));
    assert.match(text(r), /exec_not_after/);
    assert.match(text(r), /the tool did not run/);
    assert.equal(h.up.executions.length, 0);
    const statement = [...h.fake.statements.keys()][0];
    assert.equal(h.store.get("ran", statement), null, "the approval was not claimed for a call that did not run");
  } finally { await h.done(); }
});

test("control: the same flow with the listings answered in time forwards the call once", async () => {
  const h = await harness();
  try {
    h.up.ttl = false;
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    h.fake.approve(result(first)._meta.requisition.request_id);
    let after = 0;
    h.up.listHook = () => { if (h.fake.claims.size > 0) { after++; h.clock.advance(5); } }; // slow, but inside the window
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.ok(after > 0);
    assert.equal(result(r).isError, false, text(r));
    assert.equal(h.up.executions.length, 1);
  } finally { await h.done(); }
});

test("Gate.claim itself refuses an allow whose exec_not_after has passed (the SDK's last check before acting)", async () => {
  const { argumentsObject } = await import("../src/gate.ts");
  const h = await harness();
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    h.fake.approve(result(first)._meta.requisition.request_id);
    const args = argumentsObject("refund-agent", "s-1", "payments.refund_send", refundArgs());
    const s = await h.gate.propose("payments.refund_send", args, { caller: h.proxy.proposalCaller("caller-a"), tool: "payments_refund_send" });
    const d = await h.gate.execute(s, args, "deadline-key");
    h.clock.advance(61);
    assert.throws(() => h.gate.claim(d, s, { tool: "payments_refund_send" }), (e: any) => e.name === "AllowExpired" && e.code === "exec_not_after_passed");
    assert.equal(h.store.get("ran", d.statementId), null);
  } finally { await h.done(); }
});
