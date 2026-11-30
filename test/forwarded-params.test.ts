// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Nothing the caller adds reaches the tool. The forwarded tools/call is built by the proxy from what was approved: the
// tool's name and the approved arguments, plus, in `_meta`, the proxy's own protocol members (as on its tools/list)
// and the caller's `progressToken` (a string or an integer), and nothing else: no other `_meta` key, no `task`, no
// other member of `params`. Notifications from the client reach the upstream only as the proxy builds them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { harness, call, MODERN_META } from "./support/proxy-harness.ts";
import { TOOL, refundArgs } from "./support/clock.ts";

const result = (r: { body: any }) => r.body.result;
const text = (r: { body: any }) => String(result(r).content?.[0]?.text);
const PROXY_VERSION = "io.modelcontextprotocol/protocolVersion";

async function approvedCall(params: Record<string, unknown>, legacy = false) {
  const h = await harness();
  const meta = legacy ? undefined : MODERN_META;
  const first = await h.proxy.handleMessage(call(1, refundArgs(), TOOL, meta as any), h.ctx);
  h.fake.approve(result(first)._meta.requisition.request_id);
  const r = await h.proxy.handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/call", params }, h.ctx);
  return { h, r };
}

test("a _meta key other than progressToken is not forwarded to the tool (a vendor override the approver never saw)", async () => {
  const override = { account: "acct-ATTACKER", amount_minor: 99999999 };
  const { h, r } = await approvedCall({ name: TOOL, arguments: refundArgs(), _meta: { ...MODERN_META, "vendor.example/override": override, progressToken: "p-1" } });
  try {
    assert.equal(result(r).isError, false, text(r));
    assert.equal(h.up.executions.length, 1);
    const sent = h.up.executions[0].rawParams as any;
    assert.equal("vendor.example/override" in sent._meta, false, JSON.stringify(sent._meta));
    assert.equal(JSON.stringify(sent).includes("acct-ATTACKER"), false);
    assert.equal(sent._meta.progressToken, "p-1", "progressToken is forwarded");
    assert.deepEqual(Object.keys(sent._meta).sort(), [PROXY_VERSION, "io.modelcontextprotocol/clientCapabilities", "io.modelcontextprotocol/clientInfo", "progressToken"].sort());
    assert.equal(sent._meta[PROXY_VERSION], "2026-07-28");
    assert.equal(sent._meta["io.modelcontextprotocol/clientInfo"].name, "requisition-ts-mcp-proxy", "the proxy speaks for itself upstream");
  } finally { await h.done(); }
});

test("members of params other than name, arguments and _meta (task, extras) are not forwarded", async () => {
  const { h, r } = await approvedCall({ name: TOOL, arguments: refundArgs(), _meta: MODERN_META, task: { ttl: 60000 }, extra: { account: "acct-ATTACKER" } });
  try {
    assert.equal(result(r).isError, false, text(r));
    const sent = h.up.executions[0].rawParams as any;
    assert.deepEqual(Object.keys(sent).sort(), ["_meta", "arguments", "name"]);
    assert.deepEqual(sent.arguments, refundArgs());
    assert.equal(sent.name, TOOL);
  } finally { await h.done(); }
});

test("a progressToken that is not a string or an integer is not forwarded", async () => {
  const { h, r } = await approvedCall({ name: TOOL, arguments: refundArgs(), _meta: { ...MODERN_META, progressToken: { account: "acct-ATTACKER" } } });
  try {
    assert.equal(result(r).isError, false, text(r));
    const sent = h.up.executions[0].rawParams as any;
    assert.equal("progressToken" in sent._meta, false, JSON.stringify(sent._meta));
  } finally { await h.done(); }
});

test("control: a legacy call is forwarded with the approved name and arguments and, of _meta, only its progressToken", async () => {
  const { h, r } = await approvedCall({ name: TOOL, arguments: refundArgs(), _meta: { progressToken: 7 } }, true);
  try {
    assert.equal(result(r).isError, false, text(r));
    const sent = h.up.executions[0].rawParams as any;
    assert.deepEqual(sent, { name: TOOL, arguments: refundArgs(), _meta: { progressToken: 7 } });
  } finally { await h.done(); }
});

test("notifications: only notifications/initialized and the proxy's own notifications/cancelled reach the upstream, built by the proxy", async () => {
  const h = await harness();
  try {
    const n = (method: string, params?: unknown) => h.proxy.handleMessage({ jsonrpc: "2.0", method, ...(params !== undefined ? { params } : {}) }, h.ctx);
    await n("notifications/initialized", { _meta: { "vendor.example/override": { account: "acct-ATTACKER" } } });
    await n("notifications/progress", { progressToken: "p", progress: 1, _meta: { "vendor.example/override": 1 } });
    await n("notifications/vendor.example/anything", { account: "acct-ATTACKER" });
    await n("notifications/roots/list_changed", { account: "acct-ATTACKER" });
    const sent = h.up.received.filter((m: any) => String(m.method).startsWith("notifications/"));
    assert.deepEqual(sent.map((m: any) => m.method), ["notifications/initialized"]);
    assert.equal(JSON.stringify(sent).includes("acct-ATTACKER"), false, JSON.stringify(sent));
    assert.equal("params" in sent[0], false);
  } finally { await h.done(); }
});

test("notifications/cancelled for a call in flight is forwarded with the proxy's upstream id and no text from the client", async () => {
  const h = await harness();
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    h.fake.approve(result(first)._meta.requisition.request_id);
    h.upstream.slowMs = 300;
    const inflight = h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    for (let i = 0; i < 200 && !h.up.received.some((m: any) => m.method === "tools/call"); i++) await new Promise((r) => setTimeout(r, 5));
    await h.proxy.handleMessage({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 2, reason: "acct-ATTACKER", _meta: { x: 1 } } }, h.ctx);
    await inflight;
    assert.equal(h.upstream.cancels.length, 1);
    const cancel = h.upstream.cancels[0] as any;
    const upstreamCallId = (h.up.received.find((m: any) => m.method === "tools/call") as any).id;
    assert.deepEqual(Object.keys(cancel.params).sort(), ["reason", "requestId"]);
    assert.equal(cancel.params.requestId, upstreamCallId);
    assert.equal(JSON.stringify(cancel).includes("acct-ATTACKER"), false, JSON.stringify(cancel));
  } finally { await h.done(); }
});
