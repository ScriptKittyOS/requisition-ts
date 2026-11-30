// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The approval names the act type, not the MCP tool. So one act type is reached through one tool: a second tool name
// bound to an act type already bound is refused when the registry is built. And the tool called upstream is the one
// the approval was asked for through: the proposal stores it, the execute stores it, and the proxy compares it before
// it executes and again before it forwards (a store written under another configuration never runs another tool).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { argumentsObject } from "../src/gate.ts";
import { idempotencyKey } from "../src/store.ts";
import { actHash } from "../src/canonical.ts";
import { ToolRegistry } from "../src/registry.ts";
import { McpProxy } from "../src/mcp/proxy.ts";
import { harness, call, inProcess, type Harness } from "./support/proxy-harness.ts";
import { ACT_TYPE, SEED_SCHEMA, TOOL, refundArgs } from "./support/clock.ts";

const OTHER = "payments_refund_send_PROD";
const ARGS = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());
const result = (r: { body: any }) => r.body.result;
const text = (r: { body: any }) => String(result(r).content?.[0]?.text);

/** The same deployment (proxy id, store, Requisition, upstream) configured with `tools` instead. */
function reconfigured(h: Harness, tools: Record<string, string>): McpProxy {
  const registry = new ToolRegistry();
  for (const [tool, actType] of Object.entries(tools)) registry.register(tool, actType, SEED_SCHEMA);
  return new McpProxy({ gate: h.gate, registry, upstream: inProcess(h.up), proxyId: "proxy-1", agentName: "refund-agent", session: "s-1", upstreamTimeoutMs: 2000 });
}

test("the registry refuses a second tool name bound to an act type already bound, naming both", () => {
  const r = new ToolRegistry();
  r.register(TOOL, ACT_TYPE, SEED_SCHEMA);
  assert.throws(() => r.register(OTHER, ACT_TYPE, SEED_SCHEMA),
    (e: any) => e.message.includes(OTHER) && e.message.includes(TOOL) && e.message.includes(ACT_TYPE));
  assert.equal(r.get(OTHER), null);
});

test("fromSeed refuses a tools map that binds two tool names to one act type", () => {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-tools-"));
  try {
    writeFileSync(join(dir, "seed.json"), JSON.stringify({ act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
    assert.throws(() => ToolRegistry.fromSeed(join(dir, "seed.json"), { [TOOL]: ACT_TYPE, [OTHER]: ACT_TYPE }), /one tool/);
    // control: one tool per act type
    assert.deepEqual(ToolRegistry.fromSeed(join(dir, "seed.json"), { [TOOL]: ACT_TYPE }).names(), [TOOL]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("an approval asked for through one tool is not used by a call of another tool on the same act type (a changed configuration)", async () => {
  const h = await harness();
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    h.fake.approve(result(first)._meta.requisition.request_id);
    const prod = reconfigured(h, { [OTHER]: ACT_TYPE });
    const r = await prod.handleMessage(call(2, refundArgs(), OTHER), h.ctx);
    assert.equal(result(r).isError, true, text(r));
    assert.match(text(r), /the tool did not run/);
    assert.deepEqual(h.up.executions.map((e) => e.name), [], "no tool ran on an approval asked for through another tool");
    assert.equal(h.fake.spent.size, 0, "the approval was not executed for the other tool");
    // control: the tool the approval was asked for through runs once
    const own = await h.proxy.handleMessage(call(3, refundArgs()), h.ctx);
    assert.equal(result(own).isError, false, text(own));
    assert.deepEqual(h.up.executions.map((e) => e.name), [TOOL]);
  } finally { await h.done(); }
});

test("an allow stored for one tool is not forwarded to another tool on the same act type (the retry under a changed configuration)", async () => {
  const h = await harness();
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    h.fake.approve(result(first)._meta.requisition.request_id);
    // the proxy received the allow for TOOL (JSON-RPC id 2) and stopped before forwarding
    const sanction = await h.gate.propose(ACT_TYPE, ARGS, { schema: h.proxy.o.registry.get(TOOL)!.schema, caller: h.proxy.proposalCaller("caller-a"), tool: TOOL });
    const key = idempotencyKey("requisition-ts/mcp-proxy", "proxy-1", "caller-a", 2, actHash(ACT_TYPE, ARGS));
    assert.equal((await h.gate.execute(sanction, ARGS, key)).allowed, true);
    const prod = reconfigured(h, { [OTHER]: ACT_TYPE });
    const r = await prod.handleMessage(call(2, refundArgs(), OTHER), h.ctx);
    assert.equal(result(r).isError, true, text(r));
    assert.deepEqual(h.up.executions.map((e) => e.name), []);
    // control: the retry through the tool it was approved for runs once
    const own = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(result(own).isError, false, text(own));
    assert.deepEqual(h.up.executions.map((e) => e.name), [TOOL]);
  } finally { await h.done(); }
});

test("control: tools on different act types register; the call through the tool the approval was asked for runs once", async () => {
  const r = new ToolRegistry();
  r.register(TOOL, ACT_TYPE, SEED_SCHEMA);
  r.register("other_tool", "payments.other", null);
  assert.deepEqual(r.names(), ["other_tool", TOOL]);
  const h = await harness();
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    h.fake.approve(result(first)._meta.requisition.request_id);
    const own = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(result(own).isError, false, text(own));
    assert.deepEqual(h.up.executions.map((e) => e.name), [TOOL]);
  } finally { await h.done(); }
});
