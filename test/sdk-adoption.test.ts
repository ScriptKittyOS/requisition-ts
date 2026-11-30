// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Requisition's act-hash lookup answers every open request of the principal: a request a proxy filed for one of its
// callers included. So the SDK used without a caller adopts an open request through it only when told to
// (`adoptOpenRequests: true`, off by default), and says once, when the Gate is built, that the principal must then not
// be shared with a proxy. Without it, a propose with no caller always files its own request. A proxy never takes a
// Gate that adopts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Client } from "../src/client.ts";
import { Gate, argumentsObject } from "../src/gate.ts";
import { KeyRegistry } from "../src/keys.ts";
import { ToolRegistry } from "../src/registry.ts";
import { McpProxy } from "../src/mcp/proxy.ts";
import { harness, call, inProcess, type Harness } from "./support/proxy-harness.ts";
import { ACT_TYPE, SEED_SCHEMA, TOOL, refundArgs } from "./support/clock.ts";

const A = { callerId: "caller-a", transport: "http" as const };
const ARGS = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());
const result = (r: { body: any }) => r.body.result;
const md = (r: { body: any }) => result(r)._meta?.requisition ?? {};
const text = (r: { body: any }) => String(result(r).content?.[0]?.text);

/** An SDK Gate on the harness's principal and store, as a separate program using the same credential would build it. */
function sdkGate(h: Harness, o: Record<string, unknown> = {}): Gate {
  const client = new Client({ baseUrl: h.fake.baseUrl, credential: h.fake.credential, principal: h.fake.principal, timeoutMs: 5000 });
  return new Gate(client, h.store, { approvalBaseUrl: "http://127.0.0.1:4000", keys: KeyRegistry.fromBytes(h.fake.keyFileBytes(), { acceptSigners: null }), clock: h.clock.fn, ...o } as any);
}

test("by default the SDK without a caller files its own request: it never adopts proxy caller A's approved request", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), A);
    const asked = md(first).request_id;
    h.fake.approve(asked);
    const warnings: string[] = [];
    const sdk = sdkGate(h, { warn: (m: string) => warnings.push(m) });
    const s = await sdk.propose(ACT_TYPE, ARGS);
    assert.notEqual(s.requestId, asked, "the SDK did not adopt caller A's request");
    assert.equal(s.status, "pending");
    assert.equal(s.filedNow, true);
    assert.deepEqual(warnings, [], "no warning without the opt-in");
    const a = await h.proxy.handleMessage(call(2, refundArgs()), A); // caller A's own retry still runs
    assert.equal(result(a).isError, false, text(a));
    assert.equal(h.up.executions.length, 1);
  } finally { await h.done(); }
});

test("control: with adoptOpenRequests: true the SDK adopts an open request of the principal", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), A);
    const s = await sdkGate(h, { adoptOpenRequests: true, warn: () => {} }).propose(ACT_TYPE, ARGS);
    assert.equal(s.requestId, md(first).request_id);
    assert.equal(s.filedNow, false);
  } finally { await h.done(); }
});

test("with adoptOpenRequests: true the Gate says once, at construction, that the principal must not be shared with a proxy", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), A);
    const asked = md(first).request_id;
    const warnings: string[] = [];
    const sdk = sdkGate(h, { adoptOpenRequests: true, warn: (m: string) => warnings.push(m) });
    assert.equal(warnings.length, 1, "one warning, at construction");
    assert.match(warnings[0], /adopt/);
    assert.match(warnings[0], /proxy/);
    const s = await sdk.propose(ACT_TYPE, ARGS);
    assert.equal(s.requestId, asked);
    await sdk.propose(ACT_TYPE, ARGS);
    assert.equal(warnings.length, 1, "said once");
  } finally { await h.done(); }
});

test("a proxy refuses a Gate that adopts open requests", async () => {
  const h = await harness();
  try {
    const registry = new ToolRegistry();
    registry.register(TOOL, ACT_TYPE, SEED_SCHEMA);
    const gate = sdkGate(h, { adoptOpenRequests: true, warn: () => {} });
    assert.throws(() => new McpProxy({ gate, registry, upstream: inProcess(h.up), proxyId: "proxy-1", agentName: "refund-agent", session: "s-1" }),
      /adopt/);
  } finally { await h.done(); }
});
