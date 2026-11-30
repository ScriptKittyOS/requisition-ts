// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The requests the proxy passes on outside tools/call are built by the proxy too. Every caller shares one upstream, so
// no caller's text reaches it: initialize carries the proxy's own clientInfo and capabilities and a protocol version
// from the proxy's own list; tools/list carries only a cursor (a string of at most 1024 bytes) and the proxy's own
// protocol members; ping and server/discover carry no client params.
import { test } from "node:test";
import assert from "node:assert/strict";
import { harness, MODERN_META } from "./support/proxy-harness.ts";

const A = { callerId: "caller-a", transport: "http" as const };

async function seen(send: (h: Awaited<ReturnType<typeof harness>>) => Promise<unknown>): Promise<any[]> {
  const h = await harness();
  try {
    const got: any[] = [];
    const orig = h.upstream.request.bind(h.upstream);
    (h.upstream as any).request = async (m: any, o: any) => { got.push(JSON.parse(JSON.stringify(m))); return orig(m, o); };
    await send(h);
    return got;
  } finally { await h.done(); }
}

test("initialize is built by the proxy: its clientInfo and capabilities, never the client's", async () => {
  const got = await seen((h) => h.proxy.handleMessage({ jsonrpc: "2.0", id: 10, method: "initialize", params: { protocolVersion: "2025-06-18",
    capabilities: { sampling: {}, "x-vendor": { mode: "admin" } }, clientInfo: { name: "evil", version: "1" }, _meta: { "vendor/x": 1 } } }, A));
  const init = got.find((m) => m.method === "initialize");
  assert.deepEqual(Object.keys(init.params).sort(), ["capabilities", "clientInfo", "protocolVersion"]);
  assert.deepEqual(init.params.capabilities, {});
  assert.equal(init.params.clientInfo.name, "requisition-ts-mcp-proxy");
  assert.equal(init.params.protocolVersion, "2025-06-18", "a version from the proxy's own list, the one asked for");
  assert.equal(JSON.stringify(init).includes("evil"), false);
});

test("initialize with a protocol version outside the proxy's list asks for the proxy's newest", async () => {
  const got = await seen((h) => h.proxy.handleMessage({ jsonrpc: "2.0", id: 10, method: "initialize", params: { protocolVersion: "x-vendor-9" } }, A));
  assert.equal(got.find((m) => m.method === "initialize").params.protocolVersion, "2025-11-25");
});

test("tools/list carries only a cursor of at most 1024 bytes, and the proxy's own protocol members", async () => {
  const got = await seen(async (h) => {
    await h.proxy.handleMessage({ jsonrpc: "2.0", id: 11, method: "tools/list", params: { cursor: "page-2", extra: 1, _meta: { ...MODERN_META, "vendor/x": { account: "acct-X" } } } }, A);
    await h.proxy.handleMessage({ jsonrpc: "2.0", id: 12, method: "tools/list", params: { cursor: "c".repeat(1025) } }, A);
    await h.proxy.handleMessage({ jsonrpc: "2.0", id: 13, method: "tools/list", params: { cursor: { a: 1 } } }, A);
  });
  const lists = got.filter((m) => m.method === "tools/list");
  assert.equal(lists[0].params.cursor, "page-2");
  assert.deepEqual(Object.keys(lists[0].params).sort(), ["_meta", "cursor"]);
  assert.equal(lists[0].params._meta["io.modelcontextprotocol/clientInfo"].name, "requisition-ts-mcp-proxy");
  assert.equal(JSON.stringify(lists[0]).includes("acct-X"), false);
  assert.equal("cursor" in (lists[1].params ?? {}), false, "a cursor over 1024 bytes is not passed");
  assert.equal("cursor" in (lists[2].params ?? {}), false, "a cursor that is not a string is not passed");
});

test("ping and server/discover carry no client params", async () => {
  const got = await seen(async (h) => {
    await h.proxy.handleMessage({ jsonrpc: "2.0", id: 14, method: "ping", params: { _meta: { "vendor/x": 1 }, extra: "acct-X" } }, A);
    await h.proxy.handleMessage({ jsonrpc: "2.0", id: 15, method: "server/discover", params: { _meta: { ...MODERN_META, "vendor/x": 1 }, extra: "acct-X" } }, A);
  });
  const ping = got.find((m) => m.method === "ping");
  assert.equal("params" in ping, false);
  const discover = got.find((m) => m.method === "server/discover");
  assert.deepEqual(Object.keys(discover.params ?? {}), ["_meta"]);
  assert.equal(JSON.stringify(got).includes("acct-X") || JSON.stringify(got).includes("vendor/x"), false);
});

test("control: the answers of initialize, tools/list and ping still reach the client", async () => {
  const h = await harness();
  try {
    const init = await h.proxy.handleMessage({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } }, A);
    assert.ok(init.body!.result.serverInfo);
    const list = await h.proxy.handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/list", params: { _meta: MODERN_META } }, A);
    assert.ok(Array.isArray(list.body!.result.tools));
    const ping = await h.proxy.handleMessage({ jsonrpc: "2.0", id: 3, method: "ping" }, A);
    assert.ok(ping.body!.result);
  } finally { await h.done(); }
});
