// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// src/mcp/http.ts, src/mcp/stdio.ts, src/mcp/upstream.ts and the bin: the 2026-07-28 transport rules
// (streamable-http and stdio pages, fetched 2026-11-10) and the end-to-end refund over each.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { PassThrough } from "node:stream";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { handleHttp, startHttp, decodeHeaderValue, encodeHeaderValue, type HttpOptions } from "../src/mcp/http.ts";
import { serveStdio } from "../src/mcp/stdio.ts";
import { HttpUpstream, StdioUpstream } from "../src/mcp/upstream.ts";
import { harness, call, MODERN_META } from "./support/proxy-harness.ts";
const pendingId = (r: any) => r.body.result._meta.requisition.request_id as string;
import { FakeRequisition } from "./support/fake-requisition.ts";
import { FakeUpstream } from "./support/fake-upstream.ts";
import { ACT_TYPE, SEED_SCHEMA, TOOL, refundArgs } from "./support/clock.ts";
import { ROOT } from "./support/vectors.ts";

const TOKEN = "tok_caller_a_0123456789";
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const opts = (): HttpOptions => ({ tokens: new Map([[sha(TOKEN), "caller-a"]]), allowedOrigins: ["http://localhost:3000"] });
const modernHeaders = (method: string, name?: string): Record<string, string> => ({
  "content-type": "application/json", accept: "application/json, text/event-stream", authorization: "Bearer " + TOKEN,
  "mcp-protocol-version": "2026-07-28", "mcp-method": method, ...(name !== undefined ? { "mcp-name": name } : {}),
});
const body = (o: unknown) => Buffer.from(JSON.stringify(o));
const json = (a: { body: Buffer }) => JSON.parse(a.body.toString());

test("header value encoding follows the spec's table (plain, non-ASCII, padded, newline, sentinel-looking)", () => {
  assert.equal(encodeHeaderValue("us-west1"), "us-west1");
  assert.equal(encodeHeaderValue("Hello, 世界"), "=?base64?SGVsbG8sIOS4lueVjA==?=");
  assert.equal(encodeHeaderValue(" padded "), "=?base64?IHBhZGRlZCA=?=");
  assert.equal(encodeHeaderValue("line1\nline2"), "=?base64?bGluZTEKbGluZTI=?=");
  assert.equal(encodeHeaderValue("=?base64?literal?="), "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=");
  assert.equal(decodeHeaderValue("=?base64?SGVsbG8sIOS4lueVjA==?="), "Hello, 世界");
  assert.equal(decodeHeaderValue("plain"), "plain");
  assert.equal(decodeHeaderValue(undefined), null);
  assert.equal(decodeHeaderValue("=?base64?!!!?="), null);
});

test("HTTP: no bearer token, or an unknown one, is 401 and nothing is proposed", async () => {
  const h = await harness();
  try {
    const { authorization: _a, ...noAuth } = modernHeaders("tools/call", TOOL);
    assert.equal((await handleHttp(h.proxy, "POST", "/mcp", noAuth, body(call(1, refundArgs())), opts())).status, 401);
    const wrong = { ...modernHeaders("tools/call", TOOL), authorization: "Bearer nope" };
    assert.equal((await handleHttp(h.proxy, "POST", "/mcp", wrong, body(call(1, refundArgs())), opts())).status, 401);
    assert.equal(h.fake.calls.length, 0);
  } finally { await h.done(); }
});

test("HTTP: a missing or mismatched MCP-Protocol-Version, Mcp-Method or Mcp-Name is 400 -32020", async () => {
  const h = await harness();
  try {
    const cases: Array<Record<string, string>> = [
      (({ "mcp-protocol-version": _v, ...rest }) => rest)(modernHeaders("tools/call", TOOL)),
      { ...modernHeaders("tools/call", TOOL), "mcp-protocol-version": "2025-11-25" },
      { ...modernHeaders("tools/list", TOOL) },
      (({ "mcp-name": _n, ...rest }) => rest)(modernHeaders("tools/call", TOOL)),
      modernHeaders("tools/call", "other_tool"),
    ];
    for (const headers of cases) {
      const a = await handleHttp(h.proxy, "POST", "/mcp", headers, body(call(1, refundArgs())), opts());
      assert.equal(a.status, 400, JSON.stringify(headers));
      assert.equal(json(a).error.code, -32020);
    }
    assert.equal(h.fake.calls.length, 0);
  } finally { await h.done(); }
});

test("HTTP: an integer outside +-(2^53-1) in the arguments reaches intake (malformed_member); as the id it is an invalid request", async () => {
  const h = await harness();
  try {
    const text = JSON.stringify(call(1, refundArgs())).replace('"amount_minor":1250', '"amount_minor":9007199254740993');
    const a = await handleHttp(h.proxy, "POST", "/mcp", modernHeaders("tools/call", TOOL), Buffer.from(text), opts());
    assert.equal(a.status, 200, a.body.toString());
    assert.equal(json(a).result.isError, true);
    assert.match(json(a).result.content[0].text, /\(malformed_member at args\.amount_minor\)/);
    const idText = JSON.stringify(call(1, refundArgs())).replace('"id":1', '"id":9007199254740992');
    const b = await handleHttp(h.proxy, "POST", "/mcp", modernHeaders("tools/call", TOOL), Buffer.from(idText), opts());
    assert.equal(json(b).error.code, -32600, b.body.toString());
    assert.match(json(b).error.message, /string or integer id/);
    assert.equal(h.fake.calls.length, 0);
  } finally { await h.done(); }
});

test("HTTP: a base64-sentinel Mcp-Name is decoded before comparing", async () => {
  const h = await harness();
  try {
    const a = await handleHttp(h.proxy, "POST", "/mcp", modernHeaders("tools/call", "=?base64?" + Buffer.from(TOOL).toString("base64") + "?="), body(call(1, refundArgs())), opts());
    assert.equal(a.status, 200);
    assert.equal(json(a).result._meta.requisition.status, "pending");
  } finally { await h.done(); }
});

test("HTTP: an unsupported modern version is 400 -32022 with data.supported", async () => {
  const h = await harness();
  try {
    const meta = { ...MODERN_META, "io.modelcontextprotocol/protocolVersion": "2099-01-01" };
    const a = await handleHttp(h.proxy, "POST", "/mcp", { ...modernHeaders("tools/list"), "mcp-protocol-version": "2099-01-01" },
      body({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: meta } }), opts());
    assert.equal(a.status, 400);
    assert.equal(json(a).error.code, -32022);
    assert.ok(json(a).error.data.supported.includes("2026-07-28"));
  } finally { await h.done(); }
});

test("HTTP: GET/DELETE 405, a foreign Origin 403, a wrong content type 415, an oversize body 413, bad JSON 400 -32700, a notification 202", async () => {
  const h = await harness();
  try {
    const o = opts();
    assert.equal((await handleHttp(h.proxy, "GET", "/mcp", modernHeaders("tools/list"), Buffer.alloc(0), o)).status, 405);
    assert.equal((await handleHttp(h.proxy, "DELETE", "/mcp", modernHeaders("tools/list"), Buffer.alloc(0), o)).status, 405);
    assert.equal((await handleHttp(h.proxy, "POST", "/mcp", { ...modernHeaders("tools/list"), origin: "http://evil.example" }, body({}), o)).status, 403);
    assert.equal((await handleHttp(h.proxy, "POST", "/mcp", { ...modernHeaders("tools/list"), "content-type": "text/plain" }, body({}), o)).status, 415);
    assert.equal((await handleHttp(h.proxy, "POST", "/mcp", modernHeaders("tools/list"), Buffer.alloc((1 << 20) + 1, 32), o)).status, 413);
    const bad = await handleHttp(h.proxy, "POST", "/mcp", modernHeaders("tools/list"), Buffer.from("{"), o);
    assert.equal(bad.status, 400);
    assert.equal(json(bad).error.code, -32700);
    const note = await handleHttp(h.proxy, "POST", "/mcp", modernHeaders("notifications/cancelled"), body({ jsonrpc: "2.0", method: "notifications/cancelled", params: {} }), o);
    assert.equal(note.status, 202);
    assert.equal(note.body.length, 0);
  } finally { await h.done(); }
});

test("HTTP: an Mcp-Session-Id is ignored, never minted or echoed; an unknown modern method is 404 -32601", async () => {
  const h = await harness();
  try {
    const a = await handleHttp(h.proxy, "POST", "/mcp", { ...modernHeaders("tools/list"), "mcp-session-id": "abc" },
      body({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: MODERN_META } }), opts());
    assert.equal(a.status, 200);
    assert.equal(Object.keys(a.headers).map((k) => k.toLowerCase()).includes("mcp-session-id"), false);
    const u = await handleHttp(h.proxy, "POST", "/mcp", modernHeaders("nope/nothing"), body({ jsonrpc: "2.0", id: 2, method: "nope/nothing", params: { _meta: MODERN_META } }), opts());
    assert.equal(u.status, 404);
    assert.equal(json(u).error.code, -32601);
  } finally { await h.done(); }
});

test("HTTP end to end over sockets: the approved refund is forwarded once to an HTTP upstream with the 2026-07-28 headers", async () => {
  const h = await harness();
  const up = new FakeUpstream();
  const upUrl = await up.startHttp();
  const { McpProxy } = await import("../src/mcp/proxy.ts");
  const { ToolRegistry } = await import("../src/registry.ts");
  const registry = new ToolRegistry();
  registry.register(TOOL, ACT_TYPE, SEED_SCHEMA);
  const proxy = new McpProxy({ gate: h.gate, registry, upstream: new HttpUpstream(upUrl, { timeoutMs: 2000 }), proxyId: "proxy-1", agentName: "refund-agent", session: "s-1" });
  const server = await startHttp(proxy, { ...opts(), host: "127.0.0.1", port: 0 });
  try {
    const post = async (id: number) => (await (await fetch(server.url, { method: "POST", headers: modernHeaders("tools/call", TOOL), body: JSON.stringify(call(id, refundArgs())) })).json()) as any;
    const first = await post(1);
    h.fake.approve(first.result._meta.requisition.request_id);
    const second = await post(2);
    assert.equal(second.result.isError, false, JSON.stringify(second));
    assert.equal(up.executions.length, 1);
    assert.equal(up.lastHeaders!["mcp-method"], "tools/call");
    assert.equal(up.lastHeaders!["mcp-name"], TOOL);
    assert.equal(up.lastHeaders!["mcp-protocol-version"], "2026-07-28");
    assert.match(String(up.lastHeaders!["accept"]), /text\/event-stream/);
  } finally {
    await server.close();
    await up.stop();
    await h.done();
  }
});

test("stdio: one message per line in and out; a bad line is -32700 with a null id; output lines are single-line JSON", async () => {
  const h = await harness();
  try {
    const input = new PassThrough(), output = new PassThrough();
    const lines: string[] = [];
    output.on("data", (d: Buffer) => lines.push(...d.toString().split("\n").filter(Boolean)));
    const served = serveStdio(h.proxy, input, output, { callerId: "local" });
    input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: MODERN_META } }) + "\n");
    input.write("{not json\n");
    input.write(JSON.stringify(call(2, refundArgs({ reason: "line\nbreak" }))) + "\n");
    input.end();
    await served;
    assert.equal(lines.length, 3);
    const parsed = lines.map((l) => JSON.parse(l));
    const byId = (id: unknown) => parsed.find((p) => p.id === id);
    assert.ok(Array.isArray(byId(1).result.tools));
    assert.equal(byId(null).error.code, -32700);
    assert.equal(byId(2).result.isError, true, "a newline in an argument is refused at intake (forbidden_character)");
  } finally { await h.done(); }
});

test("stdio end to end: the bin proxies a stdio upstream; the approved refund runs once; stdout carries only MCP messages", async () => {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-bin-"));
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null } });
  await fake.start();
  try {
    const log = join(dir, "executions.log");
    writeFileSync(join(dir, "credential"), fake.credential, { mode: 0o600 });
    writeFileSync(join(dir, "keys.json"), fake.keyFileBytes());
    writeFileSync(join(dir, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
    writeFileSync(join(dir, "config.json"), JSON.stringify({
      requisition: { url: fake.baseUrl, credential_file: join(dir, "credential"), principal: fake.principal, keys_file: join(dir, "keys.json"), accept_signers: ["dev"], require_pq: false, approval_base_url: "http://127.0.0.1:4000" },
      store: join(dir, "store.db"), allow_single_instance_store: true, seed: join(dir, "seed.json"), tools: { [TOOL]: ACT_TYPE },
      agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", caller_id: "local",
      upstream: { command: process.execPath, args: [join(ROOT, "test", "support", "fake-upstream-stdio.ts")], env: { FAKE_UPSTREAM_LOG: log } },
    }));
    const child = spawn(process.execPath, [join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", join(dir, "config.json"), "--stdio"], { stdio: ["pipe", "pipe", "pipe"] });
    const out = createInterface({ input: child.stdout });
    const replies: any[] = [];
    const waiting: Array<(v: any) => void> = [];
    out.on("line", (l) => { const v = JSON.parse(l); const w = waiting.shift(); if (w) w(v); else replies.push(v); });
    const exited = new Promise<number | null>((r) => child.on("close", (code) => r(code))); // "close": every line the command wrote has been read
    const ask = (msg: unknown) => new Promise<any>((resolve, reject) => {
      waiting.push(resolve);
      child.stdin.write(JSON.stringify(msg) + "\n");
      exited.then((code) => reject(new Error(`proxy exited ${code}`)));
    });
    const first = await ask(call(1, refundArgs()));
    fake.approve(first.result._meta.requisition.request_id);
    const second = await ask(call(2, refundArgs()));
    assert.equal(second.result.isError, false, JSON.stringify(second));
    child.stdin.end();
    assert.equal(await exited, 0);
    assert.equal(existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").length : 0, 1);
    assert.equal(replies.length, 0, "no unsolicited stdout lines");
  } finally {
    await fake.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("StdioUpstream: requests are correlated by id over one child process", async () => {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-up-"));
  try {
    const up = new StdioUpstream(process.execPath, [join(ROOT, "test", "support", "fake-upstream-stdio.ts")], { env: { FAKE_UPSTREAM_LOG: join(dir, "log") } });
    const [a, b] = await Promise.all([
      up.request({ jsonrpc: "2.0", id: "a", method: "tools/list", params: { _meta: MODERN_META } }),
      up.request({ jsonrpc: "2.0", id: "b", method: "server/discover", params: { _meta: MODERN_META } }),
    ]);
    assert.equal(a!.id, "a");
    assert.ok(Array.isArray(a!.result.tools));
    assert.equal(b!.id, "b");
    await up.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// --- x-mcp-header, SSE and node:sqlite over the transports ------------------------------------------------------------------------------------------

async function httpProxyOver(up: FakeUpstream, h: Awaited<ReturnType<typeof harness>>) {
  const upUrl = await up.startHttp();
  const { McpProxy } = await import("../src/mcp/proxy.ts");
  const { ToolRegistry } = await import("../src/registry.ts");
  const registry = new ToolRegistry();
  registry.register(TOOL, ACT_TYPE, SEED_SCHEMA);
  return new McpProxy({ gate: h.gate, registry, upstream: new HttpUpstream(upUrl, { timeoutMs: 2000 }), proxyId: "proxy-1",
    agentName: "refund-agent", session: "s-1", upstreamTimeoutMs: 2000 });
}

test("x-mcp-header downstream: with x-mcp-header on currency, a missing or mismatched Mcp-Param-Currency is 400 -32020 and nothing is proposed", async () => {
  const h = await harness();
  const up = new FakeUpstream();
  up.annotate = { currency: "Currency", amount_minor: "Amount" };
  const proxy = await httpProxyOver(up, h);
  try {
    for (const extra of [{}, { "mcp-param-currency": "EUR", "mcp-param-amount": "1250" }, { "mcp-param-currency": "USD", "mcp-param-amount": "1251" }] as Array<Record<string, string>>) {
      const a = await handleHttp(proxy, "POST", "/mcp", { ...modernHeaders("tools/call", TOOL), ...extra }, body(call(1, refundArgs())), opts());
      assert.equal(a.status, 400, JSON.stringify(extra));
      assert.equal(json(a).error.code, -32020);
    }
    assert.equal(h.fake.calls.length, 0);
    const ok = await handleHttp(proxy, "POST", "/mcp", { ...modernHeaders("tools/call", TOOL), "mcp-param-currency": "USD", "mcp-param-amount": "1250" }, body(call(1, refundArgs())), opts());
    assert.equal(ok.status, 200);
    assert.equal(json(ok).result._meta.requisition.status, "pending");
  } finally { await up.stop(); await h.done(); }
});

test("x-mcp-header upstream: the forwarded call carries every annotated parameter as Mcp-Param-*", async () => {
  const h = await harness();
  const up = new FakeUpstream();
  up.annotate = { currency: "Currency", account: "Account" };
  const proxy = await httpProxyOver(up, h);
  try {
    h.fake.approve(pendingId(await proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    const r = await proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, false, JSON.stringify(r.body));
    assert.equal(up.lastHeaders!["mcp-param-currency"], "USD");
    assert.equal(up.lastHeaders!["mcp-param-account"], "acct-7781");
  } finally { await up.stop(); await h.done(); }
});

test("an SSE answer (a progress event, then the result) is read; the call runs once and its result is recorded", async () => {
  const h = await harness();
  const up = new FakeUpstream();
  up.sse = "ok";
  const proxy = await httpProxyOver(up, h);
  try {
    h.fake.approve(pendingId(await proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    const r = await proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, false, JSON.stringify(r.body));
    assert.match(r.body!.result.content[0].text, /^ran payments_refund_send/);
    const again = await proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(again.body!.result._meta.requisition.replayed, true);
    assert.equal(up.executions.length, 1);
  } finally { await up.stop(); await h.done(); }
});

test("a stream that breaks after forwarding is 'forwarded; outcome unknown' (never 'did not run') and is never forwarded again", async () => {
  const h = await harness();
  const up = new FakeUpstream();
  up.sse = "break";
  const proxy = await httpProxyOver(up, h);
  try {
    h.fake.approve(pendingId(await proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    const r = await proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true);
    assert.match(r.body!.result.content[0].text, /forwarded/);
    assert.match(r.body!.result.content[0].text, /unknown/);
    assert.doesNotMatch(r.body!.result.content[0].text, /did not run/);
    up.sse = null;
    await proxy.handleMessage(call(2, refundArgs()), h.ctx);
    await proxy.handleMessage(call(3, refundArgs()), h.ctx);
    assert.equal(up.executions.length, 1);
  } finally { await up.stop(); await h.done(); }
});

test("a Node without node:sqlite (--no-experimental-sqlite) stops the proxy at startup, exit 78", async () => {
  const child = spawn(process.execPath, ["--no-experimental-sqlite", join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", "/nonexistent.json", "--stdio"], { stdio: ["pipe", "pipe", "pipe"] });
  let err = "";
  child.stderr.on("data", (d: Buffer) => (err += d.toString()));
  const code = await new Promise<number | null>((r) => child.on("close", (c) => r(c))); // "close": stderr has been read to its end
  assert.equal(code, 78, err);
  assert.match(err, /sqlite/i);
});

// --- answer order, CRLF split across chunks, HTTP disconnect ----------------------------------------------------------
import { createServer } from "node:http";

test("stdio answers are not held in input order: a slow forwarded call does not delay a later tools/list", async () => {
  const h = await harness();
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    h.upstream.slowMs = 400;
    const input = new PassThrough(), output = new PassThrough();
    const order: unknown[] = [];
    output.on("data", (d: Buffer) => d.toString().split("\n").filter(Boolean).forEach((l) => order.push(JSON.parse(l).id)));
    const served = serveStdio(h.proxy, input, output, { callerId: "caller-a" });
    input.write(JSON.stringify(call(2, refundArgs())) + "\n");
    await new Promise((r) => setTimeout(r, 30));
    input.write(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list", params: { _meta: MODERN_META } }) + "\n");
    input.end();
    await served;
    assert.deepEqual(order, [3, 2]);
  } finally { await h.done(); }
});

test("an SSE answer whose CRLF is split across two chunks is read correctly (no false 'outcome unknown')", async () => {
  const reply = { jsonrpc: "2.0", id: "u1", result: { content: [{ type: "text", text: "ok" }], isError: false } };
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", async () => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      // one event whose JSON spans two data lines, every CRLF split across chunks
      const text = JSON.stringify(reply);
      const cut = text.indexOf('"id"');
      res.write("event: message\r");
      await new Promise((r) => setTimeout(r, 30));
      res.write("\ndata: " + text.slice(0, cut) + "\r");
      await new Promise((r) => setTimeout(r, 30));
      res.write("\ndata: " + text.slice(cut) + "\r");
      await new Promise((r) => setTimeout(r, 30));
      res.end("\n\r\n");
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    const up = new HttpUpstream(`http://127.0.0.1:${(server.address() as { port: number }).port}/mcp`, { timeoutMs: 2000 });
    const got = await up.request({ jsonrpc: "2.0", id: "u1", method: "tools/call", params: { name: TOOL, arguments: {}, _meta: MODERN_META } });
    assert.equal(JSON.stringify(got), JSON.stringify(reply));
  } finally {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test("an HTTP client that disconnects during a forwarded call cancels it: the cancel is forwarded, the outcome unknown, never forwarded again", async () => {
  const h = await harness();
  const up = new FakeUpstream();
  up.delayMs = 400;
  const proxy = await httpProxyOver(up, h);
  const server = await startHttp(proxy, { ...opts(), host: "127.0.0.1", port: 0 });
  try {
    const post = (id: number, signal?: AbortSignal) => fetch(server.url, { method: "POST", headers: modernHeaders("tools/call", TOOL), body: JSON.stringify(call(id, refundArgs())), signal });
    const first = (await (await post(1)).json()) as any;
    h.fake.approve(first.result._meta.requisition.request_id);
    const controller = new AbortController();
    const inflight = post(2, controller.signal).catch(() => null);
    await new Promise((r) => setTimeout(r, 100));
    controller.abort();
    await inflight;
    await new Promise((r) => setTimeout(r, 500));
    assert.ok(up.received.some((m: any) => m.method === "notifications/cancelled"), "the cancel reached the upstream");
    const again = (await (await post(2)).json()) as any;
    assert.equal(again.result.isError, true);
    assert.match(again.result.content[0].text, /forwarded/);
    assert.equal(up.executions.length, 1);
  } finally {
    await server.close();
    await up.stop();
    await h.done();
  }
});
