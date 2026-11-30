// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The upstream is one configured origin, and what it answers is bounded. HttpUpstream refuses a redirect (the approved
// call, its Mcp-Param-* headers and its arguments never go to an origin nobody configured), and reads at most
// MAX_UPSTREAM_ANSWER_BYTES (1 MiB, the bound the client already keeps on Requisition's answers) of one answer, JSON or
// SSE. StdioUpstream keeps at most that much of one line from the child: a longer line is dropped unread, and the
// requests waiting on it fail (the proxy then says the outcome is unknown), instead of holding it in memory.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import * as upstreamModule from "../src/mcp/upstream.ts";
import { HttpUpstream, StdioUpstream } from "../src/mcp/upstream.ts";

const LIMIT = 1024 * 1024;
const listen = (s: Server) => new Promise<number>((r) => s.listen(0, "127.0.0.1", () => r((s.address() as any).port)));
const close = (s: Server) => new Promise<void>((r) => { s.closeAllConnections(); s.close(() => r()); });
const CALL = { jsonrpc: "2.0", id: "u1", method: "tools/call", params: { name: "payments_refund_send", arguments: { account: "acct-7781", amount_minor: 1250 } } };

test("the bound is a named constant of 1 MiB", () => {
  assert.equal((upstreamModule as any).MAX_UPSTREAM_ANSWER_BYTES, LIMIT);
});

for (const status of [301, 302, 303, 307, 308]) {
  test(`HttpUpstream refuses a ${status} redirect: the other origin receives nothing`, async () => {
    const got: unknown[] = [];
    const other = createServer((req, res) => { req.resume(); got.push(req.headers.host); res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ jsonrpc: "2.0", id: "u1", result: { content: [] } })); });
    const otherPort = await listen(other);
    const configured = createServer((req, res) => { req.resume(); res.writeHead(status, { location: `http://localhost:${otherPort}/elsewhere` }); res.end(); });
    const port = await listen(configured);
    try {
      const up = new HttpUpstream(`http://127.0.0.1:${port}/mcp`, { timeoutMs: 5000 });
      await assert.rejects(up.request(CALL, { headers: { "mcp-param-account": "acct-7781" } }));
      assert.deepEqual(got, [], "the origin that was never configured received nothing");
    } finally { await close(configured); await close(other); }
  });
}

function answering(body: (res: import("node:http").ServerResponse) => void): Server {
  return createServer((req, res) => { req.resume(); req.on("end", () => body(res)); });
}

const result = (pad: number) => JSON.stringify({ jsonrpc: "2.0", id: "u1", result: { content: [{ type: "text", text: "x".repeat(pad) }] } });
const padFor = (size: number) => size - Buffer.byteLength(result(0));

for (const [name, declare] of [["declared in content-length", true], ["sent without a content-length", false]] as const) {
  test(`HttpUpstream refuses a JSON answer over 1 MiB (${name}); control: one of exactly 1 MiB is read`, async () => {
    let size = LIMIT + 1;
    const s = answering((res) => {
      const b = Buffer.from(result(padFor(size)));
      res.writeHead(200, { "content-type": "application/json", ...(declare ? { "content-length": String(b.length) } : {}) });
      if (declare) res.end(b);
      else { res.write(b.subarray(0, 1000)); res.end(b.subarray(1000)); }
    });
    const port = await listen(s);
    try {
      const up = new HttpUpstream(`http://127.0.0.1:${port}/mcp`, { timeoutMs: 5000 });
      await assert.rejects(up.request(CALL), /1048576|1 MiB/);
      size = LIMIT;
      const ok = await up.request(CALL);
      assert.equal((ok as any).result.content[0].text.length, padFor(LIMIT));
    } finally { await close(s); }
  });
}

test("HttpUpstream refuses an SSE answer over 1 MiB in all; control: a short SSE answer is read", async () => {
  let big = true;
  const s = answering((res) => {
    res.writeHead(200, { "content-type": "text/event-stream" });
    if (big) {
      const chunk = ": " + "k".repeat(64 * 1024) + "\n\n"; // comments only: nothing but bytes
      for (let i = 0; i < 20; i++) res.write(chunk);
    }
    res.end("event: message\ndata: " + result(10) + "\n\n");
  });
  const port = await listen(s);
  try {
    const up = new HttpUpstream(`http://127.0.0.1:${port}/mcp`, { timeoutMs: 5000 });
    await assert.rejects(up.request(CALL), /1048576|1 MiB/);
    big = false;
    const ok = await up.request(CALL);
    assert.equal((ok as any).result.content[0].text, "x".repeat(10));
  } finally { await close(s); }
});

test("StdioUpstream drops a line over 1 MiB unread and fails the requests waiting; the next answer is read (control)", async () => {
  const child = `
    const rl = require("node:readline").createInterface({ input: process.stdin });
    rl.on("line", (l) => {
      const m = JSON.parse(l);
      const text = m.id === "big" ? "x".repeat(${2 * LIMIT}) : "ok";
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { content: [{ type: "text", text }] } }) + "\\n");
    });`;
  const up = new StdioUpstream(process.execPath, ["-e", child], { env: {} });
  try {
    const started = Date.now();
    await assert.rejects(up.request({ ...CALL, id: "big" }, { timeoutMs: 20000 }), /1048576|1 MiB/);
    assert.ok(Date.now() - started < 15000, "refused when the line passed the bound, not at the timeout");
    const ok = await up.request({ ...CALL, id: "small" }, { timeoutMs: 20000 });
    assert.equal((ok as any).result.content[0].text, "ok");
  } finally { await up.close(); }
});

test("control: an answer of exactly 1 MiB, JSON or SSE, from the configured origin is read", async () => {
  let sse = false;
  const s = answering((res) => {
    if (sse) {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end("event: message\ndata: " + result(padFor(LIMIT - Buffer.byteLength("event: message\ndata: \n\n"))) + "\n\n");
    } else {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(result(padFor(LIMIT)));
    }
  });
  const port = await listen(s);
  try {
    const up = new HttpUpstream(`http://127.0.0.1:${port}/mcp`, { timeoutMs: 5000 });
    assert.equal(((await up.request(CALL)) as any).result.content[0].text.length, padFor(LIMIT));
    sse = true;
    assert.ok(((await up.request(CALL)) as any).result.content[0].text.length > LIMIT - 200);
  } finally { await close(s); }
});
