// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// A fake upstream MCP server (the tool the proxy guards), modern 2026-07-28 and legacy, for tests only.
// It counts every tool execution and, at the moment a tool runs, calls `observe` so a test can check
// what the proxy's store already holds (persist-before-effect is observed, not assumed).
// Runnable three ways: in process (`handle`), over HTTP (`startHttp`), and as a stdio child
// (test/support/fake-upstream-stdio.ts, executions appended to FAKE_UPSTREAM_LOG).

import { createServer, type Server } from "node:http";
import { appendFileSync } from "node:fs";

type Json = Record<string, any>;

export const TOOLS = [
  {
    name: "payments_refund_send",
    title: "Send a refund",
    description: "Refund a customer's payment.",
    inputSchema: {
      type: "object",
      properties: {
        amount_minor: { type: "integer" }, currency: { type: "string" }, account: { type: "string" }, reason: { type: "string" },
      },
      required: ["amount_minor", "currency", "account", "reason"],
    },
  },
  { name: "other_tool", description: "Not registered with Requisition.", inputSchema: { type: "object" } },
];

export type Execution = { name: string; arguments: unknown; rawParams: unknown; observed?: unknown };

export class FakeUpstream {
  executions: Execution[] = [];
  observe: ((exec: Execution) => unknown) | null = null;
  respondWith: ((params: Json) => Json) | null = null; // override a tools/call result (isError, input_required…)
  failNext: "throw" | "hang" | null = null;
  received: Json[] = [];
  lastHeaders: Record<string, string | string[] | undefined> | null = null;
  ttl = true; // modern tools/list carries ttlMs/cacheScope
  // x-mcp-header annotations on the refund tool's parameters ({param: header name}); `invalid`
  // puts one on the integer amount nested where it is not statically reachable (inside `items`)
  annotate: Record<string, string> | null = null;
  invalidAnnotation = false;
  // answer tools/call over SSE: "ok" = a progress event then the result; "break" = a progress
  // event, then the connection is destroyed (the tool HAS run)
  sse: "ok" | "break" | null = null;
  delayMs = 0; // a tools/call runs at once, its answer is sent after delayMs
  // The tool digest: members merged into the refund tool's listed definition (a changed description = drift); a listing
  // whose `tools` is not a list
  refundOverrides: Record<string, unknown> | null = null;
  brokenListing = false;
  listings = 0; // tools/list answered so far
  listHook: ((listing: number) => void) | null = null; // called before each tools/list is answered
  private server: Server | null = null;
  logFile: string | null = null;

  handle(msg: Json): Json | null {
    this.received.push(msg);
    if (!("id" in msg)) return null;
    const id = msg.id;
    const params = (msg.params ?? {}) as Json;
    const modern = !!params._meta?.["io.modelcontextprotocol/protocolVersion"];
    const ok = (result: Json) => ({ jsonrpc: "2.0", id, result: modern ? { resultType: "complete", ...result } : result });
    switch (msg.method) {
      case "initialize":
        return ok({ protocolVersion: params.protocolVersion ?? "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "fake-upstream", version: "0" } });
      case "ping":
        return ok({});
      case "server/discover":
        return ok({ supportedVersions: ["2026-07-28", "2025-11-25"], capabilities: { tools: {} }, _meta: { "io.modelcontextprotocol/serverInfo": { name: "fake-upstream", version: "0" } } });
      case "tools/list":
        this.listings++;
        this.listHook?.(this.listings);
        return ok({ tools: this.brokenListing ? "not a list" : this.tools(), ...(modern && this.ttl ? { ttlMs: 60000, cacheScope: "public" } : {}) });
      case "tools/call": {
        const exec: Execution = { name: params.name, arguments: params.arguments, rawParams: params };
        if (this.observe) exec.observed = this.observe(exec);
        this.executions.push(exec);
        if (this.logFile) appendFileSync(this.logFile, JSON.stringify(exec) + "\n");
        if (this.respondWith) return ok(this.respondWith(params));
        return ok({ content: [{ type: "text", text: `ran ${params.name}: ${JSON.stringify(params.arguments)}` }], isError: false });
      }
      default:
        return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${msg.method}` } };
    }
  }

  tools(): Json[] {
    const tools = JSON.parse(JSON.stringify(TOOLS));
    const refund = tools[0];
    if (this.refundOverrides) Object.assign(refund, JSON.parse(JSON.stringify(this.refundOverrides)));
    if (this.annotate) for (const [param, header] of Object.entries(this.annotate)) refund.inputSchema.properties[param]["x-mcp-header"] = header;
    if (this.invalidAnnotation) {
      refund.inputSchema.properties.lines = { type: "array", items: { type: "object", properties: { n: { type: "integer", "x-mcp-header": "Line" } } } };
    }
    return tools;
  }

  async startHttp(): Promise<string> {
    this.server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", async () => {
        this.lastHeaders = req.headers;
        if (this.failNext === "hang") { this.failNext = null; return; } // never answers
        if (this.failNext === "throw") { this.failNext = null; req.socket.destroy(); return; }
        const msg = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const reply = this.handle(msg);
        if (reply === null) { res.writeHead(202); res.end(); return; }
        if (this.delayMs && msg.method === "tools/call") await new Promise((r) => setTimeout(r, this.delayMs));
        if (res.destroyed) return;
        if (this.sse && msg.method === "tools/call") {
          res.writeHead(200, { "content-type": "text/event-stream", "x-accel-buffering": "no" });
          res.write(": keep-alive\n\n");
          res.write("event: message\ndata: " + JSON.stringify({ jsonrpc: "2.0", method: "notifications/progress", params: { progressToken: 1, progress: 1 } }) + "\n\n");
          if (this.sse === "break") { setTimeout(() => req.socket.destroy(), 10); return; }
          res.end("event: message\ndata: " + JSON.stringify(reply) + "\n\n");
          return;
        }
        const data = Buffer.from(JSON.stringify(reply));
        res.writeHead(200, { "content-type": "application/json", "content-length": String(data.length) });
        res.end(data);
      });
    });
    await new Promise<void>((r) => this.server!.listen(0, "127.0.0.1", r));
    return `http://127.0.0.1:${(this.server.address() as { port: number }).port}/mcp`;
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    this.server.closeAllConnections();
    await new Promise<void>((r) => this.server!.close(() => r()));
  }
}
