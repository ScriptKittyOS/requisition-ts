// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Upstream MCP clients: a stdio child process (requests correlated by id),
// and Streamable HTTP (Accept both JSON and SSE; MCP-Protocol-Version, Mcp-Method, Mcp-Name with the base64
// sentinel; Mcp-Param-* headers given by the proxy). An SSE answer is read until the response with the
// request's id; a stream that ends or breaks first is an error (the proxy treats it as "outcome unknown").

import { spawn, type ChildProcess } from "node:child_process";
import { createInterface } from "node:readline";
import { JsonRefusal, parseStrict } from "../json.ts";
import { isPlainObject } from "../util.ts";
import { encodeHeaderValue } from "./headers.ts";
import { META_VERSION, type Json, type Upstream } from "./proxy.ts";

export class StdioUpstream implements Upstream {
  private readonly child: ChildProcess;
  private readonly pending = new Map<string, { resolve: (v: Json) => void; reject: (e: Error) => void }>();
  private exited = false;

  constructor(command: string, args: string[], o: { env?: Record<string, string>; cwd?: string } = {}) {
    this.child = spawn(command, args, { cwd: o.cwd, env: { ...process.env, ...(o.env ?? {}) }, stdio: ["pipe", "pipe", "inherit"] });
    const rl = createInterface({ input: this.child.stdout!, crlfDelay: Infinity });
    rl.on("line", (line) => {
      let msg: unknown;
      try { msg = parseStrict(line); } catch (error) { if (error instanceof JsonRefusal) return; throw error; }
      if (!isPlainObject(msg) || !("id" in msg)) return; // request-scoped notifications are dropped in v0
      const key = JSON.stringify(msg.id);
      const waiter = this.pending.get(key);
      if (waiter) { this.pending.delete(key); waiter.resolve(msg); }
    });
    this.child.on("exit", () => {
      this.exited = true;
      for (const w of this.pending.values()) w.reject(new Error("the upstream process exited"));
      this.pending.clear();
    });
    this.child.on("error", () => { this.exited = true; });
  }

  async request(msg: Json, o: { timeoutMs?: number } = {}): Promise<Json | null> {
    if (this.exited) throw new Error("the upstream process is not running");
    const line = JSON.stringify(msg) + "\n";
    if (!("id" in msg)) {
      this.child.stdin!.write(line);
      return null;
    }
    const key = JSON.stringify(msg.id);
    return new Promise<Json>((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(key); reject(new Error("upstream timeout")); }, o.timeoutMs ?? 30_000);
      this.pending.set(key, { resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); } });
      this.child.stdin!.write(line);
    });
  }

  async close(): Promise<void> {
    if (this.exited) return;
    this.child.stdin!.end();
    await new Promise<void>((r) => {
      const t = setTimeout(() => { this.child.kill("SIGTERM"); r(); }, 2000);
      this.child.once("exit", () => { clearTimeout(t); r(); });
    });
  }
}

export class HttpUpstream implements Upstream {
  private readonly url: string;
  private readonly timeoutMs: number;
  private readonly headers: Record<string, string>;

  constructor(url: string, o: { timeoutMs?: number; headers?: Record<string, string> } = {}) {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("the upstream URL must be http(s)");
    this.url = url;
    this.timeoutMs = o.timeoutMs ?? 30_000;
    this.headers = o.headers ?? {};
  }

  async request(msg: Json, o: { timeoutMs?: number; headers?: Record<string, string> } = {}): Promise<Json | null> {
    const params = isPlainObject(msg.params) ? msg.params : {};
    const version = isPlainObject(params._meta) ? params._meta[META_VERSION] : undefined;
    const headers: Record<string, string> = { ...this.headers, "content-type": "application/json", accept: "application/json, text/event-stream",
      "mcp-method": msg.method, ...(o.headers ?? {}) };
    if (typeof version === "string") headers["mcp-protocol-version"] = version;
    const name = msg.method === "resources/read" ? params.uri : ["tools/call", "prompts/get"].includes(msg.method) ? params.name : undefined;
    if (typeof name === "string") headers["mcp-name"] = encodeHeaderValue(name);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), o.timeoutMs ?? this.timeoutMs);
    try {
      const res = await fetch(this.url, { method: "POST", headers, body: JSON.stringify(msg), signal: controller.signal });
      if (!("id" in msg)) return null;
      const type = res.headers.get("content-type") ?? "";
      if (type.includes("text/event-stream")) return await this.readSse(res, msg.id);
      const parsed = parseStrict(Buffer.from(await res.arrayBuffer()));
      if (!isPlainObject(parsed)) throw new Error("the upstream answered no JSON-RPC object");
      return parsed;
    } finally {
      clearTimeout(timer);
    }
  }

  private async readSse(res: Response, id: unknown): Promise<Json> {
    if (!res.body) throw new Error("an SSE answer without a body");
    const decoder = new TextDecoder();
    let buffer = "";
    let data: string[] = [];
    const reader = res.body.getReader();
    for (;;) {
      const { value, done } = await reader.read();
      if (done) throw new Error("the stream ended before the response");
      buffer += decoder.decode(value, { stream: true });
      let nl: number;
      while ((nl = buffer.search(/\r\n|\r|\n/)) >= 0) {
        // a trailing "\r" may be the first half of a CRLF split across chunks: wait for the next chunk
        if (nl === buffer.length - 1 && buffer[nl] === "\r") break;
        const line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + (buffer.startsWith("\r\n", nl) ? 2 : 1));
        if (line === "") {
          if (data.length) {
            const parsed = parseStrict(data.join("\n"));
            data = [];
            if (isPlainObject(parsed) && "id" in parsed && JSON.stringify(parsed.id) === JSON.stringify(id)) {
              reader.cancel().catch(() => {});
              return parsed;
            }
          }
          continue;
        }
        if (line.startsWith(":")) continue;
        const colon = line.indexOf(":");
        const field = colon < 0 ? line : line.slice(0, colon);
        const val = colon < 0 ? "" : line.slice(colon + 1).replace(/^ /, "");
        if (field === "data") data.push(val);
      }
    }
  }

  async close(): Promise<void> {}
}
