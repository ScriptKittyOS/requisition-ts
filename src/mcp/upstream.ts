// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Upstream MCP clients: a stdio child process (requests correlated by id),
// and Streamable HTTP (Accept both JSON and SSE; MCP-Protocol-Version, Mcp-Method, Mcp-Name with the base64
// sentinel; Mcp-Param-* headers given by the proxy). An SSE answer is read until the response with the
// request's id; a stream that ends or breaks first is an error (the proxy treats it as "outcome unknown").
// One configured origin: HttpUpstream follows no redirect (a 30x is an error, so the approved call never goes
// to an origin nobody configured), and no upstream answer is read past MAX_UPSTREAM_ANSWER_BYTES: an HTTP answer (JSON
// or SSE, counted over the whole response) or one line from the child. Past it the answer is refused unread (the
// proxy then says the outcome is unknown). An https upstream takes the client's TLS options (tlsOptions: TLS 1.3, the
// certificate verified whatever NODE_TLS_REJECT_UNAUTHORIZED says, the profile's groups) and trusts only its own
// named CA file or Node's bundled root store; a plain http upstream follows the client's plain http list.

import { spawn, type ChildProcess } from "node:child_process";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { Readable } from "node:stream";
import { MAX_ANSWER_BYTES, plaintextAllowed, tlsOptions, trustAnchors } from "../client.ts";
import { JsonRefusal, parseStrict } from "../json.ts";
import { isPlainObject } from "../util.ts";
import { encodeHeaderValue } from "./headers.ts";
import { META_VERSION, type Json, type Upstream } from "./proxy.ts";

/** The most bytes of one upstream answer the proxy reads: the bound the client keeps on Requisition's answers (1 MiB). */
export const MAX_UPSTREAM_ANSWER_BYTES = MAX_ANSWER_BYTES;
const tooLarge = () => new Error(`the upstream answered more than ${MAX_UPSTREAM_ANSWER_BYTES} bytes; refused unread`);

/** The names of the proxy's own environment an upstream child always gets; nothing else of it unless listed. */
export const UPSTREAM_ENV_ALLOWED = ["PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR"] as const;

export type ChildEnvOptions = {
  /** Values written in the configuration (upstream.env). */
  env?: Record<string, string>;
  /** Names of the proxy's environment the operator lists to pass on (upstream.pass_env). */
  passEnv?: readonly string[];
  /** Secrets never handed to the child (the proxy's credential): a value holding one refuses. */
  withhold?: readonly string[];
};

/** The child's environment: the allow-listed names and the listed names, read from `from`, then the written values.
 * Throws when any value holds a withheld secret (the child is then never started). */
export function upstreamEnv(o: ChildEnvOptions, from: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of [...UPSTREAM_ENV_ALLOWED, ...(o.passEnv ?? [])]) {
    const v = from[name];
    if (typeof v === "string") out[name] = v;
  }
  for (const [name, v] of Object.entries(o.env ?? {})) out[name] = v;
  for (const secret of o.withhold ?? []) {
    if (!secret) continue;
    const holding = Object.keys(out).filter((name) => out[name].includes(secret));
    if (holding.length) throw new Error(`the upstream child's environment would hold the proxy's credential (${holding.join(", ")}); refused`);
  }
  return out;
}

export class StdioUpstream implements Upstream {
  private readonly child: ChildProcess;
  private readonly pending = new Map<string, { resolve: (v: Json) => void; reject: (e: Error) => void }>();
  private exited = false;

  /** The child gets an allow-listed environment (upstreamEnv), never the whole of the proxy's. */
  constructor(command: string, args: string[], o: ChildEnvOptions & { cwd?: string } = {}) {
    const env = upstreamEnv(o);
    this.child = spawn(command, args, { cwd: o.cwd, env, stdio: ["pipe", "pipe", "inherit"] });
    // one message per line; a line is kept only up to MAX_UPSTREAM_ANSWER_BYTES: a longer one is dropped unread, and
    // every request waiting fails (which of them it answered cannot be known)
    let parts: Buffer[] = [];
    let size = 0;
    let dropping = false;
    this.child.stdout!.on("data", (chunk: Buffer) => {
      let start = 0;
      for (;;) {
        const nl = chunk.indexOf(0x0a, start);
        const piece = nl < 0 ? chunk.subarray(start) : chunk.subarray(start, nl);
        if (!dropping) {
          size += piece.length;
          if (size > MAX_UPSTREAM_ANSWER_BYTES) {
            dropping = true;
            parts = [];
            this.failAll(tooLarge());
          } else parts.push(piece);
        }
        if (nl < 0) return;
        if (!dropping) {
          let line = Buffer.concat(parts).toString("utf8");
          if (line.endsWith("\r")) line = line.slice(0, -1);
          this.onLine(line);
        }
        parts = [];
        size = 0;
        dropping = false;
        start = nl + 1;
      }
    });
    this.child.on("exit", () => {
      this.exited = true;
      this.failAll(new Error("the upstream process exited"));
    });
    this.child.on("error", () => { this.exited = true; });
  }

  private failAll(error: Error): void {
    for (const w of this.pending.values()) w.reject(error);
    this.pending.clear();
  }

  private onLine(line: string): void {
    let msg: unknown;
    try { msg = parseStrict(line); } catch (error) { if (error instanceof JsonRefusal) return; throw error; }
    if (!isPlainObject(msg) || !("id" in msg)) return; // request-scoped notifications are dropped in v0
    const key = JSON.stringify(msg.id);
    const waiter = this.pending.get(key);
    if (waiter) { this.pending.delete(key); waiter.resolve(msg); }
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

/** What HttpUpstream reads of an answer: the status, a header, the body as a web stream. */
type Answer = { status: number; headers: { get(name: string): string | null }; body: ReadableStream<Uint8Array> | null };

export type HttpUpstreamOptions = {
  timeoutMs?: number;
  headers?: Record<string, string>;
  /** A file of PEM certificates, the only trust anchors of an https url (upstream.ca_file). Absent: Node's bundled root
   * store. */
  caFile?: string;
  /** Plain http to a private IP literal (requisition.allow_plaintext_private), as the client judges it. */
  allowPlaintextPrivate?: boolean;
};

export class HttpUpstream implements Upstream {
  private readonly url: URL;
  private readonly timeoutMs: number;
  private readonly headers: Record<string, string>;
  private readonly ca: string[];

  constructor(url: string, o: HttpUpstreamOptions = {}) {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("the upstream URL must be http(s)");
    if (u.protocol === "http:" && !plaintextAllowed(u.hostname, !!o.allowPlaintextPrivate)) {
      throw new Error("the upstream URL must be https unless the host is loopback (or a private IP literal with "
        + "allow_plaintext_private): plain http carries the approved call");
    }
    if (o.caFile !== undefined && (typeof o.caFile !== "string" || o.caFile === "")) throw new Error("caFile (ca_file) must name a readable file of PEM certificates, the hop's trust anchors");
    this.ca = trustAnchors(o.caFile);
    this.url = u;
    this.timeoutMs = o.timeoutMs ?? 30_000;
    // a value fetch would refuse (NUL, CR, LF) is refused here, naming the header: fetch's own refusal carries the value
    for (const [name, value] of Object.entries(o.headers ?? {})) {
      if (typeof value !== "string" || /[\0\r\n]/.test(value)) throw new Error(`the upstream header ${JSON.stringify(name)} has a value that cannot be sent (NUL, CR or LF); refused`);
    }
    this.headers = o.headers ?? {};
  }

  /** One POST to the configured URL, over node:http or node:https with tlsOptions(); a redirect status is refused (it
   * is never followed), and the body is handed on as a web stream for the bounded readers. */
  private post(headers: Record<string, string>, body: string, signal: AbortSignal): Promise<Answer> {
    const tls = this.url.protocol === "https:";
    const options = {
      method: "POST", path: this.url.pathname + this.url.search, headers: { ...headers, "content-length": String(Buffer.byteLength(body)) },
      hostname: this.url.hostname.replace(/^\[|\]$/g, ""), port: this.url.port || undefined, agent: false as const, signal,
      ...(tls ? tlsOptions(this.ca) : {}),
    };
    const send = tls ? httpsRequest : httpRequest;
    return new Promise((resolve, reject) => {
      const req = send(options, (res: IncomingMessage) => {
        const status = res.statusCode ?? 0;
        if ([301, 302, 303, 307, 308].includes(status)) {
          res.destroy();
          return reject(new Error(`the upstream answered a redirect (HTTP ${status}); not followed`));
        }
        const header = (name: string) => {
          const v = res.headers[name.toLowerCase()];
          return v === undefined ? null : Array.isArray(v) ? v.join(", ") : v;
        };
        resolve({ status, headers: { get: header }, body: Readable.toWeb(res) as ReadableStream<Uint8Array> });
      });
      req.on("error", reject);
      req.end(body);
    });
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
      // a 30x is refused (post), never followed to another origin
      const res = await this.post(headers, JSON.stringify(msg), controller.signal);
      if (!("id" in msg)) { res.body?.cancel().catch(() => {}); return null; }
      const declared = Number(res.headers.get("content-length") ?? NaN);
      if (Number.isFinite(declared) && declared > MAX_UPSTREAM_ANSWER_BYTES) { res.body?.cancel().catch(() => {}); throw tooLarge(); }
      const type = res.headers.get("content-type") ?? "";
      if (type.includes("text/event-stream")) return await this.readSse(res, msg.id);
      const parsed = parseStrict(await HttpUpstream.readBounded(res));
      if (!isPlainObject(parsed)) throw new Error("the upstream answered no JSON-RPC object");
      return parsed;
    } finally {
      clearTimeout(timer);
    }
  }

  /** The body, read up to MAX_UPSTREAM_ANSWER_BYTES; past it the read is cancelled and refused. */
  private static async readBounded(res: Answer): Promise<Buffer> {
    if (!res.body) return Buffer.alloc(0);
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return Buffer.concat(chunks);
      size += value.length;
      if (size > MAX_UPSTREAM_ANSWER_BYTES) { reader.cancel().catch(() => {}); throw tooLarge(); }
      chunks.push(value);
    }
  }

  private async readSse(res: Answer, id: unknown): Promise<Json> {
    if (!res.body) throw new Error("an SSE answer without a body");
    const decoder = new TextDecoder();
    let buffer = "";
    let data: string[] = [];
    let size = 0; // every byte of the stream counts, comments and other events included
    const reader = res.body.getReader();
    for (;;) {
      const { value, done } = await reader.read();
      if (done) throw new Error("the stream ended before the response");
      size += value.length;
      if (size > MAX_UPSTREAM_ANSWER_BYTES) { reader.cancel().catch(() => {}); throw tooLarge(); }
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
