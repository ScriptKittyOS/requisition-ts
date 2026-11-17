// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The downstream Streamable HTTP server (MCP 2026-07-28 basic/transports/streamable-http, fetched 2026-11-10):
// POST only (GET/DELETE 405), an Origin allow-list (403), a REQUIRED bearer token mapped to a caller id
// (sha256 of the token -> caller id; missing/unknown 401, nothing proposed), application/json (415), a body
// limit (413), the header/body validation (-32020 HeaderMismatch, -32022 UnsupportedProtocolVersion), the
// x-mcp-header / Mcp-Param-* validation for a gated call, JSON responses only, no session minted or
// echoed. Bodies, headers and tokens are never logged.

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createHash, timingSafeEqual } from "node:crypto";
import { JsonRefusal, parseStrict } from "../json.ts";
import { isPlainObject } from "../util.ts";
import { decodeHeaderValue, encodeHeaderValue } from "./headers.ts";
import { HEADER_MISMATCH, INVALID_REQUEST, LEGACY, META_VERSION, MODERN, PARSE_ERROR, SUPPORTED, UNSUPPORTED_VERSION,
  headerText, rpcError, valueAt, type McpProxy } from "./proxy.ts";

export { decodeHeaderValue, encodeHeaderValue };

export type HttpOptions = {
  path?: string; // default "/mcp"
  // aborted when the client disconnects before its answer: the call is cancelled (outcome unknown)
  signal?: AbortSignal;
  allowedOrigins?: string[];
  tokens: Map<string, string>; // sha256 hex of the bearer token -> caller id
  maxBody?: number; // default 1 MiB
};

export type HttpAnswer = { status: number; headers: Record<string, string>; body: Buffer };

const MAX_BODY = 1 << 20;
const json = (status: number, obj: unknown, extra: Record<string, string> = {}): HttpAnswer =>
  ({ status, headers: { "content-type": "application/json", ...extra }, body: Buffer.from(JSON.stringify(obj)) });
const empty = (status: number, extra: Record<string, string> = {}): HttpAnswer => ({ status, headers: extra, body: Buffer.alloc(0) });

function callerOf(authorization: string | undefined, tokens: Map<string, string>): string | null {
  const m = /^Bearer ([\x21-\x7e]+)$/.exec(authorization ?? "");
  if (!m) return null;
  const digest = createHash("sha256").update(m[1]).digest();
  let found: string | null = null;
  for (const [hex, caller] of tokens) {
    const want = Buffer.from(hex, "hex");
    if (want.length === digest.length && timingSafeEqual(want, digest)) found = caller; // no early exit
  }
  return found;
}

/** The pure request handler (what the server runs per request), testable without a socket. */
export async function handleHttp(proxy: McpProxy, method: string, path: string, rawHeaders: Record<string, string>,
  body: Buffer, o: HttpOptions): Promise<HttpAnswer> {
  const h: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawHeaders)) h[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
  if (path.split("?", 1)[0] !== (o.path ?? "/mcp")) return json(404, { error: "not_found" });
  if (h.origin !== undefined && !(o.allowedOrigins ?? []).includes(h.origin)) return json(403, rpcError(null, INVALID_REQUEST, "Origin not allowed"));
  if (method !== "POST") return empty(405, { allow: "POST" });
  const callerId = callerOf(h.authorization, o.tokens);
  if (callerId === null) return json(401, rpcError(null, INVALID_REQUEST, "a valid bearer token is required"), { "www-authenticate": "Bearer" });
  if (!(h["content-type"] ?? "").toLowerCase().includes("application/json")) return json(415, rpcError(null, INVALID_REQUEST, "Content-Type must be application/json"));
  if (body.length > (o.maxBody ?? MAX_BODY)) return json(413, rpcError(null, INVALID_REQUEST, "request too large"));
  let msg: unknown;
  try {
    msg = parseStrict(body);
  } catch (error) {
    if (error instanceof JsonRefusal) return json(400, rpcError(null, PARSE_ERROR, "Parse error"));
    throw error;
  }
  if (!isPlainObject(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return json(400, rpcError(isPlainObject(msg) ? msg.id : null, INVALID_REQUEST, "not a JSON-RPC 2.0 request"));
  }
  const id = msg.id ?? null;
  const params = isPlainObject(msg.params) ? msg.params : {};
  const meta = isPlainObject(params._meta) ? params._meta : {};
  const modern = msg.method !== "initialize" && META_VERSION in meta;
  const mismatch = (what: string) => json(400, rpcError(id, HEADER_MISMATCH, `Header mismatch: ${what}`));
  const headerVersion = h["mcp-protocol-version"];
  if (modern) {
    const requested = meta[META_VERSION];
    if (headerVersion === undefined || headerVersion !== requested) return mismatch(`MCP-Protocol-Version ${JSON.stringify(headerVersion ?? null)} vs body ${JSON.stringify(requested)}`);
    if (!(MODERN as readonly string[]).includes(requested)) {
      return json(400, rpcError(id, UNSUPPORTED_VERSION, "Unsupported protocol version", { supported: SUPPORTED, requested }));
    }
    if (h["mcp-method"] !== msg.method) return mismatch("Mcp-Method does not match the body");
    if (["tools/call", "prompts/get", "resources/read"].includes(msg.method)) {
      const want = msg.method === "resources/read" ? params.uri : params.name;
      const got = decodeHeaderValue(h["mcp-name"]);
      if (got === null || got !== want) return mismatch("Mcp-Name does not match the body");
    }
    if (msg.method === "tools/call" && typeof params.name === "string") {
      const definition = await proxy.toolDefinition(params.name);
      for (const p of definition?.params ?? []) {
        const value = valueAt(params.arguments, p.path);
        const header = h[`mcp-param-${p.header.toLowerCase()}`];
        if (value === undefined || value === null) continue;
        const text = headerText(value);
        const got = decodeHeaderValue(header);
        const equal = got !== null && text !== null && (p.type === "integer" ? /^-?\d+$/.test(got.trim()) && Number(got) === Number(text) : got === text);
        if (!equal) return mismatch(`Mcp-Param-${p.header} does not match the body`);
      }
    }
  } else if ("id" in msg && headerVersion !== undefined && !(LEGACY as readonly string[]).includes(headerVersion) && msg.method !== "initialize") {
    // (a notification POST: "header requirements for notification POSTs are not defined by this revision")
    return json(400, rpcError(id, UNSUPPORTED_VERSION, "Unsupported protocol version", { supported: SUPPORTED, requested: headerVersion }));
  }
  const ctx = { callerId, transport: "http" as const, headers: h };
  const cancel = () => { void proxy.handleMessage({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: id, reason: "client disconnected" } }, ctx); };
  if ("id" in msg && o.signal) {
    if (o.signal.aborted) cancel();
    else o.signal.addEventListener("abort", cancel, { once: true });
  }
  let reply;
  try {
    reply = await proxy.handleMessage(msg, ctx);
  } finally {
    o.signal?.removeEventListener("abort", cancel);
  }
  if (reply.body === null) return empty(202);
  return json(reply.status, reply.body);
}

export async function startHttp(proxy: McpProxy, o: HttpOptions & { host?: string; port?: number }): Promise<{ url: string; close: () => Promise<void> }> {
  const limit = o.maxBody ?? MAX_BODY;
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size <= limit + 1) chunks.push(c);
    });
    req.on("end", () => {
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) if (v !== undefined) headers[k] = Array.isArray(v) ? v.join(", ") : v;
      const disconnected = new AbortController();
      res.on("close", () => { if (!res.writableEnded) disconnected.abort(); });
      handleHttp(proxy, req.method ?? "GET", req.url ?? "/", headers, Buffer.concat(chunks), { ...o, signal: disconnected.signal })
        .then((a) => {
          if (disconnected.signal.aborted) return; // the client is gone: nothing to answer
          res.writeHead(a.status, { ...a.headers, "content-length": String(a.body.length) });
          res.end(a.body);
        })
        .catch(() => {
          const b = Buffer.from(JSON.stringify(rpcError(null, -32000, "internal error (fail closed)")));
          res.writeHead(500, { "content-type": "application/json", "content-length": String(b.length) });
          res.end(b);
        });
    });
  });
  const host = o.host ?? "127.0.0.1";
  await new Promise<void>((r) => server.listen(o.port ?? 0, host, r));
  const port = (server.address() as { port: number }).port;
  return {
    url: `http://${host}:${port}${o.path ?? "/mcp"}`,
    close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }),
  };
}
