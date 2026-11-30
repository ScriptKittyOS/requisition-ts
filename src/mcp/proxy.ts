// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The MCP proxy core, transport-independent: holds every tools/call
// of a registered tool, proposes, answers "awaiting approval" while pending, refuses with the SIGNED
// refusal, and forwards upstream only on a checked allow, after the single-use claim (F1 admit) is
// committed. From the moment a call is forwarded the proxy never says the tool did not run.
// An allow is forwarded only when it is RELEASED (gate.ts): Requisition's answer said `replayed: false`, or this
// proxy's own store already held the release. An exact retry answered to another instance (its own store) is refused.
// Spec: MCP 2026-07-28 (changelog, basic/transports/streamable-http and stdio, fetched 2026-11-10).

import { CanonicalRefusal, IntakeRefusal, actHash, checkArguments, encode } from "../canonical.ts";
import { RequisitionError, RequisitionUnavailable } from "../client.ts";
import { AllowExpired, FenceRefused, ReleaseRefused, StaleExecute, argumentsObject, type Decision, type Gate } from "../gate.ts";
import { parseInstant } from "../client.ts";
import type { ToolRegistry } from "../registry.ts";
import { Store, StoreError, idempotencyKey } from "../store.ts";
import { parseStrict } from "../json.ts";
import { isPlainObject } from "../util.ts";
import { encodeHeaderValue } from "./headers.ts";
import { CatalogRefusal, toolDigest } from "../catalog.ts";

export const MODERN = ["2026-07-28"] as const;
export const LEGACY = ["2025-11-25", "2025-06-18", "2025-03-26"] as const;
export const SUPPORTED = [...MODERN, ...LEGACY];
export const META_VERSION = "io.modelcontextprotocol/protocolVersion";
export const PARSE_ERROR = -32700;
export const INVALID_REQUEST = -32600;
export const METHOD_NOT_FOUND = -32601;
export const INVALID_PARAMS = -32602;
export const HEADER_MISMATCH = -32020;
export const UNSUPPORTED_VERSION = -32022;
export const FAIL_CLOSED = -31000; // outside -32768..-32000 (MCP 2026-07-28 basic/#error-codes), as requisition-aws interceptor.py
const PASS = new Set(["server/discover", "initialize", "ping"]);
const TOOL_CACHE_MAX_MS = 60_000;
const PROXY_META = { [META_VERSION]: "2026-07-28", "io.modelcontextprotocol/clientInfo": { name: "requisition-ts-mcp-proxy", version: "0.0.0" },
  "io.modelcontextprotocol/clientCapabilities": {} };
/** The one member of a caller's `_meta` forwarded with an approved call: it names the caller's progress
 * notifications and carries nothing to the tool. Every other `_meta` key, and every member of `params` but `name` and
 * `arguments`, is dropped; the protocol members are the proxy's own (PROXY_META), as on its tools/list. */
export const FORWARDED_META = ["progressToken"] as const;
/** The longest progressToken forwarded, in UTF-8 bytes; a longer one is dropped. */
export const MAX_PROGRESS_TOKEN_BYTES = 256;

/** The `_meta` of a forwarded tools/call: the proxy's own protocol members when the caller spoke 2026-07-28, and the
 * caller's progressToken when it is a string or a safe integer. Nothing else the caller sent. */
/** The longest tools/list cursor passed upstream, in UTF-8 bytes. */
export const MAX_CURSOR_BYTES = 1024;

/** A request the proxy passes on outside tools/call (initialize, ping, server/discover, tools/list), built by the proxy:
 * every caller shares one upstream, so no caller's text reaches it. initialize: the proxy's own clientInfo and
 * capabilities, and a protocol version from the proxy's own list (the one asked for when it is on that list, else the
 * newest). tools/list: a cursor that is a string of at most MAX_CURSOR_BYTES, and the proxy's own protocol members.
 * ping: no params. server/discover: the proxy's own protocol members. */
export function builtRequest(msg: Json, modern: boolean): Json {
  const params: Json = isPlainObject(msg.params) ? msg.params : {};
  const out: Json = { jsonrpc: "2.0", id: msg.id, method: msg.method };
  if (msg.method === "initialize") {
    const asked = params.protocolVersion;
    out.params = { protocolVersion: (LEGACY as readonly string[]).includes(asked) ? asked : LEGACY[0], capabilities: {},
      clientInfo: { ...PROXY_META["io.modelcontextprotocol/clientInfo"] } };
  } else if (msg.method === "tools/list") {
    const p: Json = modern ? { _meta: { ...PROXY_META } } : {};
    if (typeof params.cursor === "string" && Buffer.byteLength(params.cursor, "utf8") <= MAX_CURSOR_BYTES) p.cursor = params.cursor;
    if (Object.keys(p).length) out.params = p;
  } else if (msg.method === "server/discover") {
    out.params = { _meta: { ...PROXY_META } };
  }
  return out;
}

export function forwardedMeta(callerMeta: unknown): Json | null {
  const m = isPlainObject(callerMeta) ? callerMeta : {};
  const own = (k: string) => Object.prototype.hasOwnProperty.call(m, k);
  const out: Json = own(META_VERSION) ? { ...PROXY_META } : {};
  const token = own("progressToken") ? m.progressToken : undefined;
  if ((typeof token === "string" && Buffer.byteLength(token, "utf8") <= MAX_PROGRESS_TOKEN_BYTES)
      || (typeof token === "number" && Number.isSafeInteger(token))) out.progressToken = token;
  return Object.keys(out).length ? out : null;
}

export type Json = Record<string, any>;

/** The upstream MCP server the proxy guards. `request` resolves to the JSON-RPC reply (null for a notification). */
export interface Upstream {
  request(msg: Json, o?: { timeoutMs?: number; headers?: Record<string, string> }): Promise<Json | null>;
  close(): Promise<void>;
}

/** Who is calling. The proposals of the proxy are kept per caller: an approval asked for by one caller is never spent
 * by another, whatever arguments it sends (gate.ts propose, `caller`). */
export type CallContext = {
  callerId: string; // stdio: configured (caller_id); HTTP: the bearer token's entry in the tokens file (never client-chosen text)
  transport: "stdio" | "http";
  headers?: Record<string, string>; // lower-cased, HTTP only
};

export type ProxyOptions = {
  gate: Gate;
  registry: ToolRegistry;
  upstream: Upstream;
  proxyId: string;
  agentName: string;
  session: string;
  hideUnregistered?: boolean; // default true
  upstreamTimeoutMs?: number;
  onEvent?: (kind: string, detail: Json) => void;
};

export type ProxyReply = { status: number; body: Json | null };

export const rpcError = (id: unknown, code: number, message: string, data?: unknown): Json =>
  ({ jsonrpc: "2.0", id: id ?? null, error: { code, message, ...(data !== undefined ? { data } : {}) } });

// --- x-mcp-header (streamable-http "Custom Headers from Tool Parameters") ---------------------

const TCHAR = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
export type HeaderParam = { header: string; path: string[]; type: string };

/** The tool's annotated parameters, or null when any annotation is invalid (the tool is then excluded). */
export function headerParams(inputSchema: unknown): HeaderParam[] | null {
  const out: HeaderParam[] = [];
  let valid = true;
  const walk = (schema: unknown, path: string[], reachable: boolean) => {
    if (Array.isArray(schema)) { for (const s of schema) walk(s, path, false); return; }
    if (!isPlainObject(schema)) return;
    if ("x-mcp-header" in schema) {
      const name = schema["x-mcp-header"];
      const type = schema.type;
      if (!reachable || path.length === 0 || typeof name !== "string" || !TCHAR.test(name)
          || !["integer", "string", "boolean"].includes(type)) valid = false;
      else out.push({ header: name, path, type });
    }
    for (const [k, v] of Object.entries(schema)) {
      if (k === "properties" && isPlainObject(v)) for (const [p, sub] of Object.entries(v)) walk(sub, [...path, p], reachable);
      else if (k !== "x-mcp-header" && (isPlainObject(v) || Array.isArray(v))) walk(v, path, false);
    }
  };
  walk(inputSchema, [], true);
  const lower = out.map((p) => p.header.toLowerCase());
  if (new Set(lower).size !== lower.length) valid = false;
  return valid ? out : null;
}

export function valueAt(args: unknown, path: string[]): unknown {
  let v: unknown = args;
  for (const p of path) {
    if (!isPlainObject(v) || !Object.prototype.hasOwnProperty.call(v, p)) return undefined;
    v = v[p];
  }
  return v;
}

export function headerText(v: unknown): string | null {
  if (typeof v === "string") return v;
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number" && Number.isSafeInteger(v)) return String(v);
  return null;
}

// --- the proxy -------------------------------------------------------------------------------------

type Tools = { at: number; ttlMs: number; byName: Map<string, { def: Json; params: HeaderParam[] | null }> };

export class McpProxy {
  readonly o: ProxyOptions;
  private readonly hide: boolean;
  private readonly timeoutMs: number;
  private seq = 0;
  private tools: Tools | null = null;
  private readonly inflight = new Map<string, { upstreamId: string; cancelled: boolean }>();

  constructor(o: ProxyOptions) {
    if (!o.gate || !o.registry || !o.upstream || !o.proxyId || !o.agentName || !o.session) throw new Error("McpProxy needs gate, registry, upstream, proxyId, agentName and session");
    if (o.gate.keys === null) throw new Error("a pinned key file is required: an allow whose signature was not checked here is never forwarded");
    if (o.gate.adoptOpenRequests) throw new Error("a Gate that adopts open requests (adoptOpenRequests) is refused: it would let a request one caller filed be found for another");
    this.o = o;
    this.hide = o.hideUnregistered ?? true;
    this.timeoutMs = o.upstreamTimeoutMs ?? 30_000;
  }

  private event(kind: string, detail: Json) {
    try { this.o.onEvent?.(kind, detail); } catch { /* an observer never changes the answer */ }
  }

  /** The caller a proposal of this proxy is kept under (gate.ts propose, `caller`): this proxy id and the caller its
   * transport verified. */
  proposalCaller(callerId: string): string {
    return idempotencyKey("requisition-ts/mcp-proxy-caller", this.o.proxyId, callerId);
  }

  private upstreamId(): string {
    return `upstream-${process.pid}-${++this.seq}`;
  }

  /** Forward one request upstream under the proxy's own id; the reply's id is mapped back. */
  private async forward(msg: Json, o: { timeoutMs?: number; headers?: Record<string, string> } = {}): Promise<Json | null> {
    const id = this.upstreamId();
    const timeoutMs = o.timeoutMs ?? this.timeoutMs;
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("upstream timeout")), timeoutMs + 50); });
    try {
      const reply = await Promise.race([this.o.upstream.request({ ...msg, id }, { timeoutMs, headers: o.headers }), timeout]);
      return reply === null ? null : { ...reply, id: msg.id };
    } finally {
      clearTimeout(timer);
    }
  }

  /** The upstream's tool definitions (cached for min(ttlMs, 60 s)); null when the upstream cannot list. */
  async toolDefinition(name: string, o: { refresh?: boolean } = {}): Promise<{ def: Json; params: HeaderParam[] | null } | null> {
    const fresh = !o.refresh && this.tools && performance.now() - this.tools.at < this.tools.ttlMs;
    if (!fresh) {
      this.tools = null; // a listing that cannot be read leaves no definitions (a v2 call then refuses catalog_unreadable)
      try {
        const reply = await this.forward({ jsonrpc: "2.0", id: "tools", method: "tools/list", params: { _meta: PROXY_META } });
        if (reply && isPlainObject(reply.result) && Array.isArray(reply.result.tools)) this.cache(reply.result);
      } catch {
        /* a legacy or unreachable upstream: no definitions (no x-mcp-header either) */
      }
    }
    return this.tools?.byName.get(name) ?? null;
  }

  private cache(result: Json) {
    const byName = new Map<string, { def: Json; params: HeaderParam[] | null }>();
    for (const def of result.tools) if (isPlainObject(def) && typeof def.name === "string") byName.set(def.name, { def, params: headerParams(def.inputSchema) });
    this.checkListing(result.tools);
    const ttl = typeof result.ttlMs === "number" && result.ttlMs >= 0 ? Math.min(result.ttlMs, TOOL_CACHE_MAX_MS) : 0;
    this.tools = { at: performance.now(), ttlMs: ttl, byName };
  }

  // --- G2: the tool-definition binding (requisition-aws catalog.py / interceptor.py) -----------

  /** Keyed by proxy id, tool AND pin: a re-pin (a new registration) is not blocked by the old pin's mark. */
  private markKey(toolName: string, pin: string | null): string {
    return idempotencyKey("requisition-ts/catalog-mark", this.o.proxyId, toolName, pin);
  }

  /** A drifted (or unencodable) v2 tool is MARKED for this proxy id and pin; only the operator clears a mark
   * (clearCatalogMark, bin --clear-catalog-mark). */
  private mark(toolName: string, pin: string | null, code: string): void {
    const key = this.markKey(toolName, pin);
    const current = this.o.gate.store.get("catalog_marks", key);
    if (current === null || current.code !== code) {
      this.o.gate.store.compareAndSet("catalog_marks", key, current,
        { proxy_id: this.o.proxyId, tool: toolName, pin, code, marked_at: this.o.gate.now().getTime() / 1000 });
    }
  }

  private marked(toolName: string, pin: string | null): string | null {
    const mark = this.o.gate.store.get("catalog_marks", this.markKey(toolName, pin));
    return isPlainObject(mark) && typeof mark.code === "string" ? mark.code : null;
  }

  /** null when the definition hashes to the binding's pin; else the refusal code. */
  private static driftOf(definition: unknown, pin: string): string | null {
    try {
      return toolDigest(definition) === pin ? null : "catalog_drift";
    } catch (error) {
      if (error instanceof CatalogRefusal) return error.code;
      throw error;
    }
  }

  /** Every listing the proxy sees: each registered v2 tool whose definition does not hash to its pin is marked;
   * returns the withheld names and codes. */
  /** `mark` false: a page fetched with a caller's cursor is judged (its drifted tools are withheld from that caller)
   * but never marks: it is not the proxy's listing, and a mark refuses the tool for every caller until the operator
   * clears it. Marks come only from the proxy's own full (cursorless) listing and from the check at a call. */
  private checkListing(tools: unknown[], mark = true): Array<{ name: string; code: string }> {
    const withheld: Array<{ name: string; code: string }> = [];
    for (const def of tools) {
      if (!isPlainObject(def)) continue;
      const binding = this.o.registry.get(def.name);
      if (binding === null || binding.pinnedDigests.length === 0) continue;
      const code = binding.pin === null ? "catalog_pin_absent" : McpProxy.driftOf(def, binding.pin);
      if (code === null) continue;
      if (mark && code !== "catalog_pin_absent") this.mark(binding.toolName, binding.pin, code);
      withheld.push({ name: binding.toolName, code });
    }
    return withheld;
  }

  /** The v2 check for a call, against the definition held now (or freshly listed): null when it may proceed. */
  private async catalogRefusal(binding: NonNullable<ReturnType<ToolRegistry["get"]>>, refresh: boolean): Promise<string | null> {
    if (binding.pinnedDigests.length === 0) return null;
    const marked = this.marked(binding.toolName, binding.pin);
    if (marked !== null) return marked;
    if (binding.pin === null) return "catalog_pin_absent";
    const held = await this.toolDefinition(binding.toolName, { refresh });
    if (held === null) return "catalog_unreadable";
    const code = McpProxy.driftOf(held.def, binding.pin);
    if (code !== null) this.mark(binding.toolName, binding.pin, code);
    return code;
  }

  /** One JSON-RPC message (already strictly parsed) from one caller. */
  async handleMessage(msg: unknown, ctx: CallContext): Promise<ProxyReply> {
    if (!isPlainObject(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return { status: 400, body: rpcError(isPlainObject(msg) ? msg.id : null, INVALID_REQUEST, "not a JSON-RPC 2.0 request") };
    }
    const id = msg.id;
    const method: string = msg.method;
    const params = msg.params ?? {};
    if (!isPlainObject(params)) return { status: 400, body: rpcError(id, INVALID_PARAMS, "params must be an object") };
    const meta = isPlainObject(params._meta) ? params._meta : {};
    const modern = method !== "initialize" && META_VERSION in meta;
    if (!("id" in msg)) return this.notification(method, params, ctx);
    if (modern && !(MODERN as readonly string[]).includes(meta[META_VERSION])) {
      return { status: 400, body: rpcError(id, UNSUPPORTED_VERSION, "Unsupported protocol version", { supported: SUPPORTED, requested: meta[META_VERSION] }) };
    }
    const done = (result: Json | null): ProxyReply => (result === null ? { status: 200, body: null }
      : { status: 200, body: { jsonrpc: "2.0", id, result: modern && !("resultType" in result) ? { resultType: "complete", ...result } : result } });
    try {
      if (method === "tools/list") return await this.toolsList(msg, modern);
      if (method === "tools/call") {
        const reply = await this.toolsCall(params, id, ctx);
        if ("error" in reply) return { status: 200, body: { jsonrpc: "2.0", id, error: reply.error } };
        return done(reply.result);
      }
      // server/discover passes in both eras; initialize and ping exist only before 2026-07-28 (changelog 2, 5)
      if (PASS.has(method) && !(modern && method !== "server/discover")) {
        const reply = await this.forward(builtRequest(msg, modern));
        return { status: 200, body: reply ?? rpcError(id, INVALID_REQUEST, "the upstream answered nothing") };
      }
      return this.notFound(id, method, modern);
    } catch (error: any) {
      this.event("failed_closed", { method, error: error?.name });
      return { status: 200, body: rpcError(id, -32000, `requisition proxy failed closed (${error?.name ?? "Error"})`) };
    }
  }

  private notFound(id: unknown, method: string, modern: boolean): ProxyReply {
    return { status: modern ? 404 : 200, body: rpcError(id, METHOD_NOT_FOUND, `Method not found: ${method}`) };
  }

  private async notification(method: string, params: Json, ctx: CallContext): Promise<ProxyReply> {
    if (method === "notifications/cancelled") {
      const flight = this.inflight.get(JSON.stringify([ctx.callerId, params.requestId ?? null]));
      if (flight) {
        flight.cancelled = true;
        try { // built by the proxy: the upstream id of the call, and no text from the client
          await this.o.upstream.request({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: flight.upstreamId, reason: "cancelled by the client" } });
        } catch { /* best effort: the claim stays, the outcome is unknown either way */ }
      }
      return { status: 202, body: null };
    }
    // Of the client's other notifications only notifications/initialized (the legacy lifecycle after initialize) is
    // passed on, built by the proxy without the client's params; every other one (progress, roots, a vendor's) is
    // dropped: nothing the client adds reaches the upstream outside an approved call.
    if (method === "notifications/initialized") {
      try { await this.o.upstream.request({ jsonrpc: "2.0", method }); } catch { /* notifications are best effort */ }
    }
    return { status: 202, body: null };
  }

  private async toolsList(msg: Json, modern: boolean): Promise<ProxyReply> {
    const sent = builtRequest(msg, modern);
    const reply = await this.forward(sent);
    if (!reply) return { status: 200, body: rpcError(msg.id, -32000, "the upstream answered nothing") };
    if (!isPlainObject(reply.result)) return { status: 200, body: reply };
    if (!Array.isArray(reply.result.tools) || !reply.result.tools.every((t: unknown) => isPlainObject(t))) {
      this.tools = null;
      return { status: 200, body: rpcError(msg.id, FAIL_CLOSED, "Requisition: the tools/list result cannot be read; refused (fail closed)", { code: "catalog_unreadable" }) };
    }
    // a page asked for with a cursor is not the whole listing: it never replaces the definitions the proxy holds, and
    // never marks a tool (cache() judges and marks the full listing)
    const full = !isPlainObject(sent.params) || !("cursor" in sent.params);
    if (full) this.cache(reply.result);
    const withheld = this.checkListing(reply.result.tools, false);
    const out = new Set(withheld.map((w) => w.name));
    const tools = reply.result.tools.filter((t: Json) => typeof t.name === "string" && !out.has(t.name)
      && this.marked(t.name, this.o.registry.get(t.name)?.pin ?? null) === null
      && (!this.hide || this.o.registry.get(t.name) !== null) && headerParams(t.inputSchema) !== null);
    const result: Json = { ...reply.result, tools };
    if (withheld.length) {
      const meta = isPlainObject(result._meta) ? { ...result._meta } : {};
      meta.requisition = { ...(isPlainObject(meta.requisition) ? meta.requisition : {}), withheld };
      result._meta = meta;
    }
    if (modern) {
      if (typeof result.ttlMs !== "number") result.ttlMs = 0;
      if (result.cacheScope !== "public" && result.cacheScope !== "private") result.cacheScope = "private";
    }
    return { status: 200, body: { ...reply, result } };
  }

  private static error(text: string, meta?: Json): Json {
    return { content: [{ type: "text", text: "Requisition: " + text }], isError: true, ...(meta ? { _meta: { requisition: meta } } : {}) };
  }

  private async toolsCall(params: Json, rpcId: unknown, ctx: CallContext): Promise<{ result: Json | null } | { error: Json }> {
    const name = params.name;
    if (typeof name !== "string") return { error: { code: INVALID_PARAMS, message: "tools/call needs a tool name" } };
    const toolArgs = params.arguments ?? Object.create(null);
    if (!isPlainObject(toolArgs)) return { error: { code: INVALID_PARAMS, message: "tools/call arguments must be an object" } };
    if (rpcId === null || typeof rpcId === "boolean" || (typeof rpcId !== "string" && !(typeof rpcId === "number" && Number.isSafeInteger(rpcId)))) {
      return { error: { code: INVALID_REQUEST, message: "tools/call needs a string or integer id" } };
    }
    if (typeof ctx?.callerId !== "string" || ctx.callerId === "") return { result: McpProxy.error("the caller is not identified; denied, nothing was forwarded") };
    const binding = this.o.registry.get(name);
    if (binding === null) return { result: McpProxy.error(`tool ${JSON.stringify(name)} is not registered with Requisition; denied, nothing was forwarded`) };
    try {
      return { result: await this.call(name, binding, toolArgs, rpcId as string | number, params, ctx) };
    } catch (error: any) {
      this.event("failed_closed", { tool: name, error: error?.name });
      return { result: McpProxy.error(`internal error (${error?.name ?? "Error"}); the tool did not run (fail closed)`) };
    }
  }

  private async call(name: string, binding: NonNullable<ReturnType<ToolRegistry["get"]>>, toolArgs: Json, rpcId: string | number,
    params: Json, ctx: CallContext): Promise<Json | null> {
    const gate = this.o.gate;
    const store = gate.store;
    const meta: Json = {};
    try {
      const refused = await this.catalogRefusal(binding, true); // G2: before anything is proposed, on the CURRENT listing
      if (refused !== null) {
        return McpProxy.error(`tool ${JSON.stringify(name)} is refused (${refused}): its listed definition is not the registered one; nothing was proposed`,
          { status: "refused", code: refused });
      }
    } catch (error) {
      if (error instanceof StoreError) return McpProxy.error("the relying party's store is unavailable; the tool did not run (fail closed)");
      throw error;
    }
    const args = argumentsObject(this.o.agentName, this.o.session, binding.actType, toolArgs, binding.pin);
    let key: string;
    let decision: Decision | null;
    try {
      checkArguments(args);
      binding.schema?.validate(args);
      const ah = actHash(binding.actType, args);
      meta.act_hash = ah;
      const definition = await this.toolDefinition(name);
      if (definition !== null && definition.params === null) {
        return McpProxy.error(`the upstream's definition of ${JSON.stringify(name)} carries an invalid x-mcp-header annotation; refused, nothing was proposed`);
      }
      key = idempotencyKey("requisition-ts/mcp-proxy", this.o.proxyId, ctx.callerId, rpcId, ah);
      const done = store.get("target_results", key);
      if (done !== null) return this.answerDone(key, done, meta);
      decision = await gate.replayStored(key, args);
      if (decision === null) {
        // the proposal is this caller's (on this proxy id): another caller never finds it, nor it another caller's
        const sanction = await gate.propose(binding.actType, args, { schema: binding.schema, caller: this.proposalCaller(ctx.callerId), tool: name });
        meta.request_id = sanction.requestId;
        if (sanction.tool !== name) { // the request was asked for through another tool (a store kept across a configuration change)
          return McpProxy.error(`the request for this act was asked for through tool ${JSON.stringify(sanction.tool)}, not ${JSON.stringify(name)}; `
            + "refused, the tool did not run and nothing was executed", { ...meta, code: "tool_mismatch" });
        }
        this.event(sanction.status, { request_id: sanction.requestId, act_hash: ah });
        if (sanction.status === "pending") {
          return McpProxy.error(`awaiting approval ${sanction.requestId} (${sanction.approvalUrl}); the tool did not run. Call again once it is approved.`,
            { ...meta, status: "pending", approval_url: sanction.approvalUrl });
        }
        if (sanction.status === "refused") {
          return McpProxy.error(`sanction request ${sanction.requestId} was refused (${sanction.refusedCode}); the tool did not run`,
            { ...meta, status: "refused", code: sanction.refusedCode });
        }
        decision = await gate.execute(sanction, args, key);
      }
    } catch (error: any) {
      if (error instanceof IntakeRefusal || error instanceof CanonicalRefusal) return McpProxy.error(`arguments refused before sending (${error.code} at ${error.path || "(top)"}); nothing was proposed`, meta);
      if (error instanceof StaleExecute) return McpProxy.error("the stored execute for this call has expired; the tool did not run (fail closed)", meta);
      if (error instanceof RequisitionUnavailable) return McpProxy.error("Requisition unavailable; the tool did not run (fail closed)", meta);
      if (error instanceof StoreError) return McpProxy.error("the relying party's store is unavailable; the tool did not run (fail closed)", meta);
      if (error instanceof FenceRefused) return McpProxy.error(`${error.message}; the tool did not run`, { ...meta, code: error.code });
      if (error instanceof ReleaseRefused) {
        this.event("release_refused", { act_hash: meta.act_hash, code: error.code });
        return McpProxy.error(`${error.message}; the tool did not run`, { ...meta, code: error.code });
      }
      if (error instanceof RequisitionError) return McpProxy.error(`Requisition refused the check (${(error as any).code ?? error.name}); the tool did not run (fail closed)`, meta);
      throw error;
    }
    return this.run(name, toolArgs, params, key, decision, meta, rpcId, ctx);
  }

  /** A stored result is replayed only until the stored execute's not_after; never a second run. */
  private answerDone(key: string, done: Json, meta: Json): Json {
    if (done.state !== "done") {
      return McpProxy.error(`this call was forwarded to the tool under statement ${done.statement_id}; its outcome is unknown; do not call it again for this approval`,
        { ...meta, statement_id: done.statement_id, outcome: "unknown", forwarded: true });
    }
    const stored = this.o.gate.store.get("executes", key);
    const until = parseInstant(stored?.not_after);
    if (until !== null && this.o.gate.now().getTime() < until.getTime()) {
      const r = done.result;
      return { ...r, _meta: { ...(r._meta ?? {}), requisition: { ...(r._meta?.requisition ?? {}), replayed: true } } };
    }
    return McpProxy.error(`this call already ran under statement ${done.statement_id}; it is not run again; a new call needs a new JSON-RPC id and a new approval`,
      { ...meta, statement_id: done.statement_id, already_ran: true });
  }

  private async run(name: string, toolArgs: Json, params: Json, key: string, decision: Decision, meta: Json, rpcId: string | number, ctx: CallContext): Promise<Json | null> {
    const gate = this.o.gate;
    const store = gate.store;
    const facts = { statement_id: decision.statementId, receipt_hash: decision.decision.receipt_hash, verdict: decision.verdict };
    meta = { ...meta, ...facts, code: decision.code };
    this.event("decision", { ...facts, code: decision.code, replayed: decision.replayed });
    if (!decision.allowed) {
      return McpProxy.error(`signed deny ${decision.code}; the tool did not run`,
        { ...meta, decision: decision.decision, ...(decision.response.cosignature ? { cosignature: decision.response.cosignature } : {}) });
    }
    if (!decision.signatureChecked) return McpProxy.error("the allow's signature was not checked here; the tool did not run", meta);
    if (decision.released !== true) return McpProxy.error("the allow is not released to this proxy (not the first answer of its nonce claim, and no release held here); the tool did not run", { ...meta, code: "release_unreadable" });
    if (!gate.runnable(decision)) return McpProxy.error(`the allow's exec_not_after (${decision.execNotAfter}) has passed; the tool did not run`, meta);
    let headers: Record<string, string> = {};
    // the tool forwarded is the one this execute was made for (as the proposal stored it); an execute stored for
    // another tool, or stored without one (by 0.2.0, or through the SDK), is never forwarded here
    const approvedTool = (() => { try { return store.get("executes", key)?.tool; } catch { return undefined; } })();
    if (approvedTool !== name) {
      return McpProxy.error(`the allow was given for a call of tool ${JSON.stringify(approvedTool ?? null)}, not ${JSON.stringify(name)}; the tool did not run`,
        { ...meta, code: "tool_mismatch" });
    }
    // the arguments forwarded are the approved bytes: the stored execute body's display_projection.args
    let forwardedArgs: Json;
    try {
      const body = parseStrict(Store.bodyOf(store.get("executes", key))) as Json;
      const approved = isPlainObject(body?.display_projection) ? body.display_projection.args : undefined;
      if (!isPlainObject(approved) || !encode(approved).equals(encode(toolArgs))) {
        return McpProxy.error("the call's arguments are not the approved ones; the tool did not run", { ...meta, code: "arguments_mismatch" });
      }
      forwardedArgs = JSON.parse(encode(approved).toString("utf8"));
    } catch (error) {
      if (error instanceof StoreError) return McpProxy.error("the relying party's store is unavailable; the tool did not run (fail closed)", meta);
      return McpProxy.error("the approved arguments cannot be read back; the tool did not run (fail closed)", meta);
    }
    try {
      // G2 recompute-now: the definition as the upstream lists it NOW, just before the claim and the forward
      const binding = this.o.registry.get(name);
      const drift = binding ? await this.catalogRefusal(binding, true) : null;
      if (drift !== null) {
        return McpProxy.error(`tool ${JSON.stringify(name)}'s definition changed since it was registered (${drift}); the tool did not run`,
          { ...meta, code: drift });
      }
      const definition = await this.toolDefinition(name);
      for (const p of definition?.params ?? []) {
        const text = headerText(valueAt(toolArgs, p.path));
        if (text !== null) headers[`mcp-param-${p.header.toLowerCase()}`] = encodeHeaderValue(text);
      }
      // the listings above can take up to the upstream timeout each; the signed exec_not_after is checked
      // again here, after every slow step and immediately before the claim (nothing slow comes between it and the forward)
      if (!gate.runnable(decision)) return McpProxy.error(`the allow's exec_not_after (${decision.execNotAfter}) has passed; the tool did not run`, meta);
      gate.claim(decision, null, { tool: name, key, form: "mcp-proxy" });
      store.createIfAbsent("target_results", key, { state: "forwarding", statement_id: decision.statementId });
    } catch (error: any) {
      if (error instanceof FenceRefused || error instanceof ReleaseRefused || error instanceof AllowExpired) return McpProxy.error(`${error.message}; the tool did not run`, { ...meta, code: error.code });
      if (error instanceof StoreError) return McpProxy.error("the relying party's store is unavailable; the tool did not run (fail closed)", meta);
      throw error;
    }
    // From here the call IS forwarded: no answer may say it did not run.
    const flightKey = JSON.stringify([ctx.callerId, rpcId]);
    const upstreamId = this.upstreamId();
    const flight = { upstreamId, cancelled: false };
    this.inflight.set(flightKey, flight);
    const outMeta = forwardedMeta(params._meta);
    const upstreamMsg = { jsonrpc: "2.0", id: upstreamId, method: "tools/call",
      params: { name: approvedTool, arguments: forwardedArgs, ...(outMeta ? { _meta: outMeta } : {}) } };
    let reply: Json | null = null;
    let failure: string | null = null;
    let timer: NodeJS.Timeout | undefined;
    try {
      const timeout = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("upstream timeout")), this.timeoutMs + 50); });
      reply = await Promise.race([this.o.upstream.request(upstreamMsg, { timeoutMs: this.timeoutMs, headers }), timeout]);
      if (reply === null) failure = "no answer";
    } catch (error: any) {
      failure = error?.message ?? "error";
    } finally {
      clearTimeout(timer);
      this.inflight.delete(flightKey);
    }
    const unknown = (why: string): Json => {
      try { store.compareAndSet("target_results", key, { state: "forwarding", statement_id: decision.statementId },
        { state: "unknown", statement_id: decision.statementId, why }); } catch { /* the forwarding mark already says unknown */ }
      return McpProxy.error(`the call was forwarded to the tool under statement ${decision.statementId}; its outcome is unknown (${why}); do not call it again for this approval`,
        { ...meta, outcome: "unknown", forwarded: true });
    };
    if (flight.cancelled) {
      unknown("cancelled by the client");
      return null; // spec: no further messages for a cancelled request
    }
    if (failure !== null || reply === null) return unknown(failure ?? "no answer");
    let upstreamResult: Json;
    let succeeded: boolean;
    let detail: string | undefined;
    if (isPlainObject(reply.error)) {
      upstreamResult = McpProxy.error(`the tool answered an error (${reply.error.code}: ${reply.error.message})`);
      succeeded = false;
      detail = "upstream_error";
    } else if (isPlainObject(reply.result) && reply.result.resultType === "input_required") {
      upstreamResult = McpProxy.error("the tool asked for interactive input (input_required), which per-act approval does not support (v0); "
        + "the call was forwarded and its approval is used");
      succeeded = false;
      detail = "input_required";
    } else if (isPlainObject(reply.result)) {
      upstreamResult = reply.result;
      succeeded = reply.result.isError !== true;
      detail = succeeded ? undefined : "tool_error";
    } else {
      return unknown("a malformed answer");
    }
    const outcome = succeeded ? "succeeded" : "failed";
    const result: Json = { ...upstreamResult, _meta: { ...(upstreamResult._meta ?? {}), requisition: { ...meta, outcome } } };
    try {
      const report = await gate.reportOutcome(decision, succeeded, isPlainObject(reply.error) ? reply.error : upstreamResult, detail);
      result._meta.requisition.outcome_report = report;
      this.event("outcome", { ...facts, outcome, report });
      store.compareAndSet("target_results", key, { state: "forwarding", statement_id: decision.statementId },
        { state: "done", statement_id: decision.statementId, result });
    } catch (error: any) {
      result._meta.requisition.recording_failed = error?.name ?? "Error";
    }
    return result;
  }
}

/** The operator's clearing of catalog marks (G2): every mark of `proxyId` and `tool`, under
 * any pin, moves to catalog_marks_cleared as an append-only record (every clear kept, in order). an earlier requisition-aws said "an operator clears it"
 * and ships no command. Nothing is approved by clearing: the next listing or call re-checks the
 * CURRENT definition and re-marks a tool that is still drifted. Returns how many marks were cleared. */
export function clearCatalogMark(store: import("../store.ts").Store, proxyId: string, tool: string, now: () => number = () => Date.now() / 1000): number {
  let cleared = 0;
  for (const [key, mark] of store.entries("catalog_marks")) {
    if (!isPlainObject(mark) || mark.proxy_id !== proxyId || mark.tool !== tool) continue;
    if (store.moveAppend("catalog_marks", "catalog_marks_cleared", key, (m) => ({ ...m, cleared_at: now() }))) cleared++;
  }
  return cleared;
}
