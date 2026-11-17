#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// requisition-mcp-proxy --config <file.json> (--stdio | --http [--port N] [--host H])
// requisition-mcp-proxy --config <file.json> --clear-catalog-mark <proxy-id> <tool>   (the operator: G2 marks)
//
// The config (JSON):
//   requisition: {url, credential_file, principal, keys_file, require_pq (default true), approval_base_url,
//                 unix_socket?, allow_plaintext_private?}
//   store: path (node:sqlite), seed: a requisition.lab.seed.v1 file, tools: {tool_name: act_type},
//   agent, session, proxy_id, caller_id (stdio), upstream: {command, args, env} | {url},
//   http (for --http): {tokens_file (JSON {sha256 hex of a token: caller id}), allowed_origins?, path?}
// Exit codes: 0 done; 78 (EX_CONFIG) node:sqlite missing or a bad configuration; 70 an internal error.
// stdout carries only MCP messages; every log line goes to stderr.

const log = (s: string) => process.stderr.write(`requisition-mcp-proxy: ${s}\n`);

try {
  await import("node:sqlite");
} catch {
  log("node:sqlite is not available (Node >= 22.13, without --no-experimental-sqlite, is required); refusing to start");
  process.exit(78);
}

const { readFileSync } = await import("node:fs");
const { parseArgs } = await import("node:util");
const { Client } = await import("../src/client.ts");
const { Gate } = await import("../src/gate.ts");
const { keysFromConfig } = await import("../src/keys.ts");
const { Store } = await import("../src/store.ts");
const { ToolRegistry } = await import("../src/registry.ts");
const { McpProxy } = await import("../src/mcp/proxy.ts");
const { serveStdio } = await import("../src/mcp/stdio.ts");
const { startHttp } = await import("../src/mcp/http.ts");
const { StdioUpstream, HttpUpstream } = await import("../src/mcp/upstream.ts");
const { parseStrict } = await import("../src/json.ts");

let built: { proxy: InstanceType<typeof McpProxy>; store: InstanceType<typeof Store>; upstream: { close(): Promise<void> }; cfg: any };
const { values, positionals } = parseArgs({ allowPositionals: true, options: { config: { type: "string" }, stdio: { type: "boolean" },
  http: { type: "boolean" }, port: { type: "string" }, host: { type: "string" }, "clear-catalog-mark": { type: "boolean" } } });
if (values["clear-catalog-mark"]) {
  // the operator's command: needs only the store; every mark of <proxy-id> and <tool> (any pin) is cleared and kept as a
  // record; nothing is approved by it (the next listing or call re-checks the current definition)
  try {
    if (!values.config || positionals.length !== 2) throw new Error("usage: --config FILE --clear-catalog-mark <proxy-id> <tool>");
    const cfg: any = parseStrict(readFileSync(values.config));
    const store = new Store(cfg.store);
    const { clearCatalogMark } = await import("../src/mcp/proxy.ts");
    const n = clearCatalogMark(store, positionals[0], positionals[1]);
    store.close();
    log(`cleared ${n} catalog mark(s) for proxy ${JSON.stringify(positionals[0])}, tool ${JSON.stringify(positionals[1])}`);
    process.exit(0);
  } catch (error: any) {
    log(`clear refused: ${error?.message ?? error}`);
    process.exit(78);
  }
}
try {
  if (!values.config || values.stdio === values.http) throw new Error("usage: --config FILE (--stdio | --http [--port N])");
  const cfg: any = parseStrict(readFileSync(values.config));
  const r = cfg.requisition;
  const client = new Client({ baseUrl: r.url, credential: readFileSync(r.credential_file, "utf8").trim(), principal: r.principal,
    unixSocket: r.unix_socket, allowPlaintextPrivate: !!r.allow_plaintext_private });
  const keys = keysFromConfig(r); // required; re-read on change; accept_signers defaults to ["kms"]
  const store = new Store(cfg.store);
  const gate = new Gate(client, store, { approvalBaseUrl: r.approval_base_url, keys, requirePq: r.require_pq ?? true, allowClassicalOnly: r.allow_classical_only === true });
  const registry = ToolRegistry.fromSeed(cfg.seed, cfg.tools);
  const up = cfg.upstream ?? {};
  const upstream = up.command ? new StdioUpstream(up.command, up.args ?? [], { env: up.env ?? {} }) : new HttpUpstream(up.url);
  const proxy = new McpProxy({ gate, registry, upstream, proxyId: cfg.proxy_id, agentName: cfg.agent, session: cfg.session,
    onEvent: (kind, d) => log(`${kind} ${d.request_id ?? d.statement_id ?? ""}`.trim()) });
  built = { proxy, store, upstream, cfg };
} catch (error: any) {
  log(`configuration refused: ${error?.message ?? error}`);
  process.exit(78);
}

try {
  if (values.stdio) {
    await serveStdio(built.proxy, process.stdin, process.stdout, { callerId: built.cfg.caller_id ?? "local" });
    await built.upstream.close();
    built.store.close();
    process.exit(0);
  } else {
    const http = built.cfg.http ?? {};
    const tokens = new Map<string, string>(Object.entries(parseStrict(readFileSync(http.tokens_file)) as Record<string, string>));
    const server = await startHttp(built.proxy, { tokens, allowedOrigins: http.allowed_origins ?? [], path: http.path,
      host: values.host ?? "127.0.0.1", port: Number(values.port ?? 0) });
    log(`listening on ${server.url}`);
    const stop = async () => { await server.close(); await built.upstream.close(); built.store.close(); process.exit(0); };
    process.on("SIGTERM", stop);
    process.on("SIGINT", stop);
  }
} catch (error: any) {
  log(`failed: ${error?.name ?? "Error"}`);
  process.exit(70);
}
