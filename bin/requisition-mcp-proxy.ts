#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// requisition-mcp-proxy --config <file.json> (--stdio | --http [--port N] [--host H])
// requisition-mcp-proxy --config <file.json> --clear-catalog-mark <proxy-id> <tool>   (the operator: tool digest marks)
//
// The config (JSON):
//   requisition: {url, credential_file, principal, keys_file, require_pq (default true), approval_base_url,
//                 unix_socket?, allow_plaintext_private?, allow_classical_only?, accept_signers?, keys_max_age_seconds?}
//   store: path (node:sqlite), allow_single_instance_store: true (REQUIRED: the store is one SQLite file on this host
//   and there is no store shared between instances; absent or false refuses to start, 78),
//   seed: a requisition.lab.seed.v1 file, tools: {tool_name: act_type},
//   agent, session, proxy_id, caller_id (stdio), upstream: {command, args, env, pass_env} | {url},
//   (the child gets PATH, HOME, LANG, LC_ALL, TZ, TMPDIR, the names in pass_env and the values in env; never the credential)
//   http (for --http): {tokens_file (JSON {sha256 hex of a token: caller id}), allowed_origins?, path?}
// Every member is read by src/config.ts: names and paths are strings that are not blank; upstream is exactly
// {command, args?, env?, pass_env?} or {url} (https unless loopback, or a private IP literal with allow_plaintext_private);
// proxy_id and caller_id are non-empty strings (caller_id absent: local), --port a decimal port 0..65535,
// upstream.pass_env a list of variable names and upstream.env an object of names to strings.
// The switches take true or false, the seconds a finite number above zero, unix_socket a non-empty path,
// allowed_origins a list of non-empty strings, the tokens file 64 hex digits (each digest once) to a non-empty caller
// name, --host a host name or an IP literal (src/config.ts): any other value refuses to start (78), naming the setting;
// none falls back to a weaker setting. The seconds are at most 86400 (one day).
// Exit codes: 0 done; 78 (EX_CONFIG) node:sqlite missing or a bad configuration; 70 an internal error.
// stdout carries only MCP messages; every log line goes to stderr.

const log = (s: string) => process.stderr.write(`requisition-mcp-proxy: ${s}\n`);

try {
  await import("node:sqlite");
} catch {
  log("node:sqlite is not available (Node >= 22.13, without --no-experimental-sqlite, is required); refusing to start");
  process.exit(78);
}

// Only the configuration's readers are loaded before the configuration is judged: a refused configuration exits 78
// without loading the rest (the key code, the post-quantum library, the store, the proxy).
import type { McpProxy } from "../src/mcp/proxy.ts";
import type { Store } from "../src/store.ts";
const { readFileSync } = await import("node:fs");
const { parseArgs } = await import("node:util");
const { parseStrict } = await import("../src/json.ts");
const { ConfigError, SINGLE_INSTANCE_STORE, cliHost, cliPort, configSeconds, configSigners, configTokens, deploymentSettings, httpSettings, identitySettings,
  knownMembers, proxySettings, singleInstanceStore, storePath, upstreamSettings } = await import("../src/config.ts");

let built: { proxy: McpProxy; store: Store; upstream: { close(): Promise<void> }; cfg: any;
  callerId: string; http: { allowedOrigins: string[]; tokens: Map<string, string>; path?: string; host: string; port: number } | null };
const args = (() => {
  try {
    return parseArgs({ allowPositionals: true, options: { config: { type: "string" }, stdio: { type: "boolean" },
      http: { type: "boolean" }, port: { type: "string" }, host: { type: "string" }, "clear-catalog-mark": { type: "boolean" } } });
  } catch (error: any) { // an argument the parser cannot take (e.g. --port -1) is a bad configuration: 78, never a crash
    log(`configuration refused: ${error?.message ?? error}`);
    process.exit(78);
  }
})();
const { values, positionals } = args;
if (values["clear-catalog-mark"]) {
  // the operator's command: needs only the store; every mark of <proxy-id> and <tool> (any pin) is cleared and kept as a
  // record; nothing is approved by it (the next listing or call re-checks the current definition)
  try {
    if (!values.config || positionals.length !== 2) throw new Error("usage: --config FILE --clear-catalog-mark <proxy-id> <tool>");
    const cfg: any = parseStrict(readFileSync(values.config));
    knownMembers(cfg);
    const path = storePath(cfg);
    const { Store } = await import("../src/store.ts");
    const store = new Store(path);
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
  knownMembers(cfg); // a member this command does not read (a misspelt switch) refuses first
  const settings = proxySettings(cfg); // every switch and path first: an unaccepted value refuses before anything is built
  singleInstanceStore(cfg); // a per-instance store is never run unseen: the configuration must say so, or the command refuses
  const up = upstreamSettings(cfg, { allowPlaintextPrivate: settings.allowPlaintextPrivate }); // {command, args, env, pass_env} or {url}
  const d = deploymentSettings(cfg, { allowPlaintextPrivate: settings.allowPlaintextPrivate, unixSocket: settings.unixSocket }); // names, paths, urls, tools
  const identity = identitySettings(cfg); // proxy_id (required) and caller_id (stdio; absent: local), non-empty strings
  let http: { allowedOrigins: string[]; tokens: Map<string, string>; path?: string; host: string; port: number } | null = null;
  if (values.http) {
    const host = cliHost(values.host);
    const port = cliPort(values.port);
    const h = httpSettings(cfg);
    if (h.tokensFile === undefined) throw new ConfigError("http.tokens_file must be a string that is not empty or only blanks (required for --http); refusing to start");
    const tokens = configTokens(parseStrict(readFileSync(h.tokensFile)), "http.tokens_file");
    http = { allowedOrigins: h.allowedOrigins, tokens, path: h.path, host, port };
  }
  configSigners(cfg.requisition, "requisition", "accept_signers"); // keysFromConfig reads these two with the same readers;
  configSeconds(cfg.requisition, "requisition", "keys_max_age_seconds", 300); // here they refuse before anything is loaded
  // the configuration is judged: load the rest
  const { Client } = await import("../src/client.ts");
  const { Gate } = await import("../src/gate.ts");
  const { keysFromConfig } = await import("../src/keys.ts");
  const { Store } = await import("../src/store.ts");
  const { ToolRegistry } = await import("../src/registry.ts");
  const { McpProxy } = await import("../src/mcp/proxy.ts");
  const { StdioUpstream, HttpUpstream } = await import("../src/mcp/upstream.ts");
  const r = d.requisition;
  const credential = readFileSync(r.credentialFile, "utf8").trim();
  const client = new Client({ baseUrl: r.url, credential, principal: r.principal,
    unixSocket: settings.unixSocket, allowPlaintextPrivate: settings.allowPlaintextPrivate, caFile: settings.caFile });
  const keys = keysFromConfig(cfg.requisition); // keys_file (checked above), accept_signers, keys_max_age_seconds: the readers in src/config.ts
  const store = new Store(d.store);
  const gate = new Gate(client, store, { approvalBaseUrl: r.approvalBaseUrl, keys, requirePq: settings.requirePq, allowClassicalOnly: settings.allowClassicalOnly });
  const registry = ToolRegistry.fromSeed(d.seed, d.tools);
  const upstream = up.kind === "stdio"
    ? new StdioUpstream(up.command, up.args, { env: up.env, passEnv: up.passEnv, withhold: [credential] })
    : new HttpUpstream(up.url, { caFile: up.caFile, allowPlaintextPrivate: settings.allowPlaintextPrivate });
  const proxy = new McpProxy({ gate, registry, upstream, proxyId: identity.proxyId, agentName: d.agent, session: d.session,
    onEvent: (kind, d) => log(`${kind} ${d.request_id ?? d.statement_id ?? ""}`.trim()) });
  built = { proxy, store, upstream, cfg, callerId: identity.callerId, http };
  log(`SINGLE-INSTANCE STORE (${SINGLE_INSTANCE_STORE}): ${store.path} serves this one instance of proxy ${JSON.stringify(identity.proxyId)}; `
    + "a second instance with its own store does not see this one's claims and is refused every approval answered here");
} catch (error: any) {
  log(`configuration refused: ${error?.message ?? error}`);
  process.exit(78);
}

try {
  if (values.stdio) {
    log(`every stdio client of this configuration acts as caller ${JSON.stringify(built.callerId)} and shares its approvals; `
      + "give each client its own caller_id (its own configuration) to keep their approvals apart");
    const { serveStdio } = await import("../src/mcp/stdio.ts");
    await serveStdio(built.proxy, process.stdin, process.stdout, { callerId: built.callerId });
    await built.upstream.close();
    built.store.close();
    process.exit(0);
  } else {
    const http = built.http!;
    const { startHttp } = await import("../src/mcp/http.ts");
    const server = await startHttp(built.proxy, { tokens: http.tokens, allowedOrigins: http.allowedOrigins, path: http.path,
      host: http.host, port: http.port });
    log(`listening on ${server.url}`);
    const stop = async () => { await server.close(); await built.upstream.close(); built.store.close(); process.exit(0); };
    process.on("SIGTERM", stop);
    process.on("SIGINT", stop);
  }
} catch (error: any) {
  log(`failed: ${error?.name ?? "Error"}`);
  process.exit(70);
}
