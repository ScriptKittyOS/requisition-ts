// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
import { isIP } from "node:net";
import { plaintextAllowed } from "./client.ts";

// The one reader of the proxy configuration's settings that switch or loosen a control. Each setting accepts a closed
// set of values; any other value is a ConfigError that names the setting and what it accepts (the command refuses to
// start, exit 78). It never falls back to a weaker setting. An absent setting (undefined) keeps its default, which is
// the safe one; JSON null is not absent and is refused. The value itself is never repeated in the message.

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

type Section = Record<string, unknown>;

const refuse = (where: string, accepted: string): ConfigError => new ConfigError(`${where} must be ${accepted}; refusing to start`);

function section(value: unknown, where: string): Section {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw refuse(where, "a JSON object");
  return value as Section;
}

/** true or false, exactly (a JSON boolean). */
export function configSwitch(s: Section, where: string, key: string, fallback: boolean): boolean {
  const v = s[key];
  if (v === undefined) return fallback;
  if (v !== true && v !== false) throw refuse(`${where}.${key}`, `true or false (a JSON boolean; absent: ${fallback})`);
  return v;
}

/** The largest number of seconds a setting takes: one day. */
export const MAX_SECONDS = 86400;

/** A number of seconds above zero and at most one day (a JSON number). */
export function configSeconds(s: Section, where: string, key: string, fallback: number): number {
  const v = s[key];
  if (v === undefined) return fallback;
  if (typeof v !== "number" || !Number.isFinite(v) || !(v > 0) || v > MAX_SECONDS) {
    throw refuse(`${where}.${key}`, `a number of seconds above zero and at most ${MAX_SECONDS} (one day)`);
  }
  return v;
}

/** A non-empty string, when present. */
export function configPath(s: Section, where: string, key: string): string | undefined {
  const v = s[key];
  if (v === undefined) return undefined;
  if (typeof v !== "string" || v === "") throw refuse(`${where}.${key}`, "a non-empty path, or absent");
  return v;
}

/** A list of non-empty strings, when present (absent: the empty list). */
export function configStrings(s: Section, where: string, key: string): string[] {
  const v = s[key];
  if (v === undefined) return [];
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string" && x !== "")) throw refuse(`${where}.${key}`, "a list of non-empty strings, or absent");
  return [...v];
}

const TOKEN_DIGEST = /^[0-9a-fA-F]{64}$/;

/** The tokens file's content: an object from the SHA-256 of a bearer token (64 hex digits) to a non-empty caller name.
 * One digest written twice (in upper and lower case) is refused: one token would name two callers. One caller name
 * written for two digests is refused too: two tokens would be one caller, sharing each other's approvals. */
export function configTokens(value: unknown, where: string): Map<string, string> {
  const accepted = "a JSON object from the SHA-256 of a token (64 hex digits, each digest once in any case) to a non-empty caller name, "
    + "each caller name once (two tokens on one name would be one caller sharing its approvals)";
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw refuse(where, accepted);
  const entries = Object.entries(value as Section);
  if (!entries.every(([k, v]) => TOKEN_DIGEST.test(k) && typeof v === "string" && v !== "")) throw refuse(where, accepted);
  const tokens = new Map<string, string>();
  for (const [k, v] of entries as Array<[string, string]>) {
    const digest = k.toLowerCase();
    if (tokens.has(digest) || [...tokens.values()].includes(v)) throw refuse(where, accepted);
    tokens.set(digest, v);
  }
  return tokens;
}

/** requisition.accept_signers: "any" exactly (no signer label is required), or a non-empty list of non-empty signer
 * labels; absent: ["kms"]. null means "any" is not given here: it is refused. */
export function configSigners(s: Section, where: string, key: string): string[] | null {
  const v = s[key];
  if (v === undefined) return ["kms"];
  if (v === "any") return null;
  if (Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === "string" && x !== "")) return [...v] as string[];
  throw refuse(`${where}.${key}`, 'a non-empty list of signer labels, or "any" (absent: ["kms"])');
}

/** Who the proxy is and, over stdio, who calls it: proxy_id (required) scopes every caller and every key; caller_id
 * (absent: "local") is the one stdio caller. Each a non-empty string. */
export function identitySettings(cfg: unknown): { proxyId: string; callerId: string } {
  const top = section(cfg, "the configuration");
  const name = (key: string, fallback?: string): string => {
    const v = top[key];
    if (v === undefined && fallback !== undefined) return fallback;
    if (typeof v !== "string" || v.trim() === "") throw refuse(key, `a string that is not empty or only blanks${fallback !== undefined ? ` (absent: ${fallback})` : " (required)"}`);
    return v;
  };
  return { proxyId: name("proxy_id"), callerId: name("caller_id", "local") };
}

/** The command's --port: a decimal port number, 0 (any free port) to 65535; absent, 0. */
export function cliPort(value: string | undefined): number {
  if (value === undefined) return 0;
  if (!/^[0-9]{1,5}$/.test(value) || Number(value) > 65535) throw refuse("--port", "a decimal port number from 0 to 65535 (absent: 0)");
  return Number(value);
}

const HOST_NAME = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;

/** The command's --host: a host name or an IP literal; absent, loopback. */
export function cliHost(value: string | undefined): string {
  if (value === undefined) return "127.0.0.1";
  if (isIP(value) === 0 && !HOST_NAME.test(value)) throw refuse("--host", "a host name or an IP literal (absent: 127.0.0.1)");
  return value;
}

export type ProxySettings = {
  requirePq: boolean;
  allowClassicalOnly: boolean;
  allowPlaintextPrivate: boolean;
  unixSocket: string | undefined;
  /** requisition.ca_file: the only trust anchors of an https requisition.url (absent: Node's bundled root store). */
  caFile: string | undefined;
};

/** The `requisition` section's switches and paths, read before anything is built. */
export function proxySettings(cfg: unknown): ProxySettings {
  const r = section(section(cfg, "the configuration").requisition, "requisition");
  return {
    requirePq: configSwitch(r, "requisition", "require_pq", true),
    allowClassicalOnly: configSwitch(r, "requisition", "allow_classical_only", false),
    allowPlaintextPrivate: configSwitch(r, "requisition", "allow_plaintext_private", false),
    unixSocket: configPath(r, "requisition", "unix_socket"),
    caFile: configPath(r, "requisition", "ca_file"),
  };
}

/** The name of the switch that says the proxy's store serves a single instance. */
export const SINGLE_INSTANCE_STORE = "allow_single_instance_store";

/** The store is one SQLite file that only the instances opening that same file share, and this package has no store
 * shared between hosts. A proxy is therefore never started on a per-instance store unseen: the configuration must say
 * `allow_single_instance_store: true` (exactly the JSON boolean). Absent or false refuses to start; any other value
 * refuses too. With a second instance that has its own store, an approval answered to one instance is refused by the
 * other (gate.ts, the release rule), and the other's single-use memory (F1) does not see this one's claims. */
export function singleInstanceStore(cfg: unknown): void {
  const top = section(cfg, "the configuration");
  if (configSwitch(top, "the configuration", SINGLE_INSTANCE_STORE, false) !== true) {
    throw new ConfigError(`${SINGLE_INSTANCE_STORE} must be true; refusing to start: the store is one SQLite file on this host and this version `
      + "has no store shared between instances. Run exactly one instance of a proxy_id (or have every instance open the same store file on "
      + `one host), and say so with ${SINGLE_INSTANCE_STORE}: true. A second instance with its own store does not see this one's claims`);
  }
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** A string that is not empty or only blanks (a name or a path). */
function configText(s: Section, where: string, key: string): string {
  const v = s[key];
  if (typeof v !== "string" || v.trim() === "") throw refuse(where === "" ? key : `${where}.${key}`, "a string that is not empty or only blanks (required)");
  return v;
}

/** An absolute http(s) URL with a host and no user name or password. Plain http only where `plain(host)` says so. */
function configUrl(v: unknown, name: string, plain: (host: string) => boolean, plainSays: string): string {
  const accepted = `an absolute http(s) URL with no user name or password${plainSays}`;
  if (typeof v !== "string" || v.trim() === "") throw refuse(name, accepted);
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    throw refuse(name, accepted);
  }
  if ((u.protocol !== "http:" && u.protocol !== "https:") || !u.hostname || u.username !== "" || u.password !== "") throw refuse(name, accepted);
  if (u.protocol === "http:" && !plain(u.hostname)) throw refuse(name, accepted);
  return v;
}

const PLAIN_SAYS = "; https unless the host is loopback (or a private IP literal with requisition.allow_plaintext_private: true)";

export type UpstreamSettings =
  | { kind: "stdio"; command: string; args: string[]; passEnv: string[]; env: Record<string, string> }
  | { kind: "http"; url: string; caFile?: string };

/** The `upstream` section: exactly {command, args?, env?, pass_env?} for a child process (command a string that is not
 * blank, args a list of strings, pass_env a list of variable names, env an object of variable names to strings) or
 * {url} for Streamable HTTP (an absolute http(s) URL, judged as requisition.url is: https unless loopback, or a
 * private IP literal with requisition.allow_plaintext_private). Required; no other member. */
export function upstreamSettings(cfg: unknown, o: { allowPlaintextPrivate?: boolean } = {}): UpstreamSettings {
  const u = section(section(cfg, "the configuration").upstream, "upstream");
  const keys = Object.keys(u);
  const shape = "{command, args?, env?, pass_env?} for a child process, or {url, ca_file?} for Streamable HTTP, with no other member";
  if ("url" in u) {
    if (!keys.every((k) => ["url", "ca_file"].includes(k))) throw refuse("upstream", shape);
    const url = configUrl(u.url, "upstream.url", (h) => plaintextAllowed(h, !!o.allowPlaintextPrivate), PLAIN_SAYS);
    const caFile = configPath(u, "upstream", "ca_file");
    return caFile === undefined ? { kind: "http", url } : { kind: "http", url, caFile };
  }
  if (!("command" in u) || !keys.every((k) => ["command", "args", "env", "pass_env"].includes(k))) throw refuse("upstream", shape);
  const command = configText(u, "upstream", "command");
  const args = u.args;
  if (args !== undefined && (!Array.isArray(args) || !args.every((x) => typeof x === "string"))) throw refuse("upstream.args", "a list of strings, or absent");
  const pass = u.pass_env;
  if (pass !== undefined && (!Array.isArray(pass) || !pass.every((x) => typeof x === "string" && ENV_NAME.test(x)))) {
    throw refuse("upstream.pass_env", "a list of environment variable names ([A-Za-z_][A-Za-z0-9_]*), or absent");
  }
  const env = u.env;
  if (env !== undefined && (env === null || typeof env !== "object" || Array.isArray(env)
      || !Object.entries(env as Section).every(([k, v]) => ENV_NAME.test(k) && typeof v === "string"))) {
    throw refuse("upstream.env", "an object of environment variable names to strings, or absent");
  }
  return { kind: "stdio", command, args: [...((args as string[] | undefined) ?? [])], passEnv: [...((pass as string[] | undefined) ?? [])],
    env: { ...((env as Record<string, string> | undefined) ?? {}) } };
}

export type ToolSpec = string | { act_type: string; tool_digest?: string };

/** The members of the configuration that are names, paths and the Requisition endpoint (every member the command reads
 * that no other reader here reads). store, seed, agent, session, requisition.credential_file, requisition.principal,
 * requisition.keys_file: strings that are not empty or only blanks. requisition.url: an absolute http(s) URL, https
 * unless loopback, a private IP literal with allow_plaintext_private, or any host over unix_socket (as the client
 * judges it). requisition.approval_base_url: an absolute http(s) URL (a link shown to callers). tools: an object of
 * tool names to an act type or {act_type, tool_digest?}, every name and value a string that is not blank. */
export function deploymentSettings(cfg: unknown, o: { allowPlaintextPrivate?: boolean; unixSocket?: string } = {}): {
  store: string; seed: string; agent: string; session: string; tools: Record<string, ToolSpec>;
  requisition: { url: string; credentialFile: string; principal: string; keysFile: string; approvalBaseUrl: string };
} {
  const top = section(cfg, "the configuration");
  const r = section(top.requisition, "requisition");
  const tools = top.tools;
  const blank = (x: unknown) => typeof x !== "string" || x.trim() === "";
  const toolsAccepted = 'an object of tool names to an act type, or to {act_type, tool_digest?}, every name and value a string that is not blank';
  if (tools === null || typeof tools !== "object" || Array.isArray(tools)) throw refuse("tools", toolsAccepted);
  for (const [name, spec] of Object.entries(tools as Section)) {
    const ok = !blank(name) && (typeof spec === "string" ? !blank(spec)
      : spec !== null && typeof spec === "object" && !Array.isArray(spec) && Object.keys(spec).every((k) => k === "act_type" || k === "tool_digest")
        && !blank((spec as Section).act_type) && ((spec as Section).tool_digest === undefined || !blank((spec as Section).tool_digest)));
    if (!ok) throw refuse("tools", toolsAccepted);
  }
  return {
    store: configText(top, "", "store"), seed: configText(top, "", "seed"), agent: configText(top, "", "agent"), session: configText(top, "", "session"),
    tools: tools as Record<string, ToolSpec>,
    requisition: {
      url: configUrl(r.url, "requisition.url", (h) => o.unixSocket !== undefined || plaintextAllowed(h, !!o.allowPlaintextPrivate), PLAIN_SAYS),
      credentialFile: configText(r, "requisition", "credential_file"), principal: configText(r, "requisition", "principal"),
      keysFile: configText(r, "requisition", "keys_file"),
      approvalBaseUrl: configUrl(r.approval_base_url, "requisition.approval_base_url", () => true, ""),
    },
  };
}

/** Every member the command reads (and the README documents), per section. Anything else is refused: a misspelt
 * switch never falls back to its default unseen. */
export const MEMBERS = {
  top: ["requisition", "store", "allow_single_instance_store", "seed", "tools", "agent", "session", "proxy_id", "caller_id", "upstream", "http"],
  requisition: ["url", "credential_file", "principal", "keys_file", "approval_base_url", "require_pq", "allow_classical_only", "accept_signers",
    "keys_max_age_seconds", "unix_socket", "allow_plaintext_private", "ca_file"],
  http: ["tokens_file", "allowed_origins", "path"],
  upstream: ["command", "args", "env", "pass_env", "url", "ca_file"],
  toolEntry: ["act_type", "tool_digest"],
} as const;

/** Refuses (ConfigError, naming it) any member outside MEMBERS: at the top level, in requisition, http and upstream,
 * and in a tools entry written as an object. Run first, before any other reader. */
export function knownMembers(cfg: unknown): void {
  const top = section(cfg, "the configuration");
  const unknown = (s: Section, allowed: readonly string[]) => Object.keys(s).find((k) => !allowed.includes(k));
  const say = (name: string) => refuse(name, "absent: it is not a member this command reads (a misspelling?)");
  const t = unknown(top, MEMBERS.top);
  if (t !== undefined) throw say(t);
  for (const sec of ["requisition", "http", "upstream"] as const) {
    const v = top[sec];
    if (v === null || typeof v !== "object" || Array.isArray(v)) continue; // its own reader refuses a section that is not an object
    const k = unknown(v as Section, MEMBERS[sec]);
    if (k === undefined) continue;
    if (sec === "upstream") throw refuse("upstream", `{command, args?, env?, pass_env?} or {url, ca_file?}; ${JSON.stringify(k)} is not a member this command reads`);
    throw say(`${sec}.${k}`);
  }
  const tools = top.tools;
  if (tools !== null && typeof tools === "object" && !Array.isArray(tools)) {
    for (const [name, spec] of Object.entries(tools as Section)) {
      if (spec !== null && typeof spec === "object" && !Array.isArray(spec)) {
        const k = unknown(spec as Section, MEMBERS.toolEntry);
        if (k !== undefined) throw refuse("tools", `entries of {act_type, tool_digest?} only (tools.${JSON.stringify(name)} holds ${JSON.stringify(k)})`);
      }
    }
  }
}

/** The store path alone (for the operator's --clear-catalog-mark, which needs nothing else). */
export function storePath(cfg: unknown): string {
  return configText(section(cfg, "the configuration"), "", "store");
}

/** The `http` section (for --http): its allowed origins and its path, read before anything is built. */
export function httpSettings(cfg: unknown): { allowedOrigins: string[]; path: string | undefined; tokensFile: string | undefined; section: Section } {
  const raw = section(cfg, "the configuration").http;
  const h = raw === undefined ? {} : section(raw, "http");
  const path = h.path;
  if (path !== undefined && (typeof path !== "string" || !path.startsWith("/"))) throw refuse("http.path", 'a string starting with "/" (absent: /mcp)');
  const tokensFile = h.tokens_file === undefined ? undefined : configText(h, "http", "tokens_file");
  return { allowedOrigins: configStrings(h, "http", "allowed_origins"), path: path as string | undefined, tokensFile, section: h };
}
