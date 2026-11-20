// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
import { isIP } from "node:net";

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
 * One digest written twice (in upper and lower case) is refused: one token would name two callers. */
export function configTokens(value: unknown, where: string): Map<string, string> {
  const accepted = "a JSON object from the SHA-256 of a token (64 hex digits, each digest once in any case) to a non-empty caller name";
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw refuse(where, accepted);
  const entries = Object.entries(value as Section);
  if (!entries.every(([k, v]) => TOKEN_DIGEST.test(k) && typeof v === "string" && v !== "")) throw refuse(where, accepted);
  const tokens = new Map<string, string>();
  for (const [k, v] of entries as Array<[string, string]>) {
    const digest = k.toLowerCase();
    if (tokens.has(digest)) throw refuse(where, accepted);
    tokens.set(digest, v);
  }
  return tokens;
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
};

/** The `requisition` section's switches and paths, read before anything is built. */
export function proxySettings(cfg: unknown): ProxySettings {
  const r = section(section(cfg, "the configuration").requisition, "requisition");
  return {
    requirePq: configSwitch(r, "requisition", "require_pq", true),
    allowClassicalOnly: configSwitch(r, "requisition", "allow_classical_only", false),
    allowPlaintextPrivate: configSwitch(r, "requisition", "allow_plaintext_private", false),
    unixSocket: configPath(r, "requisition", "unix_socket"),
  };
}

/** The `http` section (for --http): its allowed origins, read before anything is built. */
export function httpSettings(cfg: unknown): { allowedOrigins: string[]; section: Section } {
  const raw = section(cfg, "the configuration").http;
  const h = raw === undefined ? {} : section(raw, "http");
  return { allowedOrigins: configStrings(h, "http", "allowed_origins"), section: h };
}
