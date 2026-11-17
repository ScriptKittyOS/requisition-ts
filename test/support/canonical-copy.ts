// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// A SECOND CanonicalPayload v3 encoder, for the test fakes only (as bin/verify_offline.py keeps a
// second copy of requisition_aws/canonical.py). The fakes must never depend on the code under test;
// test/support-sanity.test.ts pins this copy to the Elixir corpus, so it is a known-good stand-in.
// Domain: null, booleans, safe integers, strings (no lone surrogates), arrays, plain objects.

import { createHash } from "node:crypto";

export const ACT_HASH_ALG = "sha384+canonical_payload.v3";

const SHORT: Record<number, string> = { 0x08: "\\b", 0x09: "\\t", 0x0a: "\\n", 0x0c: "\\f", 0x0d: "\\r", 0x22: '\\"', 0x5c: "\\\\" };

function str(s: string): string {
  if (!s.isWellFormed()) throw new Error("invalid_string");
  let out = '"';
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (SHORT[cp] !== undefined) out += SHORT[cp];
    else if (cp < 0x20) out += "\\u" + cp.toString(16).toUpperCase().padStart(4, "0");
    else out += ch;
  }
  return out + '"';
}

function enc(v: unknown): string {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("float_refused");
    return Object.is(v, -0) ? "0" : String(v);
  }
  if (typeof v === "string") return str(v);
  if (Array.isArray(v)) return "[" + v.map(enc).join(",") + "]";
  if (typeof v === "object") {
    const keys = Object.keys(v as object).sort(); // JS string order = UTF-16 code unit order
    return "{" + keys.map((k) => str(k) + ":" + enc((v as Record<string, unknown>)[k])).join(",") + "}";
  }
  throw new Error("unencodable");
}

export function encode(v: unknown): Buffer {
  return Buffer.from(enc(v), "utf8");
}

export function actHash(actType: string, args: Record<string, unknown>): string {
  const withType: Record<string, unknown> = Object.create(null);
  for (const k of Object.keys(args)) withType[k] = args[k];
  withType["act_type"] = actType;
  return createHash("sha384").update(encode(withType)).digest("hex");
}

export function displayDigest(args: unknown): string {
  return createHash("sha256").update(encode(args)).digest("hex");
}

export function sha256hex(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}
