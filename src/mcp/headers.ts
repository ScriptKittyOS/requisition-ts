// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Header value encoding (MCP 2026-07-28 streamable-http "Value Encoding", fetched 2026-11-10): a value that is
// not plain visible ASCII (0x21-0x7E, space, tab) without leading/trailing whitespace, or that looks like the
// sentinel, is sent as =?base64?{base64 of its UTF-8}?=; servers decode before comparing.

const SAFE = /^[\x20-\x7e\t]*$/;
const SENTINEL = /^=\?base64\?(.*)\?=$/s;

export function encodeHeaderValue(value: string): string {
  const plain = SAFE.test(value) && value.trim() === value && !(value.startsWith("=?base64?") && value.endsWith("?="));
  return plain ? value : `=?base64?${Buffer.from(value, "utf8").toString("base64")}?=`;
}

/** The =?base64?…?= sentinel decoded (null when malformed), or the value itself; undefined -> null. */
export function decodeHeaderValue(value: string | undefined): string | null {
  if (value === undefined) return null;
  const m = SENTINEL.exec(value);
  if (!m) return value;
  const b64 = m[1];
  if (b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(b64, "base64"));
  } catch {
    return null;
  }
}
