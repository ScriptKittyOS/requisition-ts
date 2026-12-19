// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// CanonicalPayload v3, the act hash, the display digest and Requisition's intake rules: a port of
// requisition-aws requisition_aws/canonical.py, byte for byte. What
// that file says of the Requisition version of 2026-10-26 applies here unchanged.

import { createHash } from "node:crypto";
import { JsonRefusal, MAX_DEPTH, NumberLexeme, parseStrict } from "./json.ts";
import { codePointCompare, isPlainObject } from "./util.ts";

export const ACT_HASH_ALG = "sha384+canonical_payload.v3";
/** The labels this SDK can derive an act hash under. */
// sha384+canonical_payload.v4 is not a label (withdrawn before release): encodeV4 is an encoder only.
export const ACT_HASH_ALGS = [ACT_HASH_ALG] as const;
export const MAX_INTEGER = 9_007_199_254_740_991; // Requisition's integer range at intake
export const RESERVED_TOP_LEVEL = ["act_type", "members", "membership_digest", "cue_ready_digest", "emitter_mode"] as const;

/** A value outside the encoder's domain. Codes as Python's, plus `integer_out_of_range` (JS only). */
export class CanonicalRefusal extends Error {
  readonly code: string;
  readonly path: Array<string | number>;
  constructor(code: string, path: Array<string | number>) {
    super(`canonical payload refused: ${code} at ${JSON.stringify(path)}`);
    this.name = "CanonicalRefusal";
    this.code = code;
    this.path = path;
  }
}

/** A value Requisition's intake would refuse, with the step-0 code it would answer. */
export class IntakeRefusal extends Error {
  readonly code: string;
  readonly path: string;
  constructor(code: string, path = "") {
    super(`${code} at ${path || "(top)"}`);
    this.name = "IntakeRefusal";
    this.code = code;
    this.path = path;
  }
}

// --- the encoder ---------------------------------------------------------------------------------

const SHORT: Record<number, string> = { 0x08: "\\b", 0x09: "\\t", 0x0a: "\\n", 0x0c: "\\f", 0x0d: "\\r", 0x22: '\\"', 0x5c: "\\\\" };

function encString(value: string, path: Array<string | number>): string {
  if (!value.isWellFormed()) throw new CanonicalRefusal("invalid_string", path); // a lone surrogate is not UTF-8
  let out = '"';
  for (const ch of value) {
    const cp = ch.codePointAt(0)!;
    const short = SHORT[cp];
    if (short !== undefined) out += short;
    else if (cp < 0x20) out += "\\u" + cp.toString(16).toUpperCase().padStart(4, "0"); // Jason: upper-case hex
    else out += ch;
  }
  return out + '"';
}

// A term that is not plain JSON data has no canonical bytes, in either version: an array with a hole, an extra own
// property or a prototype other than Array.prototype, an object with a symbol key (an `arguments` object has one), a
// property whose getter throws. Both encoders refuse it `unencodable` (test/canonical-v3-terms.test.ts,
// test/canonical-v4-terms.test.ts). Version 3 is frozen for VALID input: for every term that is plain JSON data,
// enc() writes the bytes it always wrote (the stored corpora under test/vectors pin them).

/** One own property, read once; a getter that throws is `unencodable`, never the caller's own error. */
function readOwn(holder: any, key: string | number, path: Array<string | number>): unknown {
  try {
    return holder[key];
  } catch {
    throw new CanonicalRefusal("unencodable", path);
  }
}

/** The elements of an array that is exactly a dense JSON array: Array.prototype, an own element at EVERY index, and no
 * other own property (no extra name, no symbol). The index walk uses hasOwnProperty: forEach and map skip holes, and
 * join writes a hole as nothing, which is how `[ ,1]` became the non-JSON bytes `[,1]`. Both encoders read an array
 * through this function. */
function denseItems(value: unknown[], path: Array<string | number>): unknown[] {
  if (Object.getPrototypeOf(value) !== Array.prototype) throw new CanonicalRefusal("unencodable", path); // a subclass may render itself
  const items: unknown[] = [];
  for (let i = 0; i < value.length; i++) {
    if (!Object.prototype.hasOwnProperty.call(value, i)) throw new CanonicalRefusal("unencodable", [...path, i]); // a hole
    items.push(readOwn(value, i, [...path, i]));
  }
  if (Reflect.ownKeys(value).length !== value.length + 1) throw new CanonicalRefusal("unencodable", path); // `length` is the +1
  return items;
}

function enc(value: unknown, path: Array<string | number>): string {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isInteger(value)) throw new CanonicalRefusal("float_refused", path);
    if (!Number.isSafeInteger(value)) throw new CanonicalRefusal("integer_out_of_range", path);
    return value === 0 ? "0" : String(value);
  }
  // Requisition's version 3 encoder writes ANY integer as its decimal digits (test/vectors/elixir/int_cases.json). A
  // number beyond 2^53 - 1 is refused above because it no longer holds the digits the caller meant; a bigint holds
  // them exactly, so it is written, inside the safe range too (the same bytes as the number).
  if (typeof value === "bigint") return value.toString();
  if (value instanceof NumberLexeme) throw new CanonicalRefusal("float_refused", path);
  if (typeof value === "string") return encString(value, path);
  if (Array.isArray(value)) return "[" + denseItems(value, path).map((v, i) => enc(v, [...path, i])).join(",") + "]";
  if (isPlainObject(value)) {
    // a symbol key is not a JSON name; an `arguments` object is refused here too (it carries Symbol.iterator)
    if (Object.getOwnPropertySymbols(value).length > 0) throw new CanonicalRefusal("unencodable", path);
    const keys = Object.keys(value);
    for (const k of keys) encString(k, [...path, k]);
    keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)); // UTF-16 code units = the RFC 8785 sort
    return "{" + keys.map((k) => encString(k, path) + ":" + enc(readOwn(value, k, [...path, k]), [...path, k])).join(",") + "}";
  }
  throw new CanonicalRefusal("unencodable", path);
}

/** The CanonicalPayload v3 bytes of `value` (objects, arrays, strings, integers, booleans, null), or a
 * CanonicalRefusal: a term that is not plain JSON data is `unencodable`. An integer is a safe-integer number or a
 * bigint of any size; a number beyond 2^53 - 1 is `integer_out_of_range`. */
export function encode(value: unknown): Buffer {
  return Buffer.from(enc(value, []), "utf8");
}

// --- canonical_payload.v4: a strict subset of RFC 8785 ----------------------------------------------
//
// For every input encodeV4 accepts, its bytes are exactly the bytes RFC 8785 prescribes; everything else is refused
// here, by the encoder (Requisition's version 4 encoder; the shared vectors are test/vectors/canonical_v4). It
// differs from enc() above in four places, each a narrowing: control characters escape in LOWER-case hex (RFC 8785
// 3.2.2.2); a lone surrogate is `lone_surrogate`; an integer outside +-(2^53-1) is `integer_out_of_range` whatever
// carried it (a number, a bigint, a NumberLexeme); nesting stops at MAX_DEPTH (64) containers, `too_deep`. Floats
// stay refused (`float_refused`): version 4 admits no decimals. The reader, canonicalizeV4, also refuses the
// integer lexeme -0 (`negative_zero`): RFC 8785 erratum 7920 (Verified) says a parser SHOULD error on -0, which the
// standard writes 0; encodeV4 is not a reader and writes the number -0 as 0. A term that is not plain JSON data is
// `unencodable`, as in version 3 (the note above enc()): an array with a hole or an extra own property or a prototype
// other than Array.prototype, an object with a symbol key (an `arguments` object has one), a property whose getter
// throws (test/canonical-v4-terms.test.ts; JSON text cannot express these, so the shared vectors cannot).
//
// REASON PRECEDENCE, when a text has more than one fault. The reason is a function of the text alone, the same in all four
// implementations (Requisition's version 4 encoder, requisition-aws's canonical.py, its offline verifier's copy and this
// canonicalizeV4); the rows of group "two-faults" in test/vectors/canonical_v4/vectors.jsonl pin it, and requisition's
// four-way comparison tool compares the reason code of every row. The text is refused with the FIRST reason of this list
// that applies, whatever the positions of the faults:
//   1. invalid_utf8      the bytes are not UTF-8;
//   2. too_deep          more than 64 nested containers, counted by a scan of the brackets outside strings alone (a double
//                        quote that is not escaped opens or closes a string, a backslash skips the next character, "[" and
//                        "{" count up, "]" and "}" down, with no floor), before and independently of syntax;
//   3. malformed_json    not RFC 8259 JSON;
// then, only for text that is valid JSON, judged over the whole document:
//   4. duplicate_key     two member names equal after unescaping, in any object;
//   5. lone_surrogate    an escaped surrogate without its other half, in a name or a value;
//   6. float_refused     a number with a fraction or an exponent;
//   7. negative_zero     the integer lexeme -0 (RFC 8785 erratum 7920), judged from the lexeme (the parsed value is 0);
//   8. integer_out_of_range  an integer outside +-(2^53-1).
// A TERM handed to encodeV4 is walked in order and the first fault is its reason; for a term with more than one fault
// only "refused" is common to the implementations.

function encStringV4(value: string, path: Array<string | number>): string {
  if (!value.isWellFormed()) throw new CanonicalRefusal("lone_surrogate", path);
  let out = '"';
  for (const ch of value) {
    const cp = ch.codePointAt(0)!;
    const short = SHORT[cp];
    if (short !== undefined) out += short;
    else if (cp < 0x20) out += "\\u" + cp.toString(16).padStart(4, "0"); // RFC 8785 3.2.2.2: lower-case hex
    else out += ch;
  }
  return out + '"';
}

function encV4(value: unknown, path: Array<string | number>, depth: number): string {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isInteger(value)) throw new CanonicalRefusal("float_refused", path);
    if (!Number.isSafeInteger(value)) throw new CanonicalRefusal("integer_out_of_range", path); // THE BOUND, in the encoder
    return value === 0 ? "0" : String(value); // -0 is integer zero
  }
  if (typeof value === "bigint") {
    // a bigint is never written (JSON.parse gives none, and one form per value is the point); outside the bound it
    // is named for what it is
    if (value > BigInt(MAX_INTEGER) || value < -BigInt(MAX_INTEGER)) throw new CanonicalRefusal("integer_out_of_range", path);
    throw new CanonicalRefusal("unencodable", path);
  }
  if (value instanceof NumberLexeme) {
    throw new CanonicalRefusal(/[.eE]/.test(value.text) ? "float_refused" : "integer_out_of_range", path);
  }
  if (typeof value === "string") return encStringV4(value, path);
  if (Array.isArray(value)) {
    if (depth >= MAX_DEPTH) throw new CanonicalRefusal("too_deep", path);
    const items = denseItems(value, path);
    return "[" + items.map((v, i) => encV4(v, [...path, i], depth + 1)).join(",") + "]";
  }
  if (isPlainObject(value)) {
    if (depth >= MAX_DEPTH) throw new CanonicalRefusal("too_deep", path);
    // a symbol key is not a JSON name; an `arguments` object is refused here too (it carries Symbol.iterator)
    if (Object.getOwnPropertySymbols(value).length > 0) throw new CanonicalRefusal("unencodable", path);
    const keys = Object.keys(value);
    for (const k of keys) encStringV4(k, [...path, k]);
    keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)); // UTF-16 code units: RFC 8785 3.2.3
    return "{" + keys.map((k) => encStringV4(k, path) + ":" + encV4(readOwn(value, k, [...path, k]), [...path, k], depth + 1)).join(",") + "}";
  }
  throw new CanonicalRefusal("unencodable", path);
}

/** The canonical_payload.v4 bytes of `value`, or a CanonicalRefusal. */
export function encodeV4(value: unknown): Buffer {
  return Buffer.from(encV4(value, [], 0), "utf8");
}

/** The container depth of `text` from its brackets alone (see the precedence order above): a stray `]` does not stop the
 * count from going below zero. */
function checkDepth(text: string): void {
  let depth = 0, inString = false, escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
    } else if (ch === '"') inString = true;
    else if (ch === "[" || ch === "{") {
      if (++depth > MAX_DEPTH) throw new CanonicalRefusal("too_deep", []);
    } else if (ch === "]" || ch === "}") depth--;
  }
}

/** What a parsed tree holds that v4 refuses, over the WHOLE tree: a lone surrogate in a name or a value, a number lexeme
 * with a fraction or an exponent, an integer lexeme outside the bound. */
function contentFaults(value: unknown, found: { surrogate: boolean; float: boolean; integer: boolean }): void {
  if (typeof value === "string") {
    if (!value.isWellFormed()) found.surrogate = true;
  } else if (value instanceof NumberLexeme) {
    if (/[.eE]/.test(value.text)) found.float = true;
    else found.integer = true;
  } else if (Array.isArray(value)) {
    for (const item of value) contentFaults(item, found);
  } else if (isPlainObject(value)) {
    for (const key of Object.keys(value)) {
      if (!key.isWellFormed()) found.surrogate = true;
      contentFaults(value[key], found);
    }
  }
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The canonical_payload.v4 bytes of JSON TEXT: the strict reader (RFC 8259; duplicate members refused), then
 * encodeV4. Every refusal is a CanonicalRefusal whose code is one of: invalid_utf8, too_deep, malformed_json,
 * duplicate_key, lone_surrogate, float_refused, negative_zero, integer_out_of_range; for a text with more than one fault
 * it is the first in that order (the precedence order above). */
export function canonicalizeV4(input: string | Buffer | Uint8Array): Buffer {
  let text: string;
  if (typeof input === "string") text = input;
  else {
    try {
      text = utf8.decode(input);
    } catch {
      throw new CanonicalRefusal("invalid_utf8", []);
    }
  }
  checkDepth(text);
  let value: unknown;
  let duplicate = false, negativeZero = false;
  try {
    value = parseStrict(text, { numberLexemes: "any", onDuplicate: () => { duplicate = true; }, onNegativeZero: () => { negativeZero = true; } });
  } catch (e) {
    if (e instanceof JsonRefusal) throw new CanonicalRefusal(e.code, []);
    throw e;
  }
  if (duplicate) throw new CanonicalRefusal("duplicate_key", []);
  const found = { surrogate: false, float: false, integer: false };
  contentFaults(value, found);
  if (found.surrogate) throw new CanonicalRefusal("lone_surrogate", []);
  if (found.float) throw new CanonicalRefusal("float_refused", []);
  if (negativeZero) throw new CanonicalRefusal("negative_zero", []);
  if (found.integer) throw new CanonicalRefusal("integer_out_of_range", []);
  return encodeV4(value);
}

function encoderFor(alg: string): (value: unknown) => Buffer {
  if (alg === ACT_HASH_ALG) return encode;
  throw new CanonicalRefusal("act_hash_alg_unknown", []);
}

/** The bytes Requisition's act hash is taken over: the arguments object with "act_type" put inside, under `alg`'s encoder. */
export function preimage(actType: string, args: unknown, alg: string = ACT_HASH_ALG): Buffer {
  const encoder = encoderFor(alg);
  if (!isPlainObject(args)) throw new CanonicalRefusal("not_an_object", []);
  if (Object.prototype.hasOwnProperty.call(args, "act_type")) throw new CanonicalRefusal("act_type_member_reserved", ["act_type"]);
  if (typeof actType !== "string" || actType === "") throw new CanonicalRefusal("act_type_not_a_string", []);
  // the copy must not hide what the encoder refuses: a symbol key is not copied, and a getter is read here
  if (Object.getOwnPropertySymbols(args).length > 0) throw new CanonicalRefusal("unencodable", []);
  const withType: Record<string, unknown> = Object.create(null);
  for (const k of Object.keys(args)) withType[k] = readOwn(args, k, [k]);
  withType["act_type"] = actType;
  return encoder(withType);
}

/** Lower-case hex SHA-384 of preimage(actType, args, alg); `alg` is the record's act_hash_alg label (default: the v3
 * label this SDK sends). An unknown label is refused `act_hash_alg_unknown`, never derived under another. */
export function actHash(actType: string, args: unknown, alg: string = ACT_HASH_ALG): string {
  return createHash("sha384").update(preimage(actType, args, alg)).digest("hex");
}

/** An argument row's display_digest / display_projection_digest (as Requisition computes it). */
export function displayDigest(args: unknown): string {
  return createHash("sha256").update(encode(args)).digest("hex");
}

// --- the redactor (Requisition's), byte mode -----------------------------------------------------
//
// Requisition runs PCRE without the `u` flag over UTF-8 bytes: \w, \s, \b and /i are ASCII-only and `.`
// is one byte. Each pattern here runs over a latin1 view of the UTF-8 bytes (one char per byte), with \s
// spelled as PCRE's ASCII set and `.` (no DOTALL) as "any byte but \n", then the bytes are decoded back
// with Python's surrogateescape rule. Pinned by the 4,010-string Elixir corpus.

const S = "[\\t\\n\\v\\f\\r ]"; // PCRE/Python bytes \s
const NS = "\\t\\n\\v\\f\\r "; // the same, inside a class
const ANY = "[^\\n]"; // `.` without DOTALL
const SECRET_KEY_WORDS = // the redactor's secret key words
  "[A-Za-z0-9_\\-]*(?:api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|" +
  "private[_-]?key|client[_-]?secret|secret|password|passwd|pwd|token|" +
  "authorization|bearer|passphrase|userinfo|cookie)[A-Za-z0-9_\\-]*" +
  "|[A-Za-z0-9_\\-]*credentials?(?:[_-](?:value|values|data|payload|blob|material))?";
const AUTH_SCHEMES = "Bearer|Basic|Digest|Negotiate|NTLM|Token|ApiKey|AWS4-HMAC-SHA256"; // :165

const BEARER = new RegExp(`\\bBearer${S}+[A-Za-z0-9+/=._\\-]+`, "gi"); // :169
const SEP_VAL = // the separator and the value of an assignment (the second half of :188-200)
  `(?<sep>(?:">>|")?${S}*(?:=>|:=|[:=])${S}*|"${S}*,${S}*)` +
  `(?<val>(?:(?:${AUTH_SCHEMES})${S}+)?\\[REDACTED\\]|` +
  `<<"(?:[^"\\\\]|\\\\${ANY})*">>|"(?:[^"\\\\]|\\\\${ANY})*"|` +
  `'(?:[^'\\\\]|\\\\${ANY})*'|(?:${AUTH_SCHEMES})${S}+[^${NS},;&"')\\]}]+|[^${NS},;&"')\\]}]+)`;
export const SECRET_ASSIGNMENT = new RegExp(`(?<![\\w:/])(?<key>${SECRET_KEY_WORDS})` + SEP_VAL, "gi");
const SECRET_ASSIGNMENT_AT = new RegExp(`(?<![\\w:/])(?<key>${SECRET_KEY_WORDS})` + SEP_VAL, "iy"); // sticky: tried at one place
const SEP_VAL_AT = new RegExp(SEP_VAL, "iy");
const KEY_RUN = /[A-Za-z0-9_\-]+/g;
const KEY_FITS = new RegExp( // a key that ends where its run ends: a key word anywhere in it, or `credentials` at its end
  "api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|secret|password|" +
    "passwd|pwd|token|authorization|bearer|passphrase|userinfo|cookie" +
    "|credentials?(?:[_-](?:value|values|data|payload|blob|material))?$", "i");

/** `SECRET_ASSIGNMENT` replaced by key + sep + [REDACTED], in time linear in the length of `data`. A key is a run of
 * key characters that holds a key word and ends where the separator begins, and may start only where the character
 * before it is not a word character, `:` or `/`. Whether a key matches does not depend on where in its run it
 * starts, so the leftmost permitted start of each run decides: it is tried once, and only when the run holds a key
 * word and the separator and a value follow it. The pattern is Requisition's, unchanged. */
export function redactAssignments(data: string): string {
  let out = "";
  let last = 0;
  for (const run of data.matchAll(KEY_RUN)) {
    const at = run.index ?? 0;
    const end = at + run[0].length;
    const begin = Math.max(at, last);
    if (begin >= end) continue;
    let start = begin;
    while (start < end && /[\w:/]/.test(start === 0 ? " " : data[start - 1])) start++; // the leftmost permitted start
    if (start >= end || !KEY_FITS.test(data.slice(start, end))) continue;
    SEP_VAL_AT.lastIndex = end;
    if (SEP_VAL_AT.exec(data) === null) continue;
    SECRET_ASSIGNMENT_AT.lastIndex = start;
    const found = SECRET_ASSIGNMENT_AT.exec(data);
    if (found === null) continue;
    const groups = found.groups as { key: string; sep: string };
    out += data.slice(last, found.index) + groups.key + groups.sep + REDACTED;
    last = found.index + found[0].length;
  }
  return out + data.slice(last);
}

const LEGACY_ASSIGNMENT = new RegExp(`(api[_-]?key|token|secret|password)=([^${NS}&]+)`, "gi"); // :209
export const URL_USERINFO = new RegExp(`\\b([a-z][a-z0-9+.\\-]*://[^/${NS}:@]+):([^@${NS}/]+)@`, "gi"); // :214
const URL_USERINFO_AT = new RegExp(`\\b([a-z][a-z0-9+.\\-]*://[^/${NS}:@]+):([^@${NS}/]+)@`, "iy"); // sticky: tried at one place
const isLetter = (ch: number): boolean => (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
const isWordChar = (ch: number): boolean => isLetter(ch) || (ch >= 48 && ch <= 57) || ch === 95;
const isSchemeChar = (ch: number): boolean => isLetter(ch) || (ch >= 48 && ch <= 57) || ch === 43 || ch === 46 || ch === 45;

/** `URL_USERINFO` replaced by scheme-and-host + `:[REDACTED]@`, in time linear in the length of `data`. A match starts
 * at the leftmost letter of the scheme run that ends at a `://` and has no word character before it (the run's other
 * starts match or fail exactly as that one does), so each `://` is tried once, at that start. The pattern is
 * Requisition's, unchanged. */
export function redactUrlUserinfo(data: string): string {
  let out = "";
  let last = 0;
  let at = data.indexOf("://");
  while (at !== -1) {
    let begin = at;
    while (begin > last && isSchemeChar(data.charCodeAt(begin - 1))) begin--;
    let start = begin;
    while (start < at && !(isLetter(data.charCodeAt(start)) && (start === 0 || !isWordChar(data.charCodeAt(start - 1))))) start++;
    let found: RegExpExecArray | null = null;
    if (start < at) {
      URL_USERINFO_AT.lastIndex = start;
      found = URL_USERINFO_AT.exec(data);
    }
    if (found === null) {
      at = data.indexOf("://", at + 3);
      continue;
    }
    out += data.slice(last, found.index) + found[1] + ":[REDACTED]@";
    last = found.index + found[0].length;
    at = data.indexOf("://", last);
  }
  return out + data.slice(last);
}
const COOKIE = new RegExp( // :218
  `\\b((?:set[_-]?)?cookie)("?${S}*(?:=>|:=|[:=])${S}*)("(?:[^"\\\\]|\\\\${ANY})*"|[^\\r\\n"}\\],]+)`, "gi");
const BARE_SECRET = new RegExp( // :224 (no /i)
  `(?<![\\w./])(?:[a-z0-9_\\-]{0,64}secret[a-z0-9_\\-]*|[A-Z0-9_\\-]{0,64}SECRET[A-Z0-9_\\-]*)` +
  `(?![\\w./])(?!"?${S}*(?:=>|:=|[:=])${S}*"?\\[REDACTED\\])`, "g");
const SHAPES = [ // :230-244
  /sk_(live|test)_[A-Za-z0-9._\-]+/gi,
  /sk[_-](live|test)[_\-][A-Za-z0-9._\-]+/gi,
  /sk-[A-Za-z0-9._\-]+/gi,
  /sk-or-v1-[A-Za-z0-9._\-]+/gi,
  /whsec[_\-]?[A-Za-z0-9._\-]+/gi,
  /nvapi[_\-]?[A-Za-z0-9._\-]+/gi,
  /ya29\.[A-Za-z0-9._\-]+/gi,
  /1\/\/[A-Za-z0-9._\-]+/gi,
  /pat-[A-Za-z0-9._\-]+/gi,
  /xox[baprs]-[A-Za-z0-9._\-]+/gi,
  /gh[pousr]_[A-Za-z0-9_]+/gi,
  /AIza[0-9A-Za-z_\-]{20,}/g,
];
const KEY_BEGIN = /-----BEGIN (RSA|OPENSSH|EC|PRIVATE) KEY-----/gi;
const KEY_END = /-----END (RSA|OPENSSH|EC|PRIVATE) KEY-----/gi;

/** The last shape (`-----BEGIN .. KEY-----` up to the first `-----END .. KEY-----`) in linear time: the lazy pattern
 * re-scans to the end of the text from every BEGIN that has no END after it, so once one END search finds nothing, no
 * later BEGIN can match either. */
export function redactKeyBlocks(data: string): string {
  let out = "";
  let last = 0;
  for (;;) {
    KEY_BEGIN.lastIndex = last;
    const begin = KEY_BEGIN.exec(data);
    if (begin === null) break;
    KEY_END.lastIndex = begin.index + begin[0].length;
    const end = KEY_END.exec(data);
    if (end === null) break;
    out += data.slice(last, begin.index) + REDACTED;
    last = end.index + end[0].length;
  }
  return out + data.slice(last);
}
const REDACTED = "[REDACTED]";

const toBytes = (s: string): string => Buffer.from(s, "utf8").toString("latin1");

/** Python's bytes.decode("utf-8", errors="surrogateescape"): each undecodable byte b -> U+DC00+b. */
function fromBytes(latin1: string): string {
  const b = Buffer.from(latin1, "latin1");
  let out = "";
  let i = 0;
  while (i < b.length) {
    const c = b[i];
    let n = 0, lo = 0x80, hi = 0xbf;
    if (c < 0x80) { out += String.fromCharCode(c); i++; continue; }
    if (c >= 0xc2 && c <= 0xdf) n = 1;
    else if (c >= 0xe0 && c <= 0xef) { n = 2; if (c === 0xe0) lo = 0xa0; if (c === 0xed) hi = 0x9f; }
    else if (c >= 0xf0 && c <= 0xf4) { n = 3; if (c === 0xf0) lo = 0x90; if (c === 0xf4) hi = 0x8f; }
    let ok = n > 0 && i + n < b.length;
    if (ok) {
      for (let k = 1; k <= n; k++) {
        const x = b[i + k];
        if (x === undefined || x < (k === 1 ? lo : 0x80) || x > (k === 1 ? hi : 0xbf)) { ok = false; break; }
      }
    }
    if (!ok) { out += String.fromCharCode(0xdc00 + c); i++; continue; }
    out += b.subarray(i, i + n + 1).toString("utf8");
    i += n + 1;
  }
  return out;
}

const ASSIGNED_AFTER = new RegExp(`"?${S}*(?:=>|:=|[:=])${S}*"?\\[REDACTED\\]`, "y"); // the last lookahead of BARE_SECRET
const LONG_SECRET_RUN = /[A-Za-z0-9_\-]{65,}/g;

/** `BARE_SECRET` replaced, in linear time: skipped when no `secret` or `SECRET` is present; a run of more than 64
 * key characters that holds one is redacted whole first (the pattern's prefix is bounded at 64). */
function redactBareSecrets(data: string): string {
  if (!data.includes("secret") && !data.includes("SECRET")) return data;
  data = data.replace(LONG_SECRET_RUN, (run: string, offset: number, whole: string) => {
    if (!run.includes("secret") && !run.includes("SECRET")) return run;
    ASSIGNED_AFTER.lastIndex = offset + run.length;
    if (!ASSIGNED_AFTER.test(whole)) return REDACTED;
    // A key whose value the assignment step has redacted. Requisition's pattern cannot end its match at the run's end
    // then, so it redacts the key up to the last dash that follows the first word, and leaves the rest.
    const firsts = [run.indexOf("secret"), run.indexOf("SECRET")].filter((i) => i !== -1);
    const first = Math.min(...firsts);
    const cut = run.lastIndexOf("-");
    return cut < first + 6 ? run : REDACTED + run.slice(cut);
  });
  return data.replace(BARE_SECRET, REDACTED);
}

/** Requisition's redactor in its untrusted-text mode, step for step. `configuredSecrets`
 * stands in for the server's env secrets, which an adapter cannot read. */
export function redactText(value: string, configuredSecrets: readonly string[] = []): string {
  let data = toBytes(value);
  for (const secret of configuredSecrets) {
    if (typeof secret === "string" && secret.trim().length >= 8) data = data.split(toBytes(secret)).join(REDACTED);
  }
  data = redactUrlUserinfo(data);
  data = data.replace(BEARER, "Bearer [REDACTED]");
  data = data.replace(COOKIE, (_m, g1: string, g2: string) => g1 + g2 + REDACTED);
  data = redactAssignments(data);
  data = data.replace(LEGACY_ASSIGNMENT, (_m, g1: string) => g1 + "=[REDACTED]");
  for (const pattern of SHAPES) data = data.replace(pattern, REDACTED);
  data = redactKeyBlocks(data);
  data = redactBareSecrets(data);
  return fromBytes(data);
}

/** Would Requisition's redactor change `value`? */
export function wouldRedact(value: string, configuredSecrets: readonly string[] = []): boolean {
  return redactText(value, configuredSecrets) !== value;
}

// --- intake -----------------------------------------------------------------------------------

const FORBIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u; // refused by Requisition's check of a displayed value

/** Requisition's check of a displayed string, in its order. */
export function checkString(value: unknown, path = "", configuredSecrets: readonly string[] = []): void {
  if (typeof value !== "string") throw new IntakeRefusal("malformed_member", path);
  if (!value.isWellFormed()) throw new IntakeRefusal("malformed_member", path);
  if (FORBIDDEN.test(value)) throw new IntakeRefusal("forbidden_character", path);
  if (value.normalize("NFC") !== value) throw new IntakeRefusal("string_not_nfc", path);
  if (wouldRedact(value, configuredSecrets)) throw new IntakeRefusal("display_value_redactable", path);
}

const join = (prefix: string, key: string | number) => (prefix ? `${prefix}.${key}` : String(key));

/** Is `value` a float? A number that is not an integer (NaN and the infinities included), or a NumberLexeme with a
 * fraction or an exponent (`1.0`, `-0.0`, `1e5`: the lexeme decides, never its value). An integer-valued number is an
 * integer (JavaScript has no other), and a NumberLexeme of digits only is an unsafe integer, not a float. */
const isFloat = (value: unknown): boolean =>
  (typeof value === "number" && !Number.isInteger(value)) || (value instanceof NumberLexeme && /[.eE]/.test(value.text));

/** Throw IntakeRefusal("float_refused", path) at the first float in `value` (members in code-point order, list items
 * in order, as checkValue walks), with intake's path (`a.b.0`). Intake runs it before every other check, so a float
 * has one name whatever else is wrong with the arguments; requisition-aws's refuse_float is the same rule. */
export function refuseFloat(value: unknown, path = ""): void {
  if (isFloat(value)) throw new IntakeRefusal("float_refused", path);
  if (isPlainObject(value)) {
    for (const key of Object.keys(value).sort(codePointCompare)) refuseFloat(value[key], join(path, key));
  } else if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) refuseFloat(value[i], join(path, i));
  }
}

function checkValue(value: unknown, path: string, secrets: readonly string[]): void {
  if (value === null || value === undefined) throw new IntakeRefusal("missing_member", path);
  if (typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isInteger(value) || !(value >= -MAX_INTEGER && value <= MAX_INTEGER)) throw new IntakeRefusal("malformed_member", path);
    return;
  }
  if (typeof value === "string") return checkString(value, path, secrets);
  if (isPlainObject(value)) {
    for (const key of Object.keys(value).sort(codePointCompare)) {
      checkString(key, join(path, key), secrets);
      checkValue(value[key], join(path, key), secrets);
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, i) => checkValue(item, join(path, i), secrets));
    return;
  }
  throw new IntakeRefusal("malformed_member", path); // NumberLexeme (an unsafe integer) and every other type (a float never reaches here: refuseFloat)
}

/** The schema-free half of intake, over every value at any depth. Throws IntakeRefusal. */
export function checkArguments(args: unknown, configuredSecrets: readonly string[] = []): void {
  if (!isPlainObject(args)) throw new IntakeRefusal("malformed_member", "");
  refuseFloat(args);
  for (const name of RESERVED_TOP_LEVEL) {
    if (Object.prototype.hasOwnProperty.call(args, name)) throw new IntakeRefusal("member_out_of_schema", name);
  }
  checkValue(args, "", configuredSecrets);
}

// --- the argument schema (Requisition's), the facets an adapter can check alone ------------------

const TYPES = new Set(["i", "s", "enum", "b", "list", "obj"]);
const FACETS: Record<string, string[]> = {
  i: ["min", "max"], s: ["min_length", "max_length"], enum: ["values"], b: [], list: ["min_items", "max_items"], obj: [],
};
const UNPORTED = new Set(["length_of", "greater_than", "sorted"]);
const isInt = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v);
const cpLength = (s: string) => [...s].length; // Python len(): code points

export type SchemaEntry = { path: string; type: string; required: boolean; [facet: string]: unknown };

/** A path-form display_schema, validated locally before propose. Requisition
 * re-validates at propose and its answer counts. Unported facets are refused at construction. */
export class ArgsSchema {
  readonly byPath: Map<string, SchemaEntry> = new Map();

  constructor(entries: unknown) {
    if (!Array.isArray(entries) || entries.length === 0) throw new Error("malformed_display_schema");
    for (const entry of entries) {
      if (!isPlainObject(entry) || !TYPES.has(entry.type)) throw new Error("malformed_display_schema");
      const extra = Object.keys(entry).filter((k) => !["path", "type", "required", ...FACETS[entry.type]].includes(k));
      const unported = extra.filter((k) => UNPORTED.has(k)).sort();
      if (unported.length) throw new Error(`facet not ported: ${JSON.stringify(unported)}`);
      if (extra.length) throw new Error("malformed_display_schema");
      const path = entry.path;
      if (typeof path !== "string" || this.byPath.has(path)) throw new Error("malformed_display_schema");
      if (path === "act_type") throw new Error("act_type_member_reserved");
      this.byPath.set(path, entry as SchemaEntry);
    }
  }

  private members(objPath: string | null): Map<string, SchemaEntry> {
    const out = new Map<string, SchemaEntry>();
    for (const [path, entry] of this.byPath) {
      if (objPath === null) {
        if (!path.includes(".") && !path.includes("[]")) out.set(path, entry);
      } else if (path.startsWith(objPath + ".") && !path.slice(objPath.length + 1).includes(".") && !path.endsWith("[]")) {
        out.set(path.slice(objPath.length + 1), entry);
      }
    }
    return out;
  }

  /** Shape first, then facets, in the order of Requisition's schema validation. */
  validate(args: unknown, configuredSecrets: readonly string[] = []): void {
    if (!isPlainObject(args)) throw new IntakeRefusal("malformed_member", "");
    refuseFloat(args);
    this.shapeObject(args, null, configuredSecrets);
    this.facetsObject(args, null);
  }

  private shapeObject(value: Record<string, unknown>, objPath: string | null, secrets: readonly string[]): void {
    const members = this.members(objPath);
    for (const key of Object.keys(value)) {
      if (!members.has(key)) throw new IntakeRefusal("member_out_of_schema", join(objPath ?? "", key));
    }
    for (const name of [...members.keys()].sort(codePointCompare)) {
      const entry = members.get(name)!;
      if (!Object.prototype.hasOwnProperty.call(value, name)) {
        if (entry.required) throw new IntakeRefusal("missing_member", join(objPath ?? "", name));
        continue;
      }
      this.shapeValue(value[name], entry, secrets);
    }
  }

  private shapeValue(value: unknown, entry: SchemaEntry, secrets: readonly string[]): void {
    const { path, type } = entry;
    if (value === null || value === undefined) throw new IntakeRefusal("missing_member", path);
    if (type === "i") {
      if (!isInt(value) || !(value >= -MAX_INTEGER && value <= MAX_INTEGER)) throw new IntakeRefusal("malformed_member", path);
    } else if (type === "s") {
      if (typeof value !== "string") throw new IntakeRefusal("malformed_member", path);
      checkString(value, path, secrets);
    } else if (type === "enum") {
      if (typeof value !== "string" || !(entry.values as unknown[]).includes(value)) throw new IntakeRefusal("malformed_member", path);
    } else if (type === "b") {
      if (typeof value !== "boolean") throw new IntakeRefusal("malformed_member", path);
    } else if (type === "obj") {
      if (!isPlainObject(value)) throw new IntakeRefusal("malformed_member", path);
      this.shapeObject(value, path, secrets);
    } else if (type === "list") {
      if (!Array.isArray(value)) throw new IntakeRefusal("malformed_member", path);
      const element = this.byPath.get(path + "[]");
      if (!element) throw new IntakeRefusal("malformed_member", path);
      if (isInt(entry.max_items) && value.length > entry.max_items) throw new IntakeRefusal("member_out_of_schema", path);
      for (const item of value) this.shapeValue(item, element, secrets);
    }
  }

  private facetsObject(value: Record<string, unknown>, objPath: string | null): void {
    for (const name of Object.keys(value).sort(codePointCompare)) {
      const path = join(objPath ?? "", name);
      this.facet(value[name], this.byPath.get(path)!);
    }
  }

  private facet(value: any, entry: SchemaEntry): void {
    const { type, path } = entry;
    const out = new IntakeRefusal("display_member_out_of_range", path);
    if (type === "i") {
      if (isInt(entry.min) && value < entry.min) throw out;
      if (isInt(entry.max) && value > entry.max) throw out;
    } else if (type === "s") {
      if (isInt(entry.min_length) && cpLength(value) < entry.min_length) throw out;
      if (isInt(entry.max_length) && cpLength(value) > entry.max_length) throw out;
    } else if (type === "obj") {
      this.facetsObject(value, path);
    } else if (type === "list") {
      if (isInt(entry.min_items) && value.length < entry.min_items) throw out;
      for (const item of value) this.facet(item, this.byPath.get(path + "[]")!);
    }
  }
}
