// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The one strict JSON reader for every Requisition answer and every MCP message:
// RFC 8259 only (no NaN/Infinity, no trailing data), duplicate members refused (as requisition-aws
// loads_strict), null-prototype objects (so "__proto__" is data), safe integers as numbers, and every other
// number kept as a NumberLexeme (never coerced: "1.0" is not 1). Depth is limited to MAX_DEPTH.

export const MAX_DEPTH = 64;

/** A number lexeme outside the canonical domain (a fraction, an exponent, or an unsafe integer). */
export class NumberLexeme {
  readonly text: string;
  constructor(text: string) {
    this.text = text;
  }
  toJSON(): number {
    return Number(this.text); // for diagnostics only; never canonical-encoded (canonical.ts refuses it)
  }
}

export class JsonRefusal extends Error {
  readonly code: string; // "duplicate_member" | "malformed_json" | "too_deep" | "integer_out_of_range" | "unpaired_surrogate" | "negative_zero_exponent"
  constructor(code: string, message: string) {
    super(message);
    this.name = "JsonRefusal";
    this.code = code;
  }
}

const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const ESC: Record<string, string> = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };

/** The verifiers' reader (one rule in every language, for every input file and for the signed bytes): parseStrict, and
 * - no integer outside +-(2^53-1), the range CanonicalPayload v3 allows (parseStrict keeps a larger integer as a
 *   NumberLexeme so the MCP proxy can pass it through; a verifier never needs one, and a reader that accepts it where
 *   another refuses is a parity hole);
 * - no unpaired surrogate in a string or a member name, written as an escape or as a character of a string input
 *   (unpaired_surrogate): such a text has no UTF-8 bytes, and a reader that reads it as U+FFFD reads other bytes;
 * - no negative zero written with an exponent and no fraction, -0e5 (negative_zero_exponent): two runtimes read it to two
 *   values (-0.0 and 0.0). With a fraction (-0.0, -0.0e5) every reader keeps the sign, and it is read.
 * The walk is iterative: depth is already bounded by parseStrict, and no input makes it recurse. */
export function parseBounded(input: string | Buffer | Uint8Array): unknown {
  const parsed = parseStrict(input);
  const stack: unknown[] = [parsed];
  while (stack.length > 0) {
    const v = stack.pop();
    if (typeof v === "string") {
      if (!v.isWellFormed()) throw new JsonRefusal("unpaired_surrogate", "a string holds an unpaired surrogate");
    } else if (v instanceof NumberLexeme) {
      if (!/[.eE]/.test(v.text)) throw new JsonRefusal("integer_out_of_range", `integer ${v.text.slice(0, 24)} is outside +-(2^53-1)`);
      if (/^-0[eE]/.test(v.text)) throw new JsonRefusal("negative_zero_exponent", `a negative zero written with an exponent and no fraction (${v.text.slice(0, 24)})`);
    } else if (Array.isArray(v)) {
      for (const item of v) stack.push(item); // never push(...v): an array of a million items would overflow the call
    }
    else if (typeof v === "object" && v !== null) {
      for (const [name, inner] of Object.entries(v)) {
        if (!name.isWellFormed()) throw new JsonRefusal("unpaired_surrogate", "a member name holds an unpaired surrogate");
        stack.push(inner);
      }
    }
  }
  return parsed;
}

/** `numberLexemes: "any"` keeps a number lexeme whose value is not a finite double (1e400, an integer of 400 digits) as
 * a NumberLexeme instead of refusing it malformed_json: canonical_payload.v4 names what it refuses from the lexeme
 * alone (float_refused for a fraction or an exponent, integer_out_of_range for digits) and never converts one. Every
 * other caller leaves it unset and reads exactly as before. */
export type ParseOptions = {
  numberLexemes?: "finite" | "any";
  /** When set, a duplicate member name is REPORTED to this function and the later member wins, instead of refusing
   * `duplicate_member` at once: canonical_payload.v4 reads the whole text first and picks the reason by its precedence
   * order (src/canonical.ts). Every other caller leaves it unset and reads exactly as before. */
  onDuplicate?: (key: string) => void;
  /** When set, the integer lexeme -0 is REPORTED to this function (and read as 0, as without it): canonical_payload.v4
   * refuses it `negative_zero` (RFC 8785 erratum 7920) from the lexeme, since the value 0 no longer says it. Every other
   * caller leaves it unset and reads exactly as before. */
  onNegativeZero?: () => void;
};

export function parseStrict(input: string | Buffer | Uint8Array, options: ParseOptions = {}): unknown {
  let text: string;
  if (typeof input === "string") text = input;
  else {
    try {
      text = decoder.decode(input);
    } catch {
      throw new JsonRefusal("malformed_json", "not UTF-8");
    }
  }
  let i = 0;
  const fail = (what: string): never => {
    throw new JsonRefusal("malformed_json", `${what} at ${i}`);
  };
  const ws = () => {
    while (i < text.length) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  };
  const str = (): string => {
    i++; // opening quote
    let out = "";
    let start = i;
    for (;;) {
      if (i >= text.length) fail("unterminated string");
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        out += text.slice(start, i);
        i++;
        return out;
      }
      if (c < 0x20) fail("raw control character in a string");
      if (c === 0x5c) {
        out += text.slice(start, i);
        const e = text[i + 1];
        if (e === "u") {
          const hex = text.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("bad \\u escape");
          out += String.fromCharCode(parseInt(hex, 16));
          i += 6;
        } else if (e !== undefined && ESC[e] !== undefined) {
          out += ESC[e];
          i += 2;
        } else fail("bad escape");
        start = i;
        continue;
      }
      i++;
    }
  };
  const value = (depth: number): unknown => {
    ws();
    const c = text[i];
    if (c === "{" || c === "[") {
      if (depth >= MAX_DEPTH) throw new JsonRefusal("too_deep", `nesting deeper than ${MAX_DEPTH}`);
    }
    if (c === "{") {
      i++;
      const obj: Record<string, unknown> = Object.create(null);
      ws();
      if (text[i] === "}") {
        i++;
        return obj;
      }
      for (;;) {
        ws();
        if (text[i] !== '"') fail("expected a member name");
        const key = str();
        if (Object.prototype.hasOwnProperty.call(obj, key)) {
          if (options.onDuplicate === undefined) throw new JsonRefusal("duplicate_member", `duplicate member ${JSON.stringify(key)}`);
          options.onDuplicate(key);
        }
        ws();
        if (text[i] !== ":") fail("expected ':'");
        i++;
        Object.defineProperty(obj, key, { value: value(depth + 1), enumerable: true, writable: true, configurable: true });
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; return obj; }
        fail("expected ',' or '}'");
      }
    }
    if (c === "[") {
      i++;
      const arr: unknown[] = [];
      ws();
      if (text[i] === "]") {
        i++;
        return arr;
      }
      for (;;) {
        arr.push(value(depth + 1));
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; return arr; }
        fail("expected ',' or ']'");
      }
    }
    if (c === '"') return str();
    if (text.startsWith("true", i)) { i += 4; return true; }
    if (text.startsWith("false", i)) { i += 5; return false; }
    if (text.startsWith("null", i)) { i += 4; return null; }
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(text);
    if (!m || m[0] === "-") return fail("unexpected token");
    i += m[0].length;
    const lexeme = m[0];
    if (!Number.isFinite(Number(lexeme))) {
      if (options.numberLexemes === "any") return new NumberLexeme(lexeme);
      fail("a number that is not a finite double"); // as requisition-aws's parse_float
    }
    if (/[.eE]/.test(lexeme)) return new NumberLexeme(lexeme);
    const n = Number(lexeme);
    if (!Number.isSafeInteger(n)) return new NumberLexeme(lexeme);
    if (lexeme === "-0") options.onNegativeZero?.(); // the only spelling of it NUMBER admits as an integer
    return n === 0 ? 0 : n; // -0 is 0 (Python int("-0"))
  };
  const result = value(0);
  ws();
  if (i !== text.length) fail("trailing data");
  return result;
}
