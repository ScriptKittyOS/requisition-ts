// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// src/json.ts: the one strict reader.
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseStrict, NumberLexeme, JsonRefusal, MAX_DEPTH } from "../src/json.ts";
import { throwsCode } from "./support/assert-code.ts";

test("duplicate members are refused at any depth (loads_strict)", () => {
  throwsCode(() => parseStrict('{"a":1,"a":2}'), JsonRefusal, "duplicate_member");
  throwsCode(() => parseStrict('{"x":[{"b":1,"b":1}]}'), JsonRefusal, "duplicate_member");
  throwsCode(() => parseStrict('{"\\u0061":1,"a":2}'), JsonRefusal, "duplicate_member");
});

test("a fraction, an exponent or an unsafe integer is kept as a NumberLexeme, never coerced", () => {
  const v = parseStrict('{"a":1.0,"b":1e2,"c":9007199254740992,"d":-0,"e":9007199254740991}') as any;
  assert.ok(v.a instanceof NumberLexeme && v.a.text === "1.0");
  assert.ok(v.b instanceof NumberLexeme && v.b.text === "1e2");
  assert.ok(v.c instanceof NumberLexeme && v.c.text === "9007199254740992");
  assert.equal(v.d, 0);
  assert.equal(v.e, 9007199254740991);
});

test("objects have a null prototype; __proto__ is an own data member", () => {
  const v = parseStrict('{"__proto__":{"polluted":true}}') as any;
  assert.equal(Object.getPrototypeOf(v), null);
  assert.deepEqual(Object.keys(v), ["__proto__"]);
  assert.equal(({} as any).polluted, undefined);
});

test("malformed JSON, trailing data and over-deep nesting are refused", () => {
  for (const bad of ["{", '{"a":}', "[1,]", "{} {}", "'a'", "NaN", '"\\x"', "01", '{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}', '{"a":1e400}', '{"a":-1e400}']) {
    throwsCode(() => parseStrict(bad), JsonRefusal, null, bad);
  }
  const deep = "[".repeat(MAX_DEPTH + 1) + "]".repeat(MAX_DEPTH + 1);
  throwsCode(() => parseStrict(deep), JsonRefusal, "too_deep");
});

test("a Buffer is read as UTF-8 and a lone surrogate escape survives as data (the encoder refuses it later)", () => {
  const v = parseStrict(Buffer.from('{"k":"\\ud800","e":"é"}')) as any;
  assert.equal(v.k, "\ud800");
  assert.equal(v.e, "é");
});
