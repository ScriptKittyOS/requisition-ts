// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// canonical_payload.v4: the TERM-LEVEL refusals that only a JavaScript caller can present to encodeV4.
//
// These cases are TypeScript-only and cannot be rows of the shared vector file (test/vectors/canonical_v4): that file holds
// JSON TEXT, and JSON text cannot express a hole in an array, a symbol key, a prototype, an accessor or an array with
// an extra property. The other three implementations have no such values (Elixir has no holes or prototypes; Python
// encodes exact int/str/dict/list only). So the four-way differential never sees these, and this file is their only test.
//
// For each case the comment says what the frozen v3 encoder (`encode`) does today; v3 is not changed.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as c from "../src/canonical.ts";
import { NumberLexeme } from "../src/json.ts";
import { throwsCode } from "./support/assert-code.ts";

const refuses = (fn: () => unknown, code: string, label = "") => throwsCode(fn, c.CanonicalRefusal, code, label);

test("a sparse array is refused `unencodable`, at the hole; the walk does not use forEach or map, which skip holes", () => {
  // v3: writes `[,1]`, which is not JSON (pinned below as a documented defect)
  refuses(() => c.encodeV4([, 1]), "unencodable", "[ ,1]");
  refuses(() => c.encodeV4(new Array(2)), "unencodable", "new Array(2)");
  refuses(() => c.encodeV4([1, , ]), "unencodable", "a trailing hole");
  const longer: number[] = [];
  longer.length = 3; // a length with no element at all
  refuses(() => c.encodeV4({ items: longer }), "unencodable", "a nested array with only a length");
  const hole = (() => { try { c.encodeV4([0, 1, , 3]); } catch (e) { return e as c.CanonicalRefusal; } })();
  assert.deepEqual(hole?.path, [2], "the path names the hole");
  assert.equal(c.encodeV4([1, 2]).toString(), "[1,2]", "a dense array is unaffected");
});

test("an array that is not a plain dense array is refused `unencodable`", () => {
  // v3: writes only the elements and ignores everything else (`[1]`)
  const extra: unknown[] = [1];
  (extra as any).foo = 1;
  refuses(() => c.encodeV4(extra), "unencodable", "an extra own enumerable property");
  const hidden: unknown[] = [1];
  Object.defineProperty(hidden, "foo", { value: 1, enumerable: false });
  refuses(() => c.encodeV4(hidden), "unencodable", "an extra own non-enumerable property");
  const symbolic: unknown[] = [1];
  (symbolic as any)[Symbol("s")] = 1;
  refuses(() => c.encodeV4(symbolic), "unencodable", "a symbol key on an array");
  // v3: an Array subclass is written as an array (`[]`); a subclass can override how it renders, so v4 takes Array.prototype only
  class Sub extends Array {}
  refuses(() => c.encodeV4(new Sub()), "unencodable", "an Array subclass");
  const proto = Object.create(Array.prototype);
  refuses(() => c.encodeV4(proto), "unencodable", "an object whose prototype is Array.prototype but is not an array");
});

test("an array-like that is not an array is refused `unencodable`", () => {
  // v3: a typed array is `unencodable` already; an `arguments` object has Object.prototype, so v3 writes it as the
  // object `{"0":1,"1":2}`. A plain object with a `length` member is just an object (it is data) and is written as one.
  refuses(() => c.encodeV4(new Uint8Array(1)), "unencodable", "a typed array");
  refuses(() => c.encodeV4((function (..._rest: unknown[]) { return arguments; })(1, 2)), "unencodable", "an arguments object");
  assert.equal(c.encodeV4({ length: 1, 0: "a" }).toString(), '{"0":"a","length":1}', "a plain object with a length member is an object");
});

test("an object with a symbol key is refused `unencodable`; the other own-key and prototype rules", () => {
  // v3: writes the string keys and ignores the symbol (`{"a":1}`): the bytes would not describe the object
  refuses(() => c.encodeV4({ a: 1, [Symbol("s")]: 2 }), "unencodable", "an enumerable symbol key");
  refuses(() => c.encodeV4(Object.defineProperty({ a: 1 }, Symbol("h"), { value: 1, enumerable: false })), "unencodable", "a non-enumerable symbol key");
  // v3: a Date, Map, Set, class instance and an object with another prototype are `unencodable`, as here
  class Point { a = 1; }
  for (const [name, v] of Object.entries({ date: new Date(0), map: new Map(), set: new Set([1]), instance: new Point(), inherited: Object.create({ a: 1 }) })) {
    refuses(() => c.encodeV4(v), "unencodable", name);
  }
  assert.equal(c.encodeV4(Object.assign(Object.create(null), { a: 1 })).toString(), '{"a":1}', "a null-prototype object is plain");
});

test("a property that throws on read is refused `unencodable`, not leaked as the caller's own error", () => {
  // v3: the caller's Error propagates (a plain `Error: boom`), so a caller catching CanonicalRefusal misses it
  const thrower = Object.defineProperty({}, "x", { enumerable: true, get() { throw new Error("boom"); } });
  refuses(() => c.encodeV4(thrower), "unencodable", "a throwing getter on an object");
  const arr: unknown[] = [1];
  Object.defineProperty(arr, 0, { get() { throw new Error("boom"); }, enumerable: true });
  refuses(() => c.encodeV4(arr), "unencodable", "a throwing getter on an array element");
  assert.equal(c.encodeV4(Object.defineProperty({}, "x", { enumerable: true, get() { return 1; } })).toString(), '{"x":1}', "a getter that returns is read once");
});

test("v3 is frozen: a sparse array is still written as non-JSON by `encode` (a documented defect, to be filed, not fixed here)", () => {
  // If this test fails, v3 changed. It must not: v3 is the version of every existing record.
  assert.equal(c.encode([, 1]).toString(), "[,1]");
});

test("encodeV4 names a number lexeme by what it is, whoever calls it (the text path judges lexemes first since F4, so only a direct call reaches this)", () => {
  // a NumberLexeme is what the reader keeps for a number that is not a safe integer; the encoder refuses it itself
  for (const text of ["1.5", "1e5", "-0.0", "2E-3"]) refuses(() => c.encodeV4(new NumberLexeme(text)), "float_refused", text);
  for (const text of ["9007199254740992", "-9007199254740992", "1" + "0".repeat(30)]) refuses(() => c.encodeV4({ a: [new NumberLexeme(text)] }), "integer_out_of_range", text);
});
