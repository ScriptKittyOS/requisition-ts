// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// CanonicalPayload v3 (`encode`): the terms only a JavaScript caller can present, and integers a number cannot hold.
//
// Version 3 is frozen for valid input: every term of the stored corpora (test/vectors/elixir, test/vectors/python)
// keeps its bytes, which test/canonical.test.ts compares on each run. What changes here is input that is NOT plain
// JSON data: a hole in an array, an array with an extra own property or another prototype, an object with a symbol
// key, a property that throws when read. `encode` wrote non-JSON bytes for the first (`[1,,3]`) and bytes that did
// not describe the term for the others; it now refuses each `unencodable`, the name `encodeV4` gives the same terms
// (test/canonical-v4-terms.test.ts). JSON text cannot express these, so no stored vector can.
//
// Integers: Requisition's version 3 encoder writes any integer as its decimal digits (test/vectors/elixir/int_cases.json,
// its own answers). A JavaScript number cannot carry an integer beyond 2^53 - 1 exactly, so `encode` still refuses such
// a NUMBER `integer_out_of_range`; a `bigint` carries it exactly and is written as Requisition writes it.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as c from "../src/canonical.ts";
import { load, b64 } from "./support/vectors.ts";
import { throwsCode } from "./support/assert-code.ts";

const refuses = (fn: () => unknown, code: string, label = "") => throwsCode(fn, c.CanonicalRefusal, code, label);
const pathOf = (fn: () => unknown): unknown => { try { fn(); } catch (e) { return (e as c.CanonicalRefusal).path; } return "nothing thrown"; };

test("v3: a sparse array is refused `unencodable`, at the hole, never written as non-JSON bytes", () => {
  refuses(() => c.encode({ a: [1, , 3] }), "unencodable", "{a:[1,,3]}");
  refuses(() => c.encode([, 1]), "unencodable", "[ ,1]");
  refuses(() => c.encode(new Array(2)), "unencodable", "new Array(2)");
  refuses(() => c.encode([1, , ]), "unencodable", "a trailing hole");
  const longer: number[] = [];
  longer.length = 3; // a length with no element at all
  refuses(() => c.encode({ items: longer }), "unencodable", "a nested array with only a length");
  assert.deepEqual(pathOf(() => c.encode({ a: [0, 1, , 3] })), ["a", 2], "the path names the hole");
  assert.equal(c.encode([1, 2]).toString(), "[1,2]", "a dense array is unaffected");
  assert.equal(c.encode([null, [undefined].length]).toString(), "[null,1]", "null is a value, not a hole");
});

test("v3: an array that is not a plain dense array is refused `unencodable`", () => {
  const extra: unknown[] = [1];
  (extra as any).foo = 1;
  refuses(() => c.encode(extra), "unencodable", "an extra own enumerable property");
  const hidden: unknown[] = [1];
  Object.defineProperty(hidden, "foo", { value: 1, enumerable: false });
  refuses(() => c.encode(hidden), "unencodable", "an extra own non-enumerable property");
  const symbolic: unknown[] = [1];
  (symbolic as any)[Symbol("s")] = 1;
  refuses(() => c.encode(symbolic), "unencodable", "a symbol key on an array");
  class Sub extends Array {}
  refuses(() => c.encode(new Sub()), "unencodable", "an Array subclass");
  refuses(() => c.encode(Sub.from([1, 2])), "unencodable", "an Array subclass with elements");
  refuses(() => c.encode("a1b".match(/\d/)), "unencodable", "a RegExp match array (it carries index, input and groups)");
});

test("v3: an object with a symbol key, an `arguments` object among them, is refused `unencodable`", () => {
  refuses(() => c.encode({ a: 1, [Symbol("s")]: 2 }), "unencodable", "an enumerable symbol key");
  refuses(() => c.encode(Object.defineProperty({ a: 1 }, Symbol("h"), { value: 1, enumerable: false })), "unencodable", "a non-enumerable symbol key");
  refuses(() => c.encode((function (..._rest: unknown[]) { return arguments; })(1, 2)), "unencodable", "an arguments object");
  assert.equal(c.encode({ length: 1, 0: "a" }).toString(), '{"0":"a","length":1}', "a plain object with a length member is an object");
  assert.equal(c.encode(Object.assign(Object.create(null), { a: 1 })).toString(), '{"a":1}', "a null-prototype object is plain");
});

test("v3: a property that throws on read is refused `unencodable`, not leaked as the caller's own error", () => {
  const thrower = Object.defineProperty({}, "x", { enumerable: true, get() { throw new Error("boom"); } });
  refuses(() => c.encode(thrower), "unencodable", "a throwing getter on an object");
  assert.deepEqual(pathOf(() => c.encode({ outer: thrower })), ["outer", "x"], "the path names the member");
  const arr: unknown[] = [1];
  Object.defineProperty(arr, 0, { get() { throw new Error("boom"); }, enumerable: true });
  refuses(() => c.encode(arr), "unencodable", "a throwing getter on an array element");
  assert.equal(c.encode(Object.defineProperty({}, "x", { enumerable: true, get() { return 1; } })).toString(), '{"x":1}', "a getter that returns is read");
});

test("v3: the terms v3 already refused keep their names", () => {
  refuses(() => c.encode(undefined), "unencodable", "undefined");
  refuses(() => c.encode({ a: undefined }), "unencodable", "an undefined member");
  refuses(() => c.encode(new Uint8Array(1)), "unencodable", "a typed array");
  refuses(() => c.encode(new Date(0)), "unencodable", "a Date");
  refuses(() => c.encode(new Map()), "unencodable", "a Map");
  refuses(() => c.encode(1.5), "float_refused", "a fraction");
  refuses(() => c.encode("\ud800"), "invalid_string", "a lone surrogate");
});

test("v3: the act hash refuses arguments that are not plain JSON data at the top level too", () => {
  // preimage() copies the arguments to put `act_type` inside: the copy must not drop what encode would refuse
  refuses(() => c.preimage("x.y", { a: 1, [Symbol("s")]: 2 }), "unencodable", "a symbol key on the arguments object");
  refuses(() => c.actHash("x.y", (function (..._rest: unknown[]) { return arguments; })(1, 2)), "unencodable", "an arguments object as the arguments");
  const thrower = Object.defineProperty({ a: 1 }, "x", { enumerable: true, get() { throw new Error("boom"); } });
  refuses(() => c.actHash("x.y", thrower), "unencodable", "a throwing getter on the arguments object");
  assert.deepEqual(pathOf(() => c.preimage("x.y", thrower)), ["x"], "the path names the member");
  assert.equal(c.preimage("x.y", { b: [1], a: null }).toString(), '{"a":null,"act_type":"x.y","b":[1]}', "plain arguments are unaffected");
});

// --- integers ---------------------------------------------------------------------------------------

/** A case value with each `{"$integer": digits}` turned into a bigint. */
function withBigints(value: any): unknown {
  if (Array.isArray(value)) return value.map(withBigints);
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value);
    if (keys.length === 1 && keys[0] === "$integer") return BigInt(value.$integer);
    return Object.fromEntries(keys.map((k) => [k, withBigints(value[k])]));
  }
  return value;
}

test("v3: a bigint is written as Requisition's version 3 encoder writes that integer (its own 16 answers, 2^53 to 10^400)", () => {
  const { cases } = load("elixir/int_cases.json");
  assert.equal(cases.length, 16);
  for (const row of cases) assert.deepEqual(c.encode(withBigints(row.value)), b64(row.bytes_b64), row.what);
  assert.ok(cases.some((row: any) => b64(row.bytes_b64).length > 400), "an integer no double can hold is among the cases");
});

test("v3: a bigint inside the safe range writes the bytes the same number writes", () => {
  for (const n of [0, 1, -1, 42, 9_007_199_254_740_991, -9_007_199_254_740_991]) {
    assert.deepEqual(c.encode({ a: [BigInt(n)] }), c.encode({ a: [n] }), String(n));
  }
  assert.equal(c.encode(-0n).toString(), "0");
});

test("v3: a NUMBER beyond 2^53 - 1 stays refused `integer_out_of_range`: it cannot carry the value exactly", () => {
  for (const n of [2 ** 53, -(2 ** 53), 2 ** 53 + 2, 1e21, 1e300, Number.MAX_VALUE]) {
    refuses(() => c.encode({ a: n }), "integer_out_of_range", String(n));
  }
  // 2^53 + 1 written as a number literal is already 2^53: the digits a caller meant are gone before `encode` runs
  assert.equal(2 ** 53 + 1, 2 ** 53);
  assert.equal(c.encode({ a: 9_007_199_254_740_993n }).toString(), '{"a":9007199254740993}', "the bigint keeps them");
});

test("v3: the act hash and the display digest of arguments holding a bigint are taken over those bytes", () => {
  assert.equal(c.preimage("x.y", { n: 2n ** 64n }).toString(), '{"act_type":"x.y","n":18446744073709551616}');
  assert.equal(c.actHash("x.y", { n: 2n ** 64n }), c.actHash("x.y", { n: BigInt("18446744073709551616") }));
});

test("canonical_payload.v4 is unchanged: a bigint inside the range is `unencodable`, outside it `integer_out_of_range`", () => {
  refuses(() => c.encodeV4(5n), "unencodable", "5n");
  refuses(() => c.encodeV4(2n ** 53n), "integer_out_of_range", "2^53 as a bigint");
});
