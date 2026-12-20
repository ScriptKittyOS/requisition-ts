// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Every refusal Python's intake makes from its Unicode tables, TS makes
// too (the fail-closed direction); the pairs that Node composes and Python (15.0) does not are pinned, one list per
// Unicode version of Node, as stated divergences in which TS refuses string_not_nfc.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as c from "../src/canonical.ts";
import { throwsCode } from "./support/assert-code.ts";
import { load } from "./support/vectors.ts";
import { divergence } from "../tools/gen_unicode_divergence.ts";

const py = load("python/unicode.json");
const pinned = load("node/unicode-divergence.json");
const versions = Object.keys(pinned.versions);
const here = process.versions.unicode ?? "none (a Node built without ICU)";
const UNKNOWN = `no list is pinned for Unicode ${here} (this Node is ${process.versions.node}; pinned: ${versions.join(", ")}). Run `
  + "`node tools/gen_unicode_divergence.ts` on this Node, read the list it adds to test/vectors/node/unicode-divergence.json, and commit it with the version named in this test.";

test("the tables' versions are recorded: Python unicodedata 15.0.0, and a list is pinned for this Node's Unicode", () => {
  assert.equal(py.unidata_version, "15.0.0");
  assert.equal(pinned.python_unidata, py.unidata_version);
  assert.deepEqual(versions, ["16.0", "17.0"]);
  assert.ok(Object.hasOwn(pinned.versions, here), UNKNOWN);
});

test("every Cc/Cf/Zl/Zp code point Python refuses (237), TS refuses forbidden_character", () => {
  assert.equal(py.forbidden.length, 237);
  for (const cp of py.forbidden) throwsCode(() => c.checkString("a" + String.fromCodePoint(cp)), c.IntakeRefusal, "forbidden_character", cp.toString(16));
});

test("every code point NFC changes in Python (1,120), and every decomposed pair Python composes (941), TS refuses string_not_nfc", () => {
  for (const cp of py.nfc_changing) throwsCode(() => c.checkString(String.fromCodePoint(cp)), c.IntakeRefusal, "string_not_nfc", cp.toString(16));
  for (const [a, b] of py.composition_pairs) {
    throwsCode(() => c.checkString(String.fromCodePoint(a) + String.fromCodePoint(b)), c.IntakeRefusal, "string_not_nfc", `${a.toString(16)} ${b.toString(16)}`);
  }
});

test("the pairs only Node composes are the 20 pinned for its Unicode version, and TS refuses each string_not_nfc (Python would accept)", () => {
  assert.ok(Object.hasOwn(pinned.versions, here), UNKNOWN);
  const pairs = pinned.versions[here].pairs_ts_only;
  assert.deepEqual(divergence(), pairs);
  assert.equal(pairs.length, 20);
  for (const [a, b] of pairs) {
    throwsCode(() => c.checkString(String.fromCodePoint(a) + String.fromCodePoint(b)), c.IntakeRefusal, "string_not_nfc");
  }
});
