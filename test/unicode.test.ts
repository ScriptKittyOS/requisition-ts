// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Every refusal Python's intake makes from its Unicode tables, TS makes
// too (the fail-closed direction); the pairs where Node (Unicode 17) composes and Python (15.0) does not are
// pinned as stated divergences in which TS refuses string_not_nfc.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as c from "../src/canonical.ts";
import { throwsCode } from "./support/assert-code.ts";
import { load } from "./support/vectors.ts";
import { divergence } from "../tools/gen_unicode_divergence.ts";

const py = load("python/unicode.json");
const pinned = load("node/unicode-divergence.json");

test("the tables' versions are recorded: Python unicodedata 15.0.0, this Node's Unicode is the pinned one", () => {
  assert.equal(py.unidata_version, "15.0.0");
  assert.equal(process.versions.unicode, pinned.unicode, "a Node/ICU upgrade: regenerate with tools/gen_unicode_divergence.ts and review");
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

test("the 20 pairs only Node composes are the pinned ones, and TS refuses each string_not_nfc (Python would accept)", () => {
  assert.deepEqual(divergence(), pinned.pairs_ts_only);
  assert.equal(pinned.pairs_ts_only.length, 20);
  for (const [a, b] of pinned.pairs_ts_only) {
    throwsCode(() => c.checkString(String.fromCodePoint(a) + String.fromCodePoint(b)), c.IntakeRefusal, "string_not_nfc");
  }
});
