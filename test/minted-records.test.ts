// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The conformance corpus's minted rows (test/vectors/conformance/minted.json, classes V1D, V1F and V1W: records of
// version 1 that the issuing system itself wrote and signed; the corpus README, "Minted records") through this
// package's readers, so one record gets one answer from every reader:
// - a `receipt` row through verifyRecord under the row's floor and instant: the envelope of version 1 is closed
//   (envelope_malformed), the family and the authority group hold (lab_record_family_unsupported,
//   lab_authority_group_inconsistent), a record as issued passes;
// - an `offline` row through readRecordFile and verifyRecordFile bound to the row's arguments: a record file that is a
//   record and holds another, or holds two, is not read (it throws, code record_form_ambiguous), and a file of one
//   record is read and its record verifies bound to the act.
// The corpus itself is held to its MANIFEST.sha256 by conformance.test.ts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parseBounded } from "../src/json.ts";
import { readRecordFile, verifyRecord, verifyRecordFile } from "../src/verify.ts";
import { VECTORS } from "./support/vectors.ts";

const CORPUS = join(VECTORS, "conformance");
type Row = { id: string; class: string; surface: string; files_of: string; flags: string[];
  inputs: Record<string, string>; expect: { answer: string; code: string | null } };
const rows = (): Row[] => (JSON.parse(readFileSync(join(CORPUS, "minted.json"), "utf8")) as { cases: Row[] }).cases;
const file = (row: Row, name: string): Buffer => readFileSync(join(CORPUS, "cases", row.files_of, name));
const flag = (row: Row, name: string): string => row.flags[row.flags.indexOf(name) + 1]!;
const options = (row: Row) => ({ floor: flag(row, "--floor"), at: flag(row, "--at"), v1Keys: parseBounded(file(row, row.inputs.registry!)) });

function receipt(row: Row): { answer: string; code: string | null } {
  const result = verifyRecord({ record: parseBounded(file(row, row.inputs.receipt!)) } as never, options(row) as never);
  return result.ok ? { answer: "pass", code: null } : { answer: "refuse", code: result.codes[0] ?? null };
}

function offline(row: Row): { answer: string; code: string | null } {
  const bytes = file(row, row.inputs.record!);
  try {
    readRecordFile(bytes);
  } catch (error) {
    return { answer: "usage", code: (error as { code?: string }).code ?? null };
  }
  const expect = { actType: row.inputs.act_type!, args: parseBounded(file(row, row.inputs.arguments!)) };
  let result;
  try {
    result = verifyRecordFile(bytes, { ...options(row), expect } as never);
  } catch (error) {
    // a record of version 1 alone under `receipt` is a record of the file and none a reader judges: the library
    // raises (floor judges a record of version 1; the file holds none), as the command line says usage
    return { answer: "usage", code: (error as { code?: string }).code ?? null };
  }
  return result.ok ? { answer: "pass", code: null } : { answer: "refuse", code: result.codes[0] ?? null };
}

test("the minted rows are there: every class and surface this file judges", () => {
  const seen = new Set(rows().map((row) => `${row.class}/${row.surface}`));
  for (const want of ["V1D/receipt", "V1F/receipt", "V1W/offline"]) assert.ok(seen.has(want), `no ${want} row`);
});

for (const cls of ["V1D", "V1F"]) {
  test(`every ${cls} receipt row: verifyRecord gives the row's answer and code`, () => {
    const wrong = rows().filter((row) => row.class === cls && row.surface === "receipt")
      .map((row) => ({ id: row.id, want: row.expect, got: receipt(row) }))
      .filter(({ want, got }) => got.answer !== want.answer || (want.code !== null && got.code !== want.code));
    assert.deepEqual(wrong, []);
  });
}

test("every V1W row: readRecordFile reads one record or none, and the record it reads is bound to the act", () => {
  const wrong = rows().filter((row) => row.class === "V1W")
    .map((row) => ({ id: row.id, want: row.expect, got: offline(row) }))
    .filter(({ want, got }) => got.answer !== want.answer || (want.code !== null && got.code !== want.code));
  assert.deepEqual(wrong, []);
});
