// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The conformance corpus of the offline verifiers (test/vectors/conformance/, a byte copy of the one corpus every
// Requisition verifier runs; its README says what a row is) through this package's record check: every row of the
// `record` surface, judged as a caller would. The arguments are read by parseBounded, the key file by
// KeyRegistry.fromBytes, and the record file's BYTES by the library's own reader and check, verifyRecordFile: the
// harness reads no member of the record file, so a library without a rule of the corpus (ONE RECORD, ONE ANSWER:
// src/verify.ts cosignatureOf) fails its rows. The answer is "pass" (ok true), "refuse" (ok false; its code is the FIRST
// of `codes`) or "usage" (a reader or verifyRecordFile threw, the file carrying two different co-signatures included:
// nothing was judged; a KeyFileError names its code). A row's answer, and its code where the row names one, must be the
// row's.
//
// Nothing is judged unless the corpus is the one this release ships: every file matches MANIFEST.sha256, no file is
// unlisted, and MANIFEST.sha256 itself is the pinned one (a regenerated corpus is a deliberate change of this file).
// The expected act of a record row is the corpus's: cases/args.json and the act type payments.refund_send, unless the
// row names `expect_act_type`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, sep } from "node:path";
import { parseBounded } from "../src/json.ts";
import { KeyFileError, KeyRegistry } from "../src/keys.ts";
import { verifyRecordFile } from "../src/verify.ts";
import { VECTORS } from "./support/vectors.ts";

const CORPUS = join(VECTORS, "conformance");
const MANIFEST_SHA256 = "a344521ca89f467aa2a6b9021c62de53b24cd179ed6fd8353dae62c7b38e4a19";
// MANIFEST.sha256 lists cases.json and every file under cases/ (the corpus README); the corpus's other files are pinned here
const UNLISTED_SHA256: Record<string, string> = {
  "README.md": "16ae5df8150e21de843ad80fb02aea782729e689634138dc45db0c1364d9b2e7",
  "tools/build.py": "38219299ca0096ddd3e103fdccd5ff9e1be58435e5c5f8be22701e27313a6c5c",
  "tools/check_lab_keys.py": "d84053f0cb6cbeb7dcfcadb8638e6b8cd8e3ec6c3c63c09e16d782615e3f6000",
  "tools/mldsa87-sign.mjs": "6ecc192c90770ac196d566f59f2d4e0d4bc7c5014faa829dfecb1068e9dc3fa0",
  "tools/p384-sign.mjs": "af7eb28875ea5733191f4a1ade326f222138a703005599e7f1c318295f721155",
};
const DEFAULT_ACT_TYPE = "payments.refund_send";

type Row = { id: string; class: string; surface: string; inputs: Record<string, string>; options?: Record<string, unknown> | null;
  expect: { answer: string; code: string | null }; files_of?: string; expect_act_type?: string };
type Answer = { answer: "pass" | "refuse" | "usage"; code: string | null; detail: string };

const sha256 = (data: Buffer): string => createHash("sha256").update(data).digest("hex");

function listFiles(dir: string): string[] {
  return readdirSync(dir, { recursive: true }).map(String).filter((f) => statSync(join(dir, f)).isFile())
    .map((f) => f.split(sep).join("/")).sort();
}

/** The corpus's own check (its README): every listed file has its digest, every file of cases.json, codes.json, minted.json, needs.json and cases/ is listed, the
 *  list is the pinned one; and the corpus's other files are the pinned ones, with no file beside them. */
function manifestProblems(): string[] {
  const manifest = readFileSync(join(CORPUS, "MANIFEST.sha256"));
  const problems: string[] = [];
  if (sha256(manifest) !== MANIFEST_SHA256) problems.push(`MANIFEST.sha256 is not the pinned one (sha256 ${sha256(manifest)})`);
  const listed = new Map<string, string>();
  for (const line of manifest.toString("utf8").split("\n")) {
    if (line === "") continue;
    const m = /^([0-9a-f]{64}) {2}(.+)$/.exec(line);
    if (m === null) { problems.push(`a MANIFEST line that is not "<sha256>  <path>": ${JSON.stringify(line)}`); continue; }
    listed.set(m[2]!, m[1]!);
  }
  const all = listFiles(CORPUS).filter((f) => f !== "MANIFEST.sha256");
  const present = all.filter((f) => f === "cases.json" || f === "codes.json" || f === "minted.json" || f === "needs.json" || f.startsWith("cases/"));
  for (const f of all.filter((name) => !present.includes(name))) {
    const want = UNLISTED_SHA256[f];
    if (want === undefined) problems.push(`a file the corpus does not hold: ${f}`);
    else if (sha256(readFileSync(join(CORPUS, f))) !== want) problems.push(`differs from its pinned sha256: ${f}`);
  }
  for (const f of Object.keys(UNLISTED_SHA256)) if (!all.includes(f)) problems.push(`absent: ${f}`);
  for (const f of present) {
    const want = listed.get(f);
    if (want === undefined) problems.push(`not in MANIFEST.sha256: ${f}`);
    else if (sha256(readFileSync(join(CORPUS, f))) !== want) problems.push(`differs from MANIFEST.sha256: ${f}`);
  }
  for (const f of listed.keys()) if (!present.includes(f)) problems.push(`listed but absent: ${f}`);
  return problems;
}

const table = (): Row[] => JSON.parse(readFileSync(join(CORPUS, "cases.json"), "utf8")).cases;
const recordRows = (): Row[] => table().filter((row) => row.surface === "record");

function path(row: Row, name: string): string {
  if (name === "@args") return join(CORPUS, "cases", "args.json");
  if (name === "@args-other") return join(CORPUS, "cases", "args-other.json");
  return join(CORPUS, "cases", row.files_of ?? row.id, name);
}

function judge(row: Row): Answer {
  let recordBytes: Buffer, args: unknown, keyBytes: Buffer;
  try {
    recordBytes = readFileSync(path(row, row.inputs.record!));
    args = parseBounded(readFileSync(path(row, "@args")));
    keyBytes = readFileSync(path(row, row.inputs.keys!));
  } catch (error: any) {
    return { answer: "usage", code: null, detail: `an input not read: ${error?.code ?? ""} ${error?.message ?? error}` };
  }
  let keys: KeyRegistry;
  try {
    // the row's accepted signers: absent, the constructor's default (kms alone); "any", every signer; else the labels
    const accept = row.options?.acceptSigners;
    keys = accept === undefined ? KeyRegistry.fromBytes(keyBytes)
      : KeyRegistry.fromBytes(keyBytes, { acceptSigners: accept === "any" ? null : (accept as string[]) });
  } catch (error: any) {
    if (error instanceof KeyFileError) return { answer: "usage", code: (error as any).code ?? null, detail: error.message };
    throw error;
  }
  const o: Parameters<typeof verifyRecordFile>[1] = { keys, expect: { actType: row.expect_act_type ?? DEFAULT_ACT_TYPE, args } };
  if (row.options?.requirePq) o.requirePq = true;
  if (row.options?.allowClassicalOnly) o.allowClassicalOnly = true;
  let res: any;
  try {
    res = verifyRecordFile(recordBytes, o);
  } catch (error: any) {
    return { answer: "usage", code: null, detail: `verifyRecordFile threw: ${error?.code ?? ""} ${error?.message ?? error}` };
  }
  // a lab pass (verifyRecord's lab flag) is named lab_dev_key, the one code of a lab pass
  if (res.ok) return { answer: "pass", code: res.lab ? "lab_dev_key" : null, detail: res.lab ? "ok (lab)" : "ok" };
  return { answer: "refuse", code: res.codes?.[0] ?? null, detail: res.failures.join(" | ") };
}

/** Every row of `cls` on the record surface, judged; the rows whose answer or code is not the row's. */
function wrongRows(cls: string): { ran: number; wrong: string[] } {
  const rows = recordRows().filter((row) => row.class === cls);
  const wrong: string[] = [];
  for (const row of rows) {
    const got = judge(row);
    // a row's code is compared; a usage row without one takes an answer that names none (codes.json's usage rule)
    // a pass and a lab pass are two answers: a pass row's code is compared exactly
    const codeWrong = row.expect.code !== null || got.answer === "pass" ? got.code !== row.expect.code
      : row.expect.answer === "usage" && got.code !== null;
    if (got.answer !== row.expect.answer || codeWrong) {
      wrong.push(`${row.id}: expected ${row.expect.answer}${row.expect.code ? ` ${row.expect.code}` : ""}, got ${got.answer}${got.code ? ` ${got.code}` : ""} (${got.detail.slice(0, 160)})`);
    }
  }
  return { ran: rows.length, wrong };
}

test("the corpus is the one this release ships: every file matches MANIFEST.sha256, none is unlisted, the list is pinned", () => {
  assert.deepEqual(manifestProblems(), []);
  assert.equal(JSON.parse(readFileSync(join(CORPUS, "cases.json"), "utf8")).format, "requisition-conformance/v1");
});

// the classes of the record rows, each judged by one test below; the census test proves no record row is left out
const CLASSES = ["C4", "C5", "C7", "C8", "C14", "W", "K", "R", "Q", "D"];

test("every record row of the table is judged here: the record rows' classes are CLASSES, and their rows are all the record rows", () => {
  const rows = recordRows();
  assert.equal(rows.length, 594);
  assert.equal(new Set(rows.map((row) => row.id)).size, rows.length, "a row id twice");
  assert.deepEqual([...new Set(rows.map((row) => row.class))].sort(), [...CLASSES].sort());
  assert.equal(CLASSES.reduce((n, cls) => n + rows.filter((row) => row.class === cls).length, 0), rows.length);
  for (const row of rows) assert.ok(["pass", "refuse", "usage"].includes(row.expect.answer), row.id);
});

test("C7: a signature, co-signature or key in a non-canonical base64 spelling has no bytes, and is refused with its field's code", () => {
  const { ran, wrong } = wrongRows("C7");
  assert.equal(ran, 34);
  assert.deepEqual(wrong, []);
});

test("C4: the post-quantum expectation comes from the pinned key file alone: any ML-DSA-87 entry expects it, an entry of another algorithm spelling is not read", () => {
  const { ran, wrong } = wrongRows("C4");
  assert.equal(ran, 305);
  assert.deepEqual(wrong, []);
});

test("C5: a displayed member beside the envelope that contradicts the signed member of its name is refused, on the Ed25519 and the ML-DSA-87 path", () => {
  const { ran, wrong } = wrongRows("C5");
  assert.equal(ran, 39);
  assert.deepEqual(wrong, []);
});

test("C8: signed bytes the reading rule does not read are signed_payload_unreadable on both key paths; a record file spelling a lone surrogate is not read", () => {
  const { ran, wrong } = wrongRows("C8");
  assert.equal(ran, 21);
  assert.deepEqual(wrong, []);
});

test("W: a signed instant or an end of the key's window that names no real date or time is not read (key_window_unreadable, signed_instant_unreadable)", () => {
  const { ran, wrong } = wrongRows("W");
  assert.equal(ran, 33);
  assert.deepEqual(wrong, []);
});

test("K: the envelope's key_id is the signed one, and a key's standing is its public key's: the strictest of its entries (key_id_mismatch, key_revoked, key_not_valid_at_signing, key_status_unusable)", () => {
  const { ran, wrong } = wrongRows("K");
  assert.equal(ran, 41);
  assert.deepEqual(wrong, []);
});

test("R: one reading rule and one key rule: an integer outside +-(2^53-1), a retired key with no end, an algorithm not exactly named, metadata that is not an object, no receipt_hash", () => {
  const { ran, wrong } = wrongRows("R");
  assert.equal(ran, 25);
  assert.deepEqual(wrong, []);
});

test("Q: the post-quantum expectation and a stripped co-signature (pq_missing, cosignature_stripped), and the order: a stripped record that fails an earlier check answers that check's code", () => {
  const { ran, wrong } = wrongRows("Q");
  assert.equal(ran, 78);
  assert.deepEqual(wrong, []);
});

test("D: one default accept set (kms alone; a development key's record refused unless accepted) and the lab pass of a key that is not a lab KMS key", () => {
  const { ran, wrong } = wrongRows("D");
  assert.equal(ran, 17);
  assert.deepEqual(wrong, []);
});

test("C14: an empty expected act type is an argument error (usage), never a judged record", () => {
  const { ran, wrong } = wrongRows("C14");
  assert.equal(ran, 1);
  assert.deepEqual(wrong, []);
});

// every value of `class` in cases.json is a row of the corpus README's table "The classes", and every row of it is a class some
// row has: a new class cannot go undefined, and no label is defined that no row tests
test("every class of the corpus has one definition in its README", () => {
  const rows: Row[] = JSON.parse(readFileSync(join(CORPUS, "cases.json"), "utf8")).cases;
  const parts = readFileSync(join(CORPUS, "README.md"), "utf8").split("\n## The classes\n");
  assert.equal(parts.length, 2, 'the corpus README has no section "The classes"');
  const lines = parts[1]!.split("\n## ")[0]!.split("\n").filter((line) => line.startsWith("| `"));
  const defined = lines.map((line) => line.split("`")[1]!);
  assert.equal(new Set(defined).size, defined.length, `a class defined twice: ${defined}`);
  for (const line of lines) assert.ok(line.split("|")[2]!.trim() !== "", `a class row with no definition: ${line}`);
  assert.deepEqual([...new Set(rows.map((row) => row.class))].sort(), [...defined].sort());
});

// COUNTS IN PROSE: every count of the corpus that CHANGELOG.md and README.md state (a count whose line names the
// conformance corpus: "N cases" is every row, "N `record` rows" the rows of the record surface) is the corpus's own.
// Of CHANGELOG.md the newest section alone is read: an entry of a published release stays as it was published
test("every count of the corpus in CHANGELOG.md and README.md is the count of cases.json", () => {
  const rows = JSON.parse(readFileSync(join(CORPUS, "cases.json"), "utf8")).cases as Array<{ surface: string }>;
  const want: Record<string, number> = { cases: rows.length, record: rows.filter((row) => row.surface === "record").length };
  const found: string[] = [];
  const wrong: string[] = [];
  for (const file of ["CHANGELOG.md", "README.md"]) {
    let text = readFileSync(join(import.meta.dirname, "..", file), "utf8");
    if (file === "CHANGELOG.md") {
      const first = text.indexOf("\n## ");
      const later = text.indexOf("\n## ", first + 1);
      if (later !== -1) text = text.slice(0, later);
    }
    for (const m of text.matchAll(/(\d[\d,]*)\s+(cases|`record`\s+rows)\b/g)) {
      const end = text.indexOf("\n", m.index);
      const line = text.slice(text.lastIndexOf("\n", m.index) + 1, end === -1 ? text.length : end);
      if (!/conformance corpus/.test(line)) continue;
      const kind = m[2] === "cases" ? "cases" : "record";
      found.push(`${file}: ${m[0]}`);
      if (Number(m[1].replace(/,/g, "")) !== want[kind]) wrong.push(`${file}: "${m[0].replace(/\s+/g, " ")}" (the corpus has ${want[kind]})`);
    }
  }
  assert.ok(found.length > 0, "no count of the corpus found: the pattern no longer reads the text");
  assert.deepEqual(wrong, []);
});
