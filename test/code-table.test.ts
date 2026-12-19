// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The one code table (test/vectors/conformance/codes.json, a byte copy of the conformance corpus's, which
// test/conformance.test.ts pins through MANIFEST.sha256) is the codes this package's record check prints: verifyRecord's
// `codes`, KeyFileError's `code` and the key check's reason (`ts_lib` in the table's `printed_by`).
//
// The census is derived from the sources, never typed: every quoted text of a code's shape (lower-case words joined by
// `_`) in src/verify.ts, src/keys.ts and src/v1.ts (records of version 1) is either a row of the table that names ts_lib, or one of the names below that
// are not codes (a JSON member, a configuration name, a status value). Every row that names ts_lib is in the source.
// So a new code, or a code renamed here only, fails until the table (in the corpus, then every copy) says it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { KeyRegistry } from "../src/keys.ts";
import { verifyRecord } from "../src/verify.ts";
import { VECTORS } from "./support/vectors.ts";

const ROOT = join(import.meta.dirname, "..");
type Row = { code: string; printed_by: string[]; same_as: string | null; meaning: string; pass?: boolean };
const TABLE: Map<string, Row> = new Map(
  (JSON.parse(readFileSync(join(VECTORS, "conformance", "codes.json"), "utf8")).codes as Row[]).map((r) => [r.code, r]),
);
const FILES = ["src/verify.ts", "src/keys.ts", "src/v1.ts"];
const SHAPE = /["']([a-z][a-z0-9]*(?:_[a-z0-9]+)+)["']/g;
const NOT_CODES = new Set([
  // members of the record, the signed bytes or the configuration
  "act_hash_alg", "decided_at", "exec_not_after", "key_id", "not_after", "public_key", "receipt_hash", "signed_payload",
  "accept_signers", "keys_max_age_seconds", "valid_from", "sign_until", "verify_until", "public_key_fingerprint",
  "occurred_at",
  // the algorithm name of a key of record version 1, not a code
  "ecdsa_p384",
  // members of an agent receipt, the record form a record file may hold (readRecordFile)
  "chain_scope", "receipt_type", "subject_type", "subject_id", "payload_hash", "previous_hash",
  "schema_version",
  // the members of the authority group of a record of version 1, its approval rules and an authenticator class (src/v1.ts)
  "approval_rule", "authority_basis", "approval_records", "approver_authenticators", "user_id", "hands_evidence",
  "record_only", "self_authorized", "one_approver", "fips_attested",
  // values of VerifyResult's own fields (signature, binding), not codes
  "unknown_key", "not_checked",
]);

function named(): Set<string> {
  const found = new Set<string>();
  for (const file of FILES) for (const m of readFileSync(join(ROOT, file), "utf8").matchAll(SHAPE)) found.add(m[1]);
  return found;
}

test("the census reads a population (a floor, so an empty one cannot pass)", () => {
  assert.ok([...named()].filter((c) => !NOT_CODES.has(c)).length >= 25);
});

test("every code the record check names is its row of the code table, and every row naming ts_lib is in its source", () => {
  const found = new Set([...named()].filter((c) => !NOT_CODES.has(c)));
  const mine = new Set([...TABLE.values()].filter((r) => r.printed_by.includes("ts_lib")).map((r) => r.code));
  const problems = [
    ...[...found].filter((c) => !TABLE.has(c)).map((c) => `names ${c}, not a row of codes.json`),
    ...[...found].filter((c) => TABLE.has(c) && !mine.has(c)).map((c) => `names ${c}, whose row does not list ts_lib`),
    ...[...mine].filter((c) => !found.has(c)).map((c) => `codes.json lists ${c} as ts_lib's; the source does not name it`),
  ];
  assert.deepEqual(problems, []);
  assert.deepEqual([...NOT_CODES].filter((c) => TABLE.has(c)), [], "a name listed as not a code is a row of the table");
  // the lab_ rule: a lab_ code is lab-verify's own, except the two rules every reader of a record of version 1 holds
  // alike, which the record check prints under lab-verify's name (and each such row names lab-verify too)
  assert.deepEqual([...found].filter((c) => c.startsWith("lab_")).sort(),
    ["lab_authority_group_inconsistent", "lab_record_family_unsupported"], "a lab_ code is lab-verify's own (the lab_ rule)");
  for (const c of [...found].filter((name) => name.startsWith("lab_"))) assert.ok(TABLE.get(c)!.printed_by.includes("lab"), c);
});

test("a key id the key file does not name answers registry_missing_key, the table's name, in codes", () => {
  const keys = KeyRegistry.fromBytes(Buffer.from(JSON.stringify({ entries: [] })), { acceptSigners: null });
  const signed = JSON.stringify({ metadata: {} });
  const record = { signature: "AA==", key_id: "nobody", signed_payload: signed, receipt_hash: "0".repeat(64) };
  const res = verifyRecord({ record }, { keys });
  assert.ok(res.codes.includes("registry_missing_key"), res.codes.join(","));
  assert.equal(res.signature, "unknown_key");
});
