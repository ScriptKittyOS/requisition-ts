// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Every verdict code the README names is a row of the one code table (test/vectors/conformance/codes.json), with the
// checker that gives it: the README's list of this package's codes is exactly the table's rows that name ts_lib, and
// every other name of a code's shape in the README is either a row of the table or one of the names below, which are
// not codes of that table (a member, a setting, a value, or a code of the proxy, the gate or Requisition's server).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { VECTORS } from "./support/vectors.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const README = readFileSync(join(ROOT, "README.md"), "utf8");
const TABLE: { code: string; printed_by: string[] }[] = JSON.parse(readFileSync(join(VECTORS, "conformance", "codes.json"), "utf8")).codes;
const CODES = new Map(TABLE.map((row) => [row.code, new Set(row.printed_by)]));
const shaped = (text: string): string[] => [...text.matchAll(/`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`/g)].map((m) => m[1]!);

// names of a code's shape the README uses that are not rows of the code table
const NOT_CODES = new Set([
  // members of a record, an entry or an answer
  "act_hash_alg", "act_type", "exec_not_after", "key_id", "public_key", "public_key_fingerprint", "receipt_hash",
  "receipt_type", "release_id", "schema_version", "signed_payload", "subject_id", "valid_from", "valid_to",
  // settings of the proxy's configuration
  "accept_signers", "allow_classical_only", "allow_plaintext_private", "allow_single_instance_store", "allowed_origins",
  "approval_base_url", "ca_file", "caller_id", "credential_file", "keys_file", "keys_max_age_seconds", "pass_env", "proxy_id",
  "require_pq", "tokens_file", "unix_socket",
  // the gate's and the proxy's own codes, and the encoder's refusals (not rows of the verifiers' code table)
  "approval_already_used", "release_mismatch", "release_replayed", "release_unreadable", "float_refused",
  "integer_out_of_range", "malformed_member", "input_required",
  // a value of verifyRecord's `signature` member, and the code table's name for this package
  "unknown_key", "ts_lib",
  // the name of the folder npm installs packages in
  "node_modules",
  // the Hex package name of the Elixir receipt verifier (README "Install": the names this project publishes under)
  "requisition_receipt_verifier",
]);

test("the README's list of this package's codes is the code table's rows for ts_lib", () => {
  const line = README.split("\n").find((l) => l.startsWith("- `ts_lib` ("));
  assert.ok(line !== undefined, "the README has no list of this package's codes");
  const listed = new Set([...line!.split("): ")[1]!.matchAll(/`([a-z0-9_]+)`/g)].map((m) => m[1]!));
  assert.deepEqual([...listed].sort(), TABLE.filter((r) => r.printed_by.includes("ts_lib")).map((r) => r.code).sort());
});

test("every name of a code's shape in the README is a row of the code table or a declared name", () => {
  const names = new Set(shaped(README));
  assert.deepEqual([...names].filter((n) => !CODES.has(n) && !NOT_CODES.has(n)).sort(), []);
  assert.deepEqual([...NOT_CODES].filter((n) => CODES.has(n)).sort(), [], "a declared name that is a code of the table");
  assert.deepEqual([...NOT_CODES].filter((n) => !names.has(n)).sort(), [], "a declared name the README no longer uses");
});
