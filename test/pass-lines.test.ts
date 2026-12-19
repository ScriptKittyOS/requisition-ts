// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// What a pass says, in verifyRecord (src/verify.ts), the offline verifier of this package.
//
// - Every pass carries one fixed sentence in `notice` (PASS_NOTICE): a pass shows the bytes were signed under the key
//   supplied, and it is not permission to act. A failure carries null.
// - A deadline the signed bytes carry is reported in `timeLines` as what the record says, for a decision that allowed
//   (the signed verdict is "allow") and for a statement (a statement record with no signed verdict, and exp), each in
//   its own words, and for no other record: a caller grant signs not_after and no verdict, and is not reported as a
//   decision; a record of another kind that signs exp is no statement. The deadline is
//   compared with nothing unless a time is given (the option `at`). `ok` never depends on the time.
// - A time that is not one instant of the accepted form is refused before anything is checked (a thrown Error).
// - An option verifyRecord does not take is refused the same way, never skipped: a skipped `At` would be a pass with
//   no comparison where the caller asked for one.
// - The same valid decision record presented twice gives the same pass and the same lines: replay protection is not the
//   verifier's.
//
// The rows are test/vectors/pass_lines_vectors.v1.json, one file for every Requisition verifier (a byte copy, pinned
// below). Each row names a kind of record and the members its signed metadata carries. The record is built and signed
// here, with an Ed25519 key made for the run, because the rows include shapes no issuing system signs (a deadline that
// is no instant, a start after the end).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { KeyRegistry } from "../src/keys.ts";
import * as verifier from "../src/verify.ts";
import * as index from "../src/index.ts";

const { verifyRecord } = verifier;
import { VECTORS } from "./support/vectors.ts";

const VECTOR_FILE = join(VECTORS, "pass_lines_vectors.v1.json");
const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const doc = JSON.parse(readFileSync(VECTOR_FILE, "utf8"));
const byName = (name: string) => doc.vectors.find((v: any) => v.name === name);

test("the vector file is the pinned copy, and the fixed sentence is the file's", () => {
  assert.equal(sha256(readFileSync(VECTOR_FILE)), "7c4c09dbb80ee13ef793895323724e9064c277812771370072000933c553d338");
  assert.equal(doc.vectors.length, 75);
  assert.equal(doc.malformed_at.length, 23);
  assert.equal(doc.unknown_options.length, 5);
  assert.equal(verifier.PASS_NOTICE, doc.pass_line);
  assert.equal(index.PASS_NOTICE, doc.pass_line, "exported from the package's one entry");
});

const ed = generateKeyPairSync("ed25519");
const edRaw = Buffer.from(ed.publicKey.export({ format: "jwk" }).x!, "base64url");
const KEY_ID = "requisition_lab_dev_ed25519_v0";
const registry = () => KeyRegistry.fromBytes(Buffer.from(JSON.stringify({ entries: [{ key_id: KEY_ID, algorithm: "ed25519",
  public_key: edRaw.toString("base64"), public_key_fingerprint: sha256(edRaw), status: "active", valid_from: "2026-01-01T00:00:00Z",
  valid_to: null, signer: "dev", profile: "lab" }] })), { acceptSigners: null });
const KINDS: Record<string, string> = { decision: "requisition.lab.decision.v0", statement: "requisition.lab.statement.v0", cease: "requisition.lab.decision.v0",
  grant: "requisition.lab.caller_grant.v0", statement_v1: "requisition.statement.v1" };

// A signed record of the kind, its signed metadata carrying exactly `members` of the window members.
function build(kind: string, members: Record<string, unknown>) {
  const bound = kind === "cease" ? { display_digest: "cd".repeat(32) } : { act_hash: "ab".repeat(48), act_hash_alg: "sha384+canonical_payload.v3" };
  const metadata = { profile: "lab", signer: "dev", n6_profile: "not_followed", hands: "one-person (G-301)", key_id: KEY_ID,
    act_type: "payments.refund_send", ...bound, ...members };
  const text = JSON.stringify({ schema_version: "agent_receipt.v1", chain_scope: "requisition-lab:account:00000000-0000-4000-8000-0000000000f1",
    sequence: 1, previous_hash: null, receipt_type: KINDS[kind], subject_type: "requisition.lab.pass_lines", subject_id: "pass-lines",
    status: "recorded", payload_hash: null, occurred_at: "2026-11-13T15:56:48Z", metadata });
  const bytes = Buffer.from(text);
  return { signature: edSign(null, bytes, ed.privateKey).toString("base64"), key_id: KEY_ID, signed_payload: text, receipt_hash: sha256(bytes) };
}

const verify = (record: any, at: string | null) => verifyRecord({ record }, at === null ? { keys: registry() } : { keys: registry(), at });

test("every row passes, carries the fixed sentence and exactly the row's lines", () => {
  for (const v of doc.vectors) {
    const res = verify(build(v.kind, v.metadata), v.at);
    assert.deepEqual(res.failures, [], v.name);
    assert.equal(res.ok, true, v.name);
    assert.equal(res.notice, doc.pass_line, v.name);
    assert.deepEqual(res.timeLines, v.lines, v.name);
  }
});

test("only a signed verdict of allow is reported as a decision, and only a record with no verdict and with exp as a statement", () => {
  const own = (o: object, name: string) => Object.prototype.hasOwnProperty.call(o, name);
  for (const v of doc.vectors) {
    const allow = v.metadata.verdict === "allow";
    const statement = !own(v.metadata, "verdict") && own(v.metadata, "exp");
    for (const lines of [v.lines, verify(build(v.kind, v.metadata), v.at).timeLines]) {
      const text = lines.join("\n");
      if (!allow) assert.ok(!text.includes("This decision"), v.name);
      if (!statement) assert.ok(!text.includes("This statement"), v.name);
    }
  }
  // a record shaped as a caller grant: not_after, no verdict
  for (const name of ["grant_no_time", "grant_at"]) assert.equal(byName(name).kind, "grant", name);
  const grant = build("grant", { not_after: "2027-11-13T00:00:00Z" });
  assert.deepEqual(verify(grant, null).timeLines, []);
  assert.deepEqual(verify(grant, "2026-12-01T00:00:00Z").timeLines, ["No time was compared: this record carries no execution window."]);
});

test("a statement of record version 1 (its signed receipt_type) reports its window as a lab statement does", () => {
  let rows = 0;
  for (const v of doc.vectors) {
    if (v.kind !== "statement") continue;
    rows += 1;
    const res = verify(build("statement_v1", v.metadata), v.at);
    assert.equal(res.ok, true, v.name);
    assert.deepEqual(res.timeLines, v.lines, v.name);
  }
  assert.ok(rows > 0, "the vector file has statement rows");
});

test("a time that is not one instant of the accepted form is refused before anything is checked", () => {
  const record = build("decision", byName("allow_no_time").metadata);
  for (const at of [...doc.malformed_at, 1794585468, null, {}, ["2026-11-13T15:57:48Z"]]) {
    assert.throws(() => verifyRecord({ record }, { keys: registry(), at: at as any }), /^Error: at must be one instant of the form YYYY-MM-DDTHH:MM:SSZ$/, JSON.stringify(at));
    // before anything is checked: a record that would fail is not judged either
    assert.throws(() => verifyRecord({ record: { ...record, signature: "!!!" } }, { keys: registry(), at: at as any }), /^Error: at must be one instant/, JSON.stringify(at));
  }
  // an option that is absent, or present and undefined, is no time given
  assert.deepEqual(verifyRecord({ record }, { keys: registry(), at: undefined }).timeLines, byName("allow_no_time").lines);
});

test("an option verifyRecord does not take is refused before anything is checked: none is skipped in silence", () => {
  const record = build("decision", byName("allow_no_time").metadata);
  const refused = /^Error: an option given to verifyRecord is not one it takes \(keys, requirePq, allowClassicalOnly, expect, at, floor, v1Keys\)$/;
  for (const name of doc.unknown_options) {
    assert.throws(() => verifyRecord({ record }, { keys: registry(), [name]: "2026-11-13T15:57:00Z" } as any), refused, name);
    // before anything is checked: a record that would fail is not judged, and a time that is no instant is not reached
    assert.throws(() => verifyRecord({ record: { ...record, signature: "!!!" } }, { keys: registry(), at: "now", [name]: "now" } as any), refused, name);
  }
  // each option it takes is still taken, alone and together
  assert.equal(verifyRecord({ record }, { keys: registry(), requirePq: false, allowClassicalOnly: false, expect: undefined, at: undefined }).ok, true);
});

test("a record that fails carries no sentence and no line, with or without a time", () => {
  const record = build("decision", byName("allow_no_time").metadata);
  const text = record.signed_payload.replace('"status":"recorded"', '"status":"recordeD"');
  assert.notEqual(text, record.signed_payload);
  const failing: Array<[string, any, object]> = [
    ["one signed byte changed, the receipt hash made to follow", { ...record, signed_payload: text, receipt_hash: sha256(Buffer.from(text)) }, {}],
    ["a receipt hash that is not the bytes'", { ...record, receipt_hash: "0".repeat(64) }, {}],
    ["a key the key file does not name", { ...record, key_id: "unknown" }, {}],
    ["post-quantum required and absent", record, { requirePq: true }],
    ["an act the record does not bind", record, { expect: { actType: "payments.refund_send", args: { a: 1 } } }],
  ];
  for (const [why, bad, options] of failing) {
    for (const at of [null, "2026-11-13T15:57:00Z"]) {
      const res = verifyRecord({ record: bad }, at === null ? { keys: registry(), ...options } : { keys: registry(), ...options, at });
      assert.equal(res.ok, false, why);
      assert.equal(res.notice, null, why);
      assert.deepEqual(res.timeLines, [], why);
    }
  }
  assert.equal(verifyRecord({ record: "not an envelope" as any }, { keys: registry() }).notice, null);
});

test("replay protection is not the verifier's: the same valid decision record presented twice gives the same pass and the same lines", () => {
  const record = build("decision", byName("allow_no_time").metadata);
  const keys = registry();
  const first = verifyRecord({ record }, { keys });
  const second = verifyRecord({ record }, { keys });
  assert.equal(first.ok, true);
  assert.equal(first.notice, doc.pass_line);
  assert.deepEqual(first.timeLines, byName("allow_no_time").lines);
  assert.deepEqual(second, first);
});

test("ok does not depend on the time given: open, closed and not compared are the same pass", () => {
  for (const name of ["allow_no_time", "allow_before_start", "allow_at_start", "allow_at_end", "allow_after_end", "end_not_a_day_at"]) {
    const v = byName(name);
    const res = verify(build(v.kind, v.metadata), v.at);
    assert.equal(res.ok, true, name);
    assert.deepEqual({ ...res, timeLines: [] }, { ...verify(build(v.kind, v.metadata), null), timeLines: [] }, name);
  }
});

test("a member is read only as the signed metadata's own: an inherited name is no deadline", () => {
  // "__proto__" as a signed member name is data; the names looked for are own members of the signed metadata
  const record = build("decision", { verdict: "allow" });
  assert.deepEqual(verifyRecord({ record }, { keys: registry(), at: "2026-11-13T15:57:00Z" }).timeLines,
    ["No time was compared: this record carries no execution window."]);
  for (const name of ["exec_not_after", "exp", "not_after", "nbf", "decided_at", "verdict"]) {
    (Object.prototype as any)[name] = "2026-11-13T15:57:48Z";
    try {
      assert.deepEqual(verifyRecord({ record: build("decision", {}) }, { keys: registry() }).timeLines, [], name);
    } finally {
      delete (Object.prototype as any)[name];
    }
  }
});
