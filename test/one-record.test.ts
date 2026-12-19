// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// ONE RECORD, ONE ANSWER, in the library itself (src/verify.ts cosignatureOf), for verifyRecord, the record file reader
// (readRecordFile, verifyRecordFile) and the gate: a member "cosignature" beside the four fields of the record's own
// envelope is the co-signature when it is a four-field envelope itself; one there and a different one beside it (the
// answer's member, or verifyRecord's `cosignature`) are two, and which is meant is not read; a value that is not a
// four-field envelope of text members (null, false, "", [], {}, a partial envelope, ...) is no co-signature, wherever it
// sits. Every Python verifier of these records reads them so (requisition-aws bin/verify_offline.py cosignature_of).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { KeyRegistry } from "../src/keys.ts";
import { Gate, RecordInvalid } from "../src/gate.ts";
import * as verify from "../src/verify.ts";
import * as copy from "./support/canonical-copy.ts";
import { ACT_TYPE, argumentsObject, refundArgs } from "./support/clock.ts";

const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const ed = generateKeyPairSync("ed25519");
const edRaw = Buffer.from(ed.publicKey.export({ format: "jwk" }).x!, "base64url");
const ml = ml_dsa87.keygen(new Uint8Array(32).fill(7));
const ED_ID = "lab_ed25519", ML_ID = "lab_mldsa87";
const entry = (keyId: string, algorithm: string, raw: Uint8Array) => ({ key_id: keyId, algorithm, public_key: Buffer.from(raw).toString("base64"),
  public_key_fingerprint: sha256(Buffer.from(raw)), status: "active", valid_from: "2026-01-01T00:00:00Z", valid_to: null, signer: "dev" });
const keys = () => KeyRegistry.fromBytes(Buffer.from(JSON.stringify({ entries: [entry(ED_ID, "ed25519", edRaw), entry(ML_ID, "mldsa87", ml.publicKey)] })), { acceptSigners: null });
const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());

function record(cosign: Record<string, unknown> | null) {
  const md: Record<string, unknown> = { verdict: "allow", principal: "p", act_type: ACT_TYPE, act_hash: copy.actHash(ACT_TYPE, args),
    act_hash_alg: copy.ACT_HASH_ALG, display_projection_digest: copy.displayDigest(args), statement_id: "5".repeat(64), nonce: "n",
    not_after: "2026-11-09T12:02:00Z", exec_not_after: "2026-11-09T12:01:00Z" };
  if (cosign !== null) md.cosign = cosign;
  const payload = copy.encode({ chain_scope: "account:test", sequence: 1, receipt_type: "requisition.lab.decision.v0", subject_type: "t", subject_id: "s",
    status: "recorded", payload_hash: null, previous_hash: null, occurred_at: "2026-11-09T12:00:00Z", metadata: md, schema_version: 1 }).toString();
  const bytes = Buffer.from(payload, "utf8");
  return { signature: edSign(null, bytes, ed.privateKey).toString("base64"), key_id: ED_ID, signed_payload: payload, receipt_hash: sha256(bytes) };
}
const announced = () => record({ algorithm: "mldsa87", status: "signed", key_id: ML_ID });
const cosignatureOver = (r: { signed_payload: string; receipt_hash: string }) => ({
  signature: Buffer.from(ml_dsa87.sign(Buffer.from(r.signed_payload, "utf8"), ml.secretKey)).toString("base64"), key_id: ML_ID,
  signed_payload: r.signed_payload, receipt_hash: r.receipt_hash });

// GENERATED: values that are not a four-field envelope of text members
function notCosignatures(genuine: Record<string, string>): unknown[] {
  const out: unknown[] = [null, false, true, 0, 1, -1, "", "x", [], [genuine], {}, { signature: "x" }];
  for (const k of Object.keys(genuine)) {
    const without = { ...genuine };
    delete without[k];
    out.push(without);
    for (const v of [null, 1, true, [], {}]) out.push({ ...genuine, [k]: v });
  }
  return out;
}

const o = () => ({ keys: keys(), allowClassicalOnly: true, expect: { actType: ACT_TYPE, args } });
const answerOf = (res: verify.VerifyResult) => (res.ok ? `pass pq=${res.pq}` : `refuse ${res.codes.join(",")}`);
const gate = () => new Gate({} as any, {} as any, { approvalBaseUrl: "http://x", keys: keys(), allowClassicalOnly: true } as any);
const gateAnswer = (answer: unknown, envelope: any) => {
  try {
    return `pass pq=${(gate() as any).cosigned(answer, envelope, JSON.parse(envelope.signed_payload).metadata)}`;
  } catch (error: any) {
    return `${error?.name}: ${error?.message}`;
  }
};

test("a value that is not a four-field envelope is no co-signature: verifyRecord and the gate answer as with none (generated forms)", () => {
  for (const r of [record(null), record({ algorithm: "mldsa87", status: "seat_absent" })]) {
    const forms = notCosignatures(cosignatureOver(r));
    assert.ok(forms.length > 30);
    const none = answerOf(verify.verifyRecord({ record: r }, o()));
    assert.equal(none, "pass pq=absent");
    for (const form of forms) {
      assert.equal(answerOf(verify.verifyRecord({ record: r, cosignature: form as any }, o())), none, JSON.stringify(form));
      assert.equal(gateAnswer({ cosignature: form }, r), gateAnswer({}, r), JSON.stringify(form));
      // the same value carried beside the record's own four fields is none too
      assert.equal(answerOf(verify.verifyRecord({ record: { ...r, cosignature: form } as any }, o())), none, JSON.stringify(form));
    }
  }
  // announced (cosign.status signed): every such value is a stripped co-signature, as none is (verifyRecord and the gate)
  const r = announced();
  const stripped = /^RecordInvalid: the record says it is co-signed/;
  assert.match(gateAnswer({}, r), stripped);
  for (const form of notCosignatures(cosignatureOver(r))) {
    assert.equal(answerOf(verify.verifyRecord({ record: r, cosignature: form as any }, o())), "refuse cosignature_stripped", JSON.stringify(form));
    assert.match(gateAnswer({ cosignature: form }, r), stripped, JSON.stringify(form));
  }
});

test("a co-signature beside the record's own four fields is the record's co-signature (verifyRecord and the gate)", () => {
  const r = announced();
  const cos = cosignatureOver(r);
  assert.equal(answerOf(verify.verifyRecord({ record: { ...r, cosignature: cos } as any }, o())), "pass pq=checked");
  assert.equal(gateAnswer({}, { ...r, cosignature: cos }), "pass pq=true");
  // inside, with no co-signature or a value that is none beside it
  for (const beside of [null, false, {}, { signature: "x" }]) {
    assert.equal(answerOf(verify.verifyRecord({ record: { ...r, cosignature: cos } as any, cosignature: beside as any }, o())), "pass pq=checked");
    assert.equal(gateAnswer({ cosignature: beside }, { ...r, cosignature: cos }), "pass pq=true");
  }
  // the same co-signature in both places is one
  assert.equal(answerOf(verify.verifyRecord({ record: { ...r, cosignature: cos } as any, cosignature: { ...cos } }, o())), "pass pq=checked");
  assert.equal(gateAnswer({ cosignature: { ...cos } }, { ...r, cosignature: cos }), "pass pq=true");
  // a forged one inside is judged, and refused
  const forged = { ...cos, signature: Buffer.alloc(4627, 1).toString("base64") };
  assert.equal(answerOf(verify.verifyRecord({ record: { ...r, cosignature: forged } as any }, o())), "refuse cosignature_invalid");
  assert.match(gateAnswer({}, { ...r, cosignature: forged }), /^RecordInvalid: the ML-DSA-87 co-signature does not verify/);
});

test("a co-signature inside the record and a different one beside it are two: not read (verifyRecord throws, the gate refuses)", () => {
  const r = announced();
  const cos = cosignatureOver(r);
  const forged = { ...cos, signature: Buffer.alloc(4627, 1).toString("base64") };
  for (const [inside, beside] of [[forged, cos], [cos, forged]]) {
    assert.throws(() => verify.verifyRecord({ record: { ...r, cosignature: inside } as any, cosignature: beside }, o()), verify.CosignatureAmbiguous);
    assert.match(gateAnswer({ cosignature: beside }, { ...r, cosignature: inside }), /^RecordInvalid: .*two co-signatures/);
  }
  assert.ok(new verify.CosignatureAmbiguous("m") instanceof Error);
  assert.ok(!(new verify.CosignatureAmbiguous("m") instanceof RecordInvalid));
});

test("the record file reader: a bare record or the {decision} form, from the file's bytes, by the same rule", () => {
  const r = announced();
  const cos = cosignatureOver(r);
  const forged = { ...cos, signature: Buffer.alloc(4627, 1).toString("base64") };
  const file = (value: unknown) => Buffer.from(JSON.stringify(value));
  const judged = (value: unknown) => answerOf(verify.verifyRecordFile(file(value), o()));
  assert.equal(judged({ ...r, cosignature: cos }), "pass pq=checked");
  assert.equal(judged({ decision: r, cosignature: cos }), "pass pq=checked");
  assert.equal(judged({ decision: { ...r, cosignature: cos } }), "pass pq=checked");
  assert.equal(judged({ decision: { ...r, cosignature: cos }, cosignature: false }), "pass pq=checked");
  assert.equal(judged({ decision: r }), "refuse cosignature_stripped");
  assert.equal(judged(r), "refuse cosignature_stripped");
  assert.equal(judged({ decision: { ...r, cosignature: forged } }), "refuse cosignature_invalid");
  assert.throws(() => verify.verifyRecordFile(file({ decision: { ...r, cosignature: forged }, cosignature: cos }), o()), verify.CosignatureAmbiguous);
  // the reader answers the record and its one co-signature
  const plain = (value: unknown) => JSON.parse(JSON.stringify(value)); // the reader's objects have no prototype
  assert.deepEqual(plain(verify.readRecordFile(file({ decision: r, cosignature: cos }))), { record: r, cosignature: cos });
  assert.deepEqual(plain(verify.readRecordFile(file({ decision: r, cosignature: [] }))), { record: r, cosignature: null });
  assert.deepEqual(plain(verify.readRecordFile(file({ ...r, cosignature: cos }))), { record: { ...r, cosignature: cos }, cosignature: cos });
  assert.deepEqual(plain(verify.readRecordFile(file({ decision: { ...r, cosignature: cos }, cosignature: false }))),
    { record: { ...r, cosignature: cos }, cosignature: cos });
  assert.throws(() => verify.readRecordFile(file({ decision: { ...r, cosignature: forged }, cosignature: cos })), verify.CosignatureAmbiguous);
  // the same co-signature given as a plain object beside one the reader made is one (compared by value, not prototype)
  const read = verify.readRecordFile(file({ ...r, cosignature: cos }));
  assert.equal(answerOf(verify.verifyRecord({ record: read.record, cosignature: { ...cos } }, o())), "pass pq=checked");
  // the file is read by the reading rule: a repeated member is not read
  assert.throws(() => verify.readRecordFile(Buffer.from('{"decision": {}, "decision": {}}')));
});

test("one file, one answer: the record file reader reads the record forms requisition-aws's bin/verify_offline.py reads", () => {
  // a file that is a four-field envelope is the record, whatever members that hold no record ride beside its fields; otherwise the record is
  // the four-field envelope under "decision" (POST /v1/execute), "statement" (GET /v1/sanction-requests/:id) or "record"
  // (POST /v1/outcome, and the record files the AWS demo writes), and a member under one of those names that is not an
  // envelope holds no record; two records in one file are not read (usage), never one of them judged in silence
  const r = announced();
  const cos = cosignatureOver(r);
  const file = (value: unknown) => Buffer.from(JSON.stringify(value));
  const judged = (value: unknown) => answerOf(verify.verifyRecordFile(file(value), o()));
  const plain = (value: unknown) => JSON.parse(JSON.stringify(value));
  for (const name of ["decision", "statement", "record"]) {
    assert.equal(judged({ [name]: r, cosignature: cos }), "pass pq=checked", name);
    assert.equal(judged({ [name]: { ...r, cosignature: cos } }), "pass pq=checked", name);
    assert.equal(judged({ [name]: r }), "refuse cosignature_stripped", name);
    assert.deepEqual(plain(verify.readRecordFile(file({ [name]: r, cosignature: cos }))), { record: r, cosignature: cos }, name);
  }
  assert.equal(judged({ decision: null, statement: r, cosignature: cos }), "pass pq=checked");
  assert.equal(judged({ record: "x", decision: r, cosignature: cos }), "pass pq=checked");
  for (const extra of [{ decision: null }, { statement: null }, { record: "x" }]) {
    assert.equal(judged({ ...r, cosignature: cos, ...extra }), "pass pq=checked", JSON.stringify(extra));
  }
  for (const [a, b] of [["decision", "statement"], ["decision", "record"], ["statement", "record"]]) {
    assert.throws(() => verify.readRecordFile(file({ [a]: r, [b]: r, cosignature: cos })), /more than one record/, `${a} and ${b}`);
  }
  // an ML-DSA-87 record's AgentReceipt form under "receipt" (which that verifier reads) beside a record is two
  const form = Object.fromEntries(["chain_scope", "sequence", "receipt_type", "subject_type", "subject_id", "status",
    "payload_hash", "previous_hash", "occurred_at", "metadata", "schema_version"].map((k) => [k, r.key_id]));
  assert.throws(() => verify.readRecordFile(file({ decision: r, receipt: { ...form, signature: "x", key_id: "y" } })), /more than one record/);
  assert.deepEqual(plain(verify.readRecordFile(file({ decision: r, receipt: { ...form, signature: 7, key_id: "y" } }))), { record: r, cosignature: null });
  // a file of the envelope's shape whose receipt_hash is not text is the record (refused when checked), not searched;
  // holding another record, it is two: not read (record_form_ambiguous)
  const { receipt_hash: _hash, ...hashless } = r as any;
  assert.deepEqual(plain(verify.readRecordFile(file(hashless))), { record: hashless, cosignature: null });
  assert.throws(() => verify.readRecordFile(file({ ...hashless, decision: r })), (e: any) => e instanceof verify.RecordFormAmbiguous && e.code === "record_form_ambiguous");
  assert.equal(judged({ decision: "x", cosignature: cos }), "refuse record_malformed");
  assert.equal(verify.readRecordFile(file({ decision: "x", cosignature: cos })).record, "x");
  assert.equal(judged({ statement: { signature: "x" } }), "refuse record_malformed");
});

test("one file, one answer: a record under each of the four names counts, as requisition-aws's bin/verify_offline.py counts it", () => {
  // each of decision, statement, record and receipt counts as a record when it holds a four-field envelope or an
  // AgentReceipt form (that verifier's RECORD_FORMS), so a file holding two is not read, whichever names hold them; an
  // envelope under receipt counts but is not read (that verifier reads a form there); a file that is itself an
  // AgentReceipt form is the record (this library does not read forms: refused when checked)
  const r = announced();
  const file = (value: unknown) => Buffer.from(JSON.stringify(value));
  const plain = (value: unknown) => JSON.parse(JSON.stringify(value));
  const form = { ...Object.fromEntries(["chain_scope", "sequence", "receipt_type", "subject_type", "subject_id", "status",
    "payload_hash", "previous_hash", "occurred_at", "metadata", "schema_version"].map((k) => [k, r.key_id])), signature: "x", key_id: "y" };
  for (const name of ["decision", "statement", "record"]) {
    assert.throws(() => verify.readRecordFile(file({ [name]: r, receipt: { ...r } })), /more than one record/, name);
  }
  for (const a of ["decision", "statement", "record"]) {
    for (const b of ["decision", "statement", "record", "receipt"]) {
      if (a === b) continue;
      assert.throws(() => verify.readRecordFile(file({ [a]: form, [b]: r })), /more than one record/, `${a} form, ${b}`);
    }
  }
  assert.deepEqual(plain(verify.readRecordFile(file({ receipt: r })).record), { receipt: r });
  assert.equal(verify.readRecordFile(file({ decision: "x", receipt: r })).record, "x");
  // a file that is itself an AgentReceipt form is the form; with a record beside its fields, it is two: not read
  assert.deepEqual(plain(verify.readRecordFile(file(form)).record), form);
  assert.throws(() => verify.readRecordFile(file({ ...form, decision: r })), (e: any) => e instanceof verify.RecordFormAmbiguous && e.code === "record_form_ambiguous");
});
