// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// THE KEY RULE in the TypeScript gate, the same one the issuing server's
// key rule writes and requisition-aws and bin/lab-verify run: status, the signing window against the record's
// signed occurred_at (half open), the accepted signers. The 32 shared vectors (test/vectors/key_rule_vectors.v1.json,
// a byte copy of requisition's key-rule vector file, pinned below) are run over real Ed25519 and
// ML-DSA-87 signatures. Plus: a retirement reaches a running registry (reload), post-quantum by the pinned file's
// policy and not by the record's own cosign claim, and the entry point's kms default.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import { readFileSync, writeFileSync, mkdtempSync, rmSync, utimesSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { KeyRegistry } from "../src/keys.ts";
import { Gate } from "../src/gate.ts";
import { VECTORS } from "./support/vectors.ts";

const VECTOR_FILE = join(VECTORS, "key_rule_vectors.v1.json");
const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const doc = JSON.parse(readFileSync(VECTOR_FILE, "utf8"));

test("the vector file is the pinned copy", () => {
  assert.equal(sha256(readFileSync(VECTOR_FILE)), "8cc179ed05e26d72f988d2708a6db2330288934095e19125dc8bf92ab3fe1296");
  assert.equal(doc.vectors.length, 61);
});

const ed = generateKeyPairSync("ed25519");
const edRaw = Buffer.from(ed.publicKey.export({ format: "jwk" }).x!, "base64url");
const ml = ml_dsa87.keygen(new Uint8Array(32).fill(9));

function build(vector: any, algorithm: "ed25519" | "mldsa87") {
  const raw = algorithm === "ed25519" ? edRaw : Buffer.from(ml.publicKey);
  const keyId = `requisition_lab_vec_${algorithm}_v0`;
  const entry: Record<string, unknown> = { key_id: keyId, algorithm, public_key: raw.toString("base64"), public_key_fingerprint: sha256(raw), profile: "lab" };
  for (const [k, v] of Object.entries(vector.entry)) if (k === "valid_to" || v !== null) entry[k] = v;
  const payloadObj: Record<string, unknown> = { chain_scope: "requisition-lab:account:vec", sequence: 1, previous_hash: null, receipt_type: "requisition.lab.statement.v0", metadata: { key_id: keyId } };
  if (vector.occurred_at !== null) payloadObj.occurred_at = vector.occurred_at;
  const text = JSON.stringify(payloadObj);
  const bytes = Buffer.from(text);
  const sig = algorithm === "ed25519" ? edSign(null, bytes, ed.privateKey) : Buffer.from(ml_dsa87.sign(bytes, ml.secretKey));
  return { file: Buffer.from(JSON.stringify({ schema: "requisition_lab_key_file.v1", entries: [entry] })),
    envelope: { signature: sig.toString("base64"), key_id: keyId, signed_payload: text, receipt_hash: sha256(bytes) } };
}

for (const algorithm of ["ed25519", "mldsa87"] as const) {
  for (const vector of doc.vectors) {
    test(`the key rule, ${algorithm}, vector ${vector.name}`, () => {
      const { file, envelope } = build(vector, algorithm);
      const keys = KeyRegistry.fromBytes(file, { acceptSigners: vector.accept_signers });
      assert.equal(keys.verify(envelope), vector.expect === null, vector.name);
      assert.equal((keys as any).check(envelope), vector.expect, vector.name);
    });
  }
}

// --- a retirement reaches a running registry -------------------------------------------------------------

test("a retirement written to the key file reaches a running registry (fromFile re-reads on change)", () => {
  const dir = mkdtempSync(join(tmpdir(), "keyrule-"));
  try {
    const vector = doc.vectors.find((v: any) => v.name === "active_open_inside");
    const { file, envelope } = build(vector, "ed25519");
    const path = join(dir, "keys.json");
    writeFileSync(path, file);
    const keys = (KeyRegistry as any).fromFile(path, { maxAgeSeconds: 300, clock: () => 1000 });
    assert.equal(keys.verify(envelope), true, "control: the active key verifies");
    const retired = JSON.parse(file.toString());
    Object.assign(retired.entries[0], { status: "retired", valid_to: "2026-11-02T00:00:00Z", status_changed_at: "2026-11-02T00:00:00Z" });
    writeFileSync(path, JSON.stringify(retired, null, 2));
    assert.equal(keys.check(envelope), "key_not_valid_at_signing");
    writeFileSync(path, "{not json");
    assert.equal(keys.check(envelope), "key_file_unreadable", "an unreadable key file fails closed");
    assert.equal(keys.algorithm("requisition_lab_vec_ed25519_v0"), null, "nothing from the last good read is served while unreadable");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a rewrite that keeps size and mtime is picked up at the bounded age", () => {
  const dir = mkdtempSync(join(tmpdir(), "keyrule-"));
  try {
    const vector = doc.vectors.find((v: any) => v.name === "retired_inside");
    const { file } = build(vector, "ed25519");
    const path = join(dir, "keys.json");
    writeFileSync(path, file);
    utimesSync(path, 1_700_000_000, 1_700_000_000);
    let now = 1000;
    const keys = (KeyRegistry as any).fromFile(path, { maxAgeSeconds: 300, clock: () => now });
    assert.equal(keys.statusOf("requisition_lab_vec_ed25519_v0"), "retired");
    writeFileSync(path, file.toString().replace('"retired"', '"revoked"'));
    utimesSync(path, 1_700_000_000, 1_700_000_000);
    now += 299;
    assert.equal(keys.statusOf("requisition_lab_vec_ed25519_v0"), "retired", "inside the bound, stat unchanged: not re-read");
    now += 2;
    assert.equal(keys.statusOf("requisition_lab_vec_ed25519_v0"), "revoked", "past the bound: re-read");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- post-quantum by the pinned file's policy -------------------------------------------------------------

test("pqExpected: the pinned file holds an ML-DSA-87 entry, whatever its signer or window and whatever the record", () => {
  const mk = (id: string, algorithm: string, raw: Uint8Array, signer: string, extra: Record<string, unknown> = {}) =>
    ({ key_id: id, algorithm, public_key: Buffer.from(raw).toString("base64"), public_key_fingerprint: sha256(Buffer.from(raw)), status: "active", valid_from: "2026-01-01T00:00:00Z", valid_to: null, signer, ...extra });
  const keys = KeyRegistry.fromBytes(Buffer.from(JSON.stringify({ entries: [mk("ed_dev", "ed25519", edRaw, "dev"), mk("ml_dev", "mldsa87", ml.publicKey, "dev")] })), { acceptSigners: null });
  assert.equal(keys.pqExpected(), true);
  const later = KeyRegistry.fromBytes(Buffer.from(JSON.stringify({ entries: [mk("ed_dev", "ed25519", edRaw, "dev"), mk("ml_dev", "mldsa87", ml.publicKey, "dev", { valid_from: "2030-01-01T00:00:00Z" })] })), { acceptSigners: null });
  assert.equal(later.pqExpected(), true, "an ML-DSA-87 entry whose window starts later: the file still expects post-quantum");
  const edOnly = KeyRegistry.fromBytes(Buffer.from(JSON.stringify({ entries: [mk("ed_dev", "ed25519", edRaw, "dev")] })), { acceptSigners: null });
  assert.equal(edOnly.pqExpected(), false);
  const otherSigner = KeyRegistry.fromBytes(Buffer.from(JSON.stringify({ entries: [mk("ed_dev", "ed25519", edRaw, "dev"), mk("ml_kms", "mldsa87", ml.publicKey, "kms")] })), { acceptSigners: null });
  assert.equal(otherSigner.pqExpected(), true, "an ML-DSA-87 key of another signer: the file still expects post-quantum");
});

test("pqExpected: a registry built with the constructor that holds an ML-DSA-87 key expects post-quantum, whatever flag it was given", () => {
  const meta = new Map([["ed_dev", { status: "active", valid_from: "2026-01-01T00:00:00Z", valid_to: null, signer: "dev" }],
    ["ml_dev", { status: "active", valid_from: "2026-01-01T00:00:00Z", valid_to: null, signer: "dev" }]]);
  const eds = new Map([["ed_dev", edRaw]]);
  const mls = new Map([["ml_dev", Buffer.from(ml.publicKey)]]);
  assert.equal(new KeyRegistry(eds, mls, meta, { acceptSigners: null }).pqExpected(), true);
  // no construction path leaves the expectation off: holding an ML-DSA-87 key is enough
  assert.equal(new KeyRegistry(eds, mls, meta, { acceptSigners: null }, new Map(), false).pqExpected(), true);
  assert.equal(new KeyRegistry(eds, new Map(), meta, { acceptSigners: null }, new Map(), false).pqExpected(), false);
  // the file's declaration still counts when no ML-DSA-87 key is held (an entry that fails its own form)
  assert.equal(new KeyRegistry(eds, new Map(), meta, { acceptSigners: null }, new Map(), true).pqExpected(), true);
});

test("a record that omits its cosign claim is refused by the default Gate when the file pins an ML-DSA-87 key; allowClassicalOnly lifts it", () => {
  const mk = (id: string, algorithm: string, raw: Uint8Array) =>
    ({ key_id: id, algorithm, public_key: Buffer.from(raw).toString("base64"), public_key_fingerprint: sha256(Buffer.from(raw)), status: "active", valid_from: "2026-01-01T00:00:00Z", valid_to: null, signer: "dev" });
  const keys = KeyRegistry.fromBytes(Buffer.from(JSON.stringify({ entries: [mk("ed_dev", "ed25519", edRaw), mk("ml_dev", "mldsa87", ml.publicKey)] })), { acceptSigners: null });
  const envelope = { key_id: "ed_dev", signed_payload: JSON.stringify({ occurred_at: "2026-11-09T12:00:00Z", metadata: {} }), signature: "", receipt_hash: "" };
  const gate = new Gate({} as any, {} as any, { approvalBaseUrl: "http://x", keys });
  assert.throws(() => (gate as any).cosigned({}, envelope, {}), /post-quantum/);
  const lax = new Gate({} as any, {} as any, { approvalBaseUrl: "http://x", keys, allowClassicalOnly: true } as any);
  assert.equal((lax as any).cosigned({}, envelope, {}), false);
});

// --- the entry point -------------------------------------------------------------------------------------

test("the proxy's key configuration accepts the kms signer by default", async () => {
  const mod: any = await import("../src/keys.ts");
  const dir = mkdtempSync(join(tmpdir(), "keyrule-"));
  try {
    const vector = doc.vectors.find((v: any) => v.name === "active_open_inside");
    const { file } = build(vector, "ed25519");
    const path = join(dir, "keys.json");
    writeFileSync(path, file);
    assert.deepEqual([...mod.keysFromConfig({ keys_file: path }).acceptSigners], ["kms"]);
    assert.deepEqual([...mod.keysFromConfig({ keys_file: path, accept_signers: ["dev", "kms"] }).acceptSigners].sort(), ["dev", "kms"]);
    assert.equal(mod.keysFromConfig({ keys_file: path, accept_signers: "any" }).acceptSigners, null);
    assert.throws(() => mod.keysFromConfig({ keys_file: path, accept_signers: [] }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- the decision is judged by the key rule too (not only the statement) ------------------------------------------

import { Client } from "../src/client.ts";
import { Store } from "../src/store.ts";
import { FakeRequisition } from "./support/fake-requisition.ts";
import { ACT_TYPE, Clock, argumentsObject, refundArgs } from "./support/clock.ts";

test("a decision signed by a key retired after the statement was read is refused with the rule's reason", async () => {
  const dir = mkdtempSync(join(tmpdir(), "keyrule-gate-"));
  const clock = new Clock();
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null }, now: clock.now });
  await fake.start();
  try {
    const path = join(dir, "keys.json");
    writeFileSync(path, fake.keyFileBytes());
    const client = new Client({ baseUrl: fake.baseUrl, credential: fake.credential, principal: fake.principal, timeoutMs: 5000 });
    const keys = KeyRegistry.fromFile(path, { acceptSigners: null, maxAgeSeconds: 300, clock: () => 1000 });
    const gate = new Gate(client, new Store(join(dir, "store.db"), clock.fn), { approvalBaseUrl: "http://x", keys, clock: clock.fn });
    const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());
    const s0 = await gate.propose(ACT_TYPE, args);
    fake.approve(s0.requestId);
    const s = await gate.awaitDecision(s0, args, { deadlineMs: 2000, pollMs: 5 });
    const retired = JSON.parse(fake.keyFileBytes().toString());
    Object.assign(retired.entries[0], { status: "retired", valid_to: "2026-11-09T11:00:00Z", status_changed_at: "2026-11-09T11:00:00Z" });
    writeFileSync(path, JSON.stringify(retired, null, 2));
    await assert.rejects(gate.execute(s, args, "nonce-late"), /decision signature does not verify.*key_not_valid_at_signing/);
  } finally {
    await fake.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- ONE bound on every strict reader (64 containers; integers within +-(2^53-1)) ------------------------------------

import * as jsonModule from "../src/json.ts";
const parseBounded = (text: string) => (jsonModule as any).parseBounded(text);
import { keyStanding } from "../src/keys.ts";

test("the shared bound's constants are the vector file's", () => {
  assert.equal(doc.max_depth, 64);
  assert.equal(doc.max_integer, Number.MAX_SAFE_INTEGER);
});

for (const d of doc.documents) {
  test(`reader bound, document ${d.name}`, () => {
    if (d.expect === "ok") parseBounded(d.text);
    else assert.throws(() => parseBounded(d.text), (e: unknown) => e instanceof (jsonModule as any).JsonRefusal);
  });
}

test("a document nested a hundred thousand deep is a refusal, never a stack overflow", () => {
  assert.throws(() => parseBounded("[".repeat(100_000) + "]".repeat(100_000)));
});

test("a signed payload nested too deep is signed_instant_unreadable at the registry, not an exception", () => {
  const vector = doc.vectors.find((v: any) => v.name === "active_open_inside");
  const { file, envelope } = build(vector, "ed25519");
  const keys = KeyRegistry.fromBytes(file, { acceptSigners: null });
  const deep = { ...envelope, signed_payload: "[".repeat(100_000) + "]".repeat(100_000) };
  assert.equal(keys.check(deep), "signed_instant_unreadable");
  assert.equal(keys.check(deep), "signed_instant_unreadable");
  assert.equal(keys.pqExpected(), false);
});

// --- an empty accepted-signers set is a configuration error, never "any" ----------------------------------------------

test("an empty accepted-signers set is refused by the rule, the registry and the proxy configuration", () => {
  const entry = { status: "active", valid_from: "2026-01-01T00:00:00Z", valid_to: null, signer: "kms" };
  assert.throws(() => keyStanding(entry, "2026-11-09T12:00:00Z", new Set()), /empty/);
  const vector = doc.vectors.find((v: any) => v.name === "active_open_inside");
  const { file } = build(vector, "ed25519");
  assert.throws(() => KeyRegistry.fromBytes(file, { acceptSigners: [] }), /empty/);
  assert.throws(() => (KeyRegistry as any).fromFile("/nonexistent", { acceptSigners: [] }));
});

test("the gate reads a signed payload through the bounded reader: an integer outside the canonical range is RecordInvalid", async () => {
  const { signedOf, RecordInvalid } = await import("../src/gate.ts");
  const payload = '{"metadata":{},"n":9007199254740992}';
  const envelope = { signature: "", key_id: "k", signed_payload: payload, receipt_hash: sha256(payload) };
  assert.throws(() => signedOf(envelope), RecordInvalid);
  const fine = '{"metadata":{},"n":9007199254740991}';
  assert.doesNotThrow(() => signedOf({ ...envelope, signed_payload: fine, receipt_hash: sha256(fine) }));
});

// --- the Ed25519 KEY MATERIAL rule: prime-order keys only, canonical R and S < L ------------------------

import * as keysModule from "../src/keys.ts";
const keyAcceptable = (hex: string) => keysModule.ed25519KeyAcceptable(Uint8Array.from(Buffer.from(hex, "hex")));
const signatureCanonical = (hex: string) => (keysModule as any).ed25519SignatureCanonical(Uint8Array.from(Buffer.from(hex, "hex")));

for (const v of doc.ed25519_keys) {
  test(`ed25519 key, ${v.name}`, () => {
    assert.equal(keyAcceptable(v.public_key), v.expect === "ok");
  });
}

for (const v of doc.ed25519_signatures) {
  test(`ed25519 signature, ${v.name}`, () => {
    assert.equal(signatureCanonical(v.signature), v.expect === "ok");
  });
}

for (const v of doc.ed25519_triples) {
  test(`the measured disagreement ${v.name} is refused at the key`, () => {
    assert.equal(keyAcceptable(v.public_key), false);
  });
}

// The genuine Ed25519 public keys of the evaluation environment's lab (its dev key and the key an AWS KMS key holds),
// committed with their provenance (test/vectors/lab_keys/PROVENANCE.md) and pinned by sha256, so the check runs in
// every clone and never passes with nothing checked.
const LAB_KEYS = join(VECTORS, "lab_keys", "ed25519-public-keys.json");
const LAB_KEYS_SHA256 = "0d62945287b3f3ec3e33e0ef3b9dd5e8f48325e1331f78c831f9073e474ed7cb";

test("the lab's genuine Ed25519 keys are the committed ones, and every one is prime order", () => {
  const bytes = readFileSync(LAB_KEYS);
  assert.equal(sha256(bytes), LAB_KEYS_SHA256, "the committed key file changed: see its PROVENANCE.md");
  const entries = JSON.parse(bytes.toString("utf8")).entries.filter((e: any) => e.algorithm === "ed25519");
  assert.equal(entries.length, 2, "the dev key and the KMS key");
  for (const e of entries) {
    assert.equal(keysModule.ed25519KeyAcceptable(Uint8Array.from(Buffer.from(e.public_key, "base64"))), true, e.signer);
  }
});

// --- ONE DEFAULT ACCEPT SET: the constructors accept kms alone; a pass beyond it is a lab pass -------------------

test("fromBytes, fromFile and the constructor accept the kms signer alone by default; a development key's pass accepted beyond it is a lab pass", () => {
  const vector = doc.vectors.find((v: any) => v.expect === null && v.accept_signers === null && v.entry.signer === "dev");
  const { file, envelope } = build(vector, "ed25519");
  const dir = mkdtempSync(join(tmpdir(), "rts-accept-"));
  try {
    const path = join(dir, "keys.json");
    writeFileSync(path, file);
    for (const keys of [KeyRegistry.fromBytes(file), KeyRegistry.fromFile(path)]) {
      assert.deepEqual([...keys.acceptSigners!], ["kms"]);
      assert.equal(keys.check(envelope), "signer_not_accepted");
      assert.deepEqual(keys.judge(envelope), { reason: "signer_not_accepted", lab: false });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.deepEqual([...new KeyRegistry(new Map()).acceptSigners!], ["kms"]);
  for (const acceptSigners of [["dev"], null]) {
    assert.deepEqual(KeyRegistry.fromBytes(file, { acceptSigners }).judge(envelope), { reason: null, lab: true }, String(acceptSigners));
  }
  assert.equal(KeyRegistry.fromBytes(file, { acceptSigners: ["kms"] }).check(envelope), "signer_not_accepted");
  const kms = Buffer.from(file.toString().replace('"signer":"dev"', '"signer":"kms"'));
  // the record signs no signer: under a kms entry its pass is still a lab pass (A KMS PASS, below)
  assert.deepEqual(KeyRegistry.fromBytes(kms).judge(envelope), { reason: null, lab: true });
  assert.equal(KeyRegistry.fromBytes(kms).isLabKey(envelope.key_id), false);
  assert.equal(KeyRegistry.fromBytes(kms).isLabKey("no-such-key"), true);
});

// A KMS PASS: the record's signed metadata.signer is kms and every entry of the key file that holds its public key says
// signer kms; any other pass is a lab pass, for judge, isLabRecord and the gate's lab flag alike
test("a pass is a KMS pass only when the signed signer and every entry that holds the key say kms", () => {
  const vector = doc.vectors.find((v: any) => v.expect === null && v.accept_signers === null && v.entry.signer === "dev");
  const { file, envelope } = build(vector, "ed25519");
  const resign = (signer: string | null) => {
    const signed = JSON.parse(envelope.signed_payload);
    signed.metadata = signer === null ? { key_id: envelope.key_id } : { key_id: envelope.key_id, signer };
    const text = JSON.stringify(signed);
    return { signature: edSign(null, Buffer.from(text), ed.privateKey).toString("base64"), key_id: envelope.key_id, signed_payload: text, receipt_hash: sha256(text) };
  };
  const keyFile = (signers: string[]) => {
    const entry = JSON.parse(file.toString()).entries[0];
    const entries = signers.map((signer, i) => ({ ...entry, key_id: i === 0 ? entry.key_id : `${entry.key_id}_second_${i}`, signer }));
    return Buffer.from(JSON.stringify({ schema: "requisition_lab_key_file.v1", entries }));
  };
  const gateLab = (keys: KeyRegistry, record: any) => (new Gate({} as any, {} as any, { approvalBaseUrl: "http://x", keys }) as any).lab({}, record, false);
  const cases: Array<[string, string[], string | null, boolean]> = [
    ["signed kms, one kms entry", ["kms"], "kms", false],
    ["signed dev, one kms entry", ["kms"], "dev", true],
    ["no signed signer, one kms entry", ["kms"], null, true],
    ["signed kms, the key also under a second id with signer dev", ["kms", "dev"], "kms", true],
    ["signed kms, the key under two ids, both kms", ["kms", "kms"], "kms", false],
    ["signed kms, one dev entry", ["dev"], "kms", true],
  ];
  for (const [name, signers, signer, lab] of cases) {
    const keys = KeyRegistry.fromBytes(keyFile(signers), { acceptSigners: null });
    const record = resign(signer);
    assert.deepEqual(keys.judge(record), { reason: null, lab }, name);
    assert.equal(keys.isLabRecord(record), lab, name);
    assert.equal(gateLab(keys, record), lab, name);
    assert.equal(keys.isLabKey(record.key_id), signers.some((s) => s !== "kms"), name);
  }
  assert.equal(KeyRegistry.fromBytes(keyFile(["kms"])).isLabRecord("not a record"), true);
});
