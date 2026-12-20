// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// src/pq.ts, src/keys.ts, src/verify.ts: the pinned ML-DSA-87 verifier (ACVP + Wycheproof), the key
// registry's rules, and the offline verifier with require-PQ for agent-tool records.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import { readFileSync, writeFileSync, mkdtempSync, rmSync, cpSync, readdirSync } from "node:fs";
import { join, basename } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { verifyMldsa87, nobleTreeDigest, pinnedTreeDigest, checkTree, PinnedTreeChanged, nobleDirectories } from "../src/pq.ts";
import { KeyRegistry, KeyFileError } from "../src/keys.ts";
import { verifyRecord } from "../src/verify.ts";
import * as copy from "./support/canonical-copy.ts";
import { load, ROOT, VECTORS } from "./support/vectors.ts";
import { ACT_TYPE, argumentsObject, refundArgs } from "./support/clock.ts";

const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

test("the vector files are the recorded ones (PROVENANCE.md)", () => {
  assert.equal(sha256(readFileSync(join(VECTORS, "mldsa87/acvp_sigver_mldsa87_pure_external.json"))), "768460682c2d81e101eeeefac12a0cfdb5d4712e0f718c2212bcfdf0a4a90522");
  assert.equal(sha256(readFileSync(join(VECTORS, "mldsa87/wycheproof_mldsa_87_verify_test.json"))), "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14");
});

test("the lockfile pins @noble/post-quantum 0.7.1 and its noble deps 2.4.0 by integrity", () => {
  const lock = JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8")).packages;
  assert.equal(lock["node_modules/@noble/post-quantum"].version, "0.7.1");
  assert.equal(lock["node_modules/@noble/post-quantum"].integrity, "sha512-+P9981IiAnVh+rmcubozzVwrEy3XsN/tMhTnvsjV9VDaYpOnNCqWqKo2FLWxbu92YHfjGIlE5XnW175UK+ln+Q==");
  for (const dep of ["hashes", "curves", "ciphers"]) assert.equal(lock[`node_modules/@noble/${dep}`].version, "2.4.0");
});

test("the installed noble tree hashes to the pinned digest (the loader refuses otherwise)", () => {
  assert.match(pinnedTreeDigest(), /^[0-9a-f]{64}$/);
  assert.equal(nobleTreeDigest(), pinnedTreeDigest());
  checkTree();
  assert.throws(() => checkTree("0".repeat(64)), PinnedTreeChanged, "another tree is refused (fail closed)");
});

test("NIST ACVP ML-DSA-87 sigVer, pure external interface (tgId 5, 15 cases)", () => {
  const g = load("mldsa87/acvp_sigver_mldsa87_pure_external.json").testGroups[0];
  for (const t of g.tests) assert.equal(verifyMldsa87(hex(t.pk), hex(t.signature), hex(t.message), hex(t.context)), t.testPassed, `tcId ${t.tcId}`);
});

test("Wycheproof ML-DSA-87 verify: all 241 cases, the repeated hint (tcId 21, CVE-2026-24850 class) rejected", () => {
  const w = load("mldsa87/wycheproof_mldsa_87_verify_test.json");
  let n = 0;
  for (const g of w.testGroups) for (const t of g.tests) {
    n++;
    const got = verifyMldsa87(hex(g.publicKey), hex(t.sig), hex(t.msg), t.ctx !== undefined ? hex(t.ctx) : undefined);
    assert.equal(got, t.result === "valid", `tcId ${t.tcId} ${t.comment}`);
  }
  assert.equal(n, 241);
});

// --- a key file and records built here (Ed25519 by node:crypto, ML-DSA-87 by noble) ----------------
const ed = generateKeyPairSync("ed25519");
const edRaw = Buffer.from(ed.publicKey.export({ format: "jwk" }).x!, "base64url");
const ml = ml_dsa87.keygen(new Uint8Array(32).fill(7));
// the key rule reads an entry's window and signer: a key file entry has them (lab key file schema)
function entry(keyId: string, algorithm: string, raw: Uint8Array, status = "active", fp?: string) {
  return { key_id: keyId, algorithm, public_key: Buffer.from(raw).toString("base64"), public_key_fingerprint: fp ?? sha256(Buffer.from(raw)), status,
    valid_from: "2026-01-01T00:00:00Z", valid_to: status === "retired" ? "2027-01-01T00:00:00Z" : null, signer: "dev" };
}
const ED_ID = "requisition_lab_dev_ed25519_v0", ML_ID = "requisition_lab_dev_mldsa87_v0";
const keyFile = (entries: unknown[]) => Buffer.from(JSON.stringify({ entries }));
const registry = () => KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw), entry(ML_ID, "mldsa87", ml.publicKey)]), { acceptSigners: null });

function makeRecord(receiptType: string, metadata: Record<string, unknown>, o: { cosign?: string | null; pqPrimary?: boolean } = {}) {
  const md: Record<string, unknown> = { ...metadata };
  if (o.cosign) md.cosign = { algorithm: "mldsa87", status: o.cosign, key_id: o.cosign === "signed" ? ML_ID : null };
  const payload = copy.encode({ chain_scope: "account:test", sequence: 1, receipt_type: receiptType, subject_type: "t", subject_id: "s",
    status: "recorded", payload_hash: null, previous_hash: null, occurred_at: "2026-11-09T12:00:00Z", metadata: md, schema_version: 1 }).toString();
  const bytes = Buffer.from(payload);
  const sig = o.pqPrimary ? Buffer.from(ml_dsa87.sign(bytes, ml.secretKey)) : edSign(null, bytes, ed.privateKey);
  const record = { signature: sig.toString("base64"), key_id: o.pqPrimary ? ML_ID : ED_ID, signed_payload: payload, receipt_hash: sha256(bytes) };
  const cosignature = o.cosign === "signed" ? { signature: Buffer.from(ml_dsa87.sign(bytes, ml.secretKey)).toString("base64"), key_id: ML_ID, signed_payload: payload, receipt_hash: record.receipt_hash } : null;
  return { record, cosignature };
}

const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());
const decisionMd = { verdict: "allow", principal: "p", act_type: ACT_TYPE, act_hash: copy.actHash(ACT_TYPE, args), act_hash_alg: copy.ACT_HASH_ALG,
  display_projection_digest: copy.displayDigest(args), statement_id: "5".repeat(64), nonce: "n", not_after: "2026-11-09T12:02:00Z", exec_not_after: "2026-11-09T12:01:00Z" };

test("key registry: Ed25519 and ML-DSA-87 active or retired (the key rule decides when each signs); a wrong fingerprint or length is no usable key (refused with its reason); a duplicate id is an error", () => {
  const r = KeyRegistry.fromBytes(keyFile([
    entry("ed_retired", "ed25519", edRaw, "retired"), entry("ml_retired", "mldsa87", ml.publicKey, "retired"),
    entry("ed_badfp", "ed25519", edRaw, "active", "0".repeat(64)), entry("ed_short", "ed25519", edRaw.subarray(0, 31)),
  ]), { acceptSigners: null });
  assert.equal(r.algorithm("ed_retired"), "ed25519");
  assert.equal(r.algorithm("ml_retired"), "mldsa87", "a retired ML-DSA-87 key still verifies its own window, so PQ history survives rotation");
  assert.equal(r.algorithm("ed_badfp"), null);
  assert.equal(r.algorithm("ed_short"), null);
  assert.equal(r.check({ key_id: "ed_badfp", signed_payload: "{}", signature: "", receipt_hash: "" }), "key_fingerprint_mismatch");
  assert.equal(r.check({ key_id: "ed_short", signed_payload: "{}", signature: "", receipt_hash: "" }), "key_public_key_malformed");
  // an entry of an algorithm this reader does not know makes the whole file unread (the key file form)
  assert.throws(() => KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw), { key_id: "x", algorithm: "rsa", public_key: "", public_key_fingerprint: "", status: "active" }]), { acceptSigners: null }),
    (e: any) => e instanceof KeyFileError && e.code === "key_algorithm_unknown");
  assert.throws(() => KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw), entry(ED_ID, "ed25519", edRaw)]), { acceptSigners: null }), KeyFileError);
  assert.throws(() => KeyRegistry.fromBytes(Buffer.from("{}"), { acceptSigners: null }), KeyFileError);
});

test("Ed25519 and ML-DSA-87 envelopes verify; one flipped bit, another key id, or junk base64 does not", () => {
  const r = registry();
  const { record } = makeRecord("requisition.lab.decision.v0", decisionMd);
  assert.equal(r.verify(record), true);
  const flipped = Buffer.from(record.signature, "base64");
  flipped[0] ^= 1;
  assert.equal(r.verify({ ...record, signature: flipped.toString("base64") }), false);
  assert.equal(r.verify({ ...record, key_id: "unknown" }), false);
  assert.equal(r.verify({ ...record, signature: "!!!" }), false);
  const pq = makeRecord("requisition.lab.decision.v0", decisionMd, { pqPrimary: true }).record;
  assert.equal(r.verify(pq), true);
  assert.equal(r.verify({ ...pq, signed_payload: pq.signed_payload.replace("allow", "alloW") }), false);
});

test("verifyRecord: a co-signed agent-tool record passes require-PQ and binds the act", () => {
  const { record, cosignature } = makeRecord("requisition.lab.decision.v0", decisionMd, { cosign: "signed" });
  const res = verifyRecord({ record, cosignature }, { keys: registry(), requirePq: true, expect: { actType: ACT_TYPE, args } });
  assert.equal(res.ok, true, res.failures.join("; "));
  assert.equal(res.pq, "checked");
  assert.equal(res.binding, "ok");
});

test("verifyRecord: require-PQ fails seat_absent, signed_bytes_over_bound and no cosign, saying why", () => {
  for (const status of ["seat_absent", "signed_bytes_over_bound", null]) {
    const { record } = makeRecord("requisition.lab.decision.v0", decisionMd, { cosign: status });
    const res = verifyRecord({ record }, { keys: registry(), requirePq: true });
    assert.equal(res.ok, false, String(status));
    assert.equal(res.pqWhy, status ?? "none");
    const byPolicy = verifyRecord({ record }, { keys: registry(), requirePq: false });
    assert.equal(byPolicy.ok, false, `the key file pins an ML-DSA-87 key of this signer, so no flag is needed (${status})`);
    const relaxed = verifyRecord({ record }, { keys: registry(), requirePq: false, allowClassicalOnly: true });
    assert.equal(relaxed.ok, true, `with allowClassicalOnly an Ed25519-only record passes (${status})`);
  }
});

test("verifyRecord: a stripped co-signature, a co-signature over other bytes or another key id fails", () => {
  const { record, cosignature } = makeRecord("requisition.lab.decision.v0", decisionMd, { cosign: "signed" });
  assert.equal(verifyRecord({ record }, { keys: registry() }).ok, false, "stripped");
  const other = makeRecord("requisition.lab.decision.v0", { ...decisionMd, nonce: "m" }, { cosign: "signed" });
  assert.equal(verifyRecord({ record, cosignature: other.cosignature }, { keys: registry() }).ok, false, "other bytes");
  assert.equal(verifyRecord({ record, cosignature: { ...cosignature!, key_id: ED_ID } }, { keys: registry() }).ok, false, "key id");
});

test("verifyRecord: a receipt_hash that is not the payload's sha256, or a binding to other arguments, fails", () => {
  const { record } = makeRecord("requisition.lab.decision.v0", decisionMd);
  assert.equal(verifyRecord({ record: { ...record, receipt_hash: "0".repeat(64) } }, { keys: registry() }).ok, false);
  const res = verifyRecord({ record }, { keys: registry(), expect: { actType: ACT_TYPE, args: argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs({ amount_minor: 1251 })) } });
  assert.equal(res.ok, false);
  assert.equal(res.binding, "mismatch");
});

test("verifyRecord tolerates exactly what Python tolerates: an unknown signed metadata member passes; a duplicate member fails", () => {
  const { record } = makeRecord("requisition.lab.decision.v0", { ...decisionMd, audience: "executor-1" });
  assert.equal(verifyRecord({ record }, { keys: registry(), allowClassicalOnly: true, expect: { actType: ACT_TYPE, args } }).ok, true);
  const dup = record.signed_payload.replace('"status":"recorded"', '"status":"recorded","status":"recorded"');
  const bytes = Buffer.from(dup);
  const forged = { signature: edSign(null, bytes, ed.privateKey).toString("base64"), key_id: ED_ID, signed_payload: dup, receipt_hash: sha256(bytes) };
  assert.equal(verifyRecord({ record: forged }, { keys: registry() }).ok, false);
});

test("an outcome record is reported as the caller's report, not proof the effect happened", () => {
  const { record, cosignature } = makeRecord("requisition.lab.outcome.v0", { evidence: "caller_report", outcome: "succeeded" }, { cosign: "signed" });
  const res = verifyRecord({ record, cosignature }, { keys: registry(), requirePq: true });
  assert.equal(res.ok, true);
  assert.equal(res.outcomeNote, "outcome reported by the caller (not proof the effect happened)");
});

// --- Ed25519 key acceptance ----------------------------------------------------------------------------------
import { ed25519Verify, ed25519KeyAcceptable } from "../src/keys.ts";

test("Ed25519: node:crypto never accepts a crafted case that Python's cryptography 41.0.7 rejects, and agrees on every key that may be used", () => {
  const v = load("python/ed25519.json");
  assert.equal(v.cryptography, "41.0.7");
  assert.equal(v.cases.length, 7);
  assert.equal(v.cases.filter((c: any) => !c.python_key_acceptable).length, 4);
  for (const c of v.cases) {
    const got = ed25519Verify(hex(c.public_key_hex), hex(c.signature_hex), hex(c.message_hex)) ? "accept" : "reject";
    // a key no registry uses (small order or not canonical): the answer of node:crypto differs between Node versions
    // (22.23.2 accepts three of these four signatures, 24.24.0 and 26.15.1 none); it is never more than Python's
    if (!c.python_key_acceptable) assert.ok(got === "reject" || c.python === "accept", `${c.what}: ${got}, Python ${c.python}`);
    else assert.equal(got, c.python, c.what);
  }
});

test("small-order and non-canonical Ed25519 keys are refused at key load (as requisition-aws keys.ed25519_key_acceptable)", () => {
  const v = load("python/ed25519.json");
  for (const c of v.cases) {
    assert.equal(ed25519KeyAcceptable(hex(c.public_key_hex)), c.python_key_acceptable, c.what);
    const raw = Buffer.from(c.public_key_hex, "hex");
    const r = KeyRegistry.fromBytes(keyFile([entry("k", "ed25519", raw)]), { acceptSigners: null });
    assert.equal(r.algorithm("k"), c.python_key_acceptable ? "ed25519" : null, c.what);
    // whatever node:crypto answers, the registry verifies nothing under a key that is not acceptable
    const message = Buffer.from(c.message_hex, "hex");
    const signed = { signature: Buffer.from(c.signature_hex, "hex").toString("base64"), key_id: "k", signed_payload: message.toString("latin1"), receipt_hash: sha256(message) };
    if (!c.python_key_acceptable) assert.deepEqual([r.verify(signed), r.check(signed)], [false, "key_not_prime_order"], c.what);
  }
  const identityRecord = { signature: Buffer.concat([Buffer.from("01" + "00".repeat(31), "hex"), Buffer.alloc(32)]).toString("base64"),
    key_id: "k", signed_payload: "{}", receipt_hash: sha256("{}") };
  const r = KeyRegistry.fromBytes(keyFile([entry("k", "ed25519", Buffer.from("01" + "00".repeat(31), "hex"))]), { acceptSigners: null });
  assert.equal(r.verify(identityRecord), false, "the any-message forgery under the identity key never verifies here");
});

test("verifyMldsa87 answers false, never throws, for an over-long context or a wrong key or signature length", () => {
  const g = load("mldsa87/wycheproof_mldsa_87_verify_test.json").testGroups[0];
  const t = g.tests[0];
  assert.equal(verifyMldsa87(hex(g.publicKey), hex(t.sig), hex(t.msg), new Uint8Array(256)), false);
  assert.equal(verifyMldsa87(hex(g.publicKey).subarray(1), hex(t.sig), hex(t.msg)), false);
  assert.equal(verifyMldsa87(hex(g.publicKey), hex(t.sig).subarray(1), hex(t.msg)), false);
});

// --- the pinned package tree -------------------------------------------------------------

test("the tree digest covers the package folders the folder lookup finds, and key loading checks it first", () => {
  const dirs = nobleDirectories();
  assert.equal(dirs.length, 4);
  for (const d of dirs) assert.ok(d.includes("@noble"), d);
  // a copy of the package (src + package.json + the four noble packages), loaded in a child process:
  // unchanged, it loads a key file; with ONE byte of @noble/curves changed, key loading refuses (PinnedTreeChanged)
  const loadKeys = (root: string, entries: unknown[] = [entry(ED_ID, "ed25519", edRaw)]) => spawnSync(process.execPath, ["--no-warnings", "--input-type=module", "-e",
    `import { KeyRegistry } from ${JSON.stringify(pathToFileURL(join(root, "src", "keys.ts")).href)};
     try { KeyRegistry.fromBytes(Buffer.from(process.argv[1]), { acceptSigners: null }); console.log("loaded"); } catch (e) { console.log(e.name); }`,
    keyFile(entries).toString()], { encoding: "utf8" });
  const mlOnly = [entry(ML_ID, "mldsa87", ml.publicKey)];
  const tmp = mkdtempSync(join(tmpdir(), "requisition-ts-tree-"));
  try {
    cpSync(join(ROOT, "src"), join(tmp, "src"), { recursive: true });
    cpSync(join(ROOT, "package.json"), join(tmp, "package.json"));
    for (const d of dirs) cpSync(d, join(tmp, "node_modules", "@noble", basename(d)), { recursive: true });
    assert.equal(loadKeys(tmp).stdout.trim(), "loaded", loadKeys(tmp).stderr);
    assert.equal(loadKeys(tmp, mlOnly).stdout.trim(), "loaded", loadKeys(tmp, mlOnly).stderr);
    const victim = join(tmp, "node_modules", "@noble", "curves", "utils.js");
    const bytes = readFileSync(victim);
    bytes[bytes.length - 1] = bytes[bytes.length - 1] === 0x0a ? 0x20 : 0x0a;
    writeFileSync(victim, bytes);
    assert.equal(loadKeys(tmp).stdout.trim(), "PinnedTreeChanged");
    // a key file with no Ed25519 entry (nothing screened by @noble/curves) is refused at load too: loading checks first
    assert.equal(loadKeys(tmp, mlOnly).stdout.trim(), "PinnedTreeChanged");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("the package exposes no test-only hooks (every export of every src module, and the exports map)", async () => {
  const files = readdirSync(join(ROOT, "src"), { recursive: true }).map(String).filter((f) => f.endsWith(".ts"));
  const hooks: string[] = [];
  for (const f of files) {
    const mod = await import(pathToFileURL(join(ROOT, "src", f)).href);
    for (const name of Object.keys(mod)) if (/^_|test|mock|override|force|seam/i.test(name)) hooks.push(`${f}:${name}`);
  }
  assert.deepEqual(hooks, []);
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  // the package exports the compiled src/index.ts only (test/package-layout.test.ts builds and imports it)
  assert.deepEqual(pkg.exports, { ".": { types: "./dist/src/index.d.ts", default: "./dist/src/index.js" } });
  const index = await import(pathToFileURL(join(ROOT, "src", "index.ts")).href);
  assert.ok(["Client", "Gate", "KeyRegistry", "Store", "McpProxy", "verifyRecord", "actHash"].every((n) => n in index));
});

test("ed25519KeyAcceptable equals requisition-aws keys.ed25519_key_acceptable (prime-order rule) on 133 encodings", () => {
  const v = load("python/ed25519.json");
  assert.equal(v.key_acceptable.length, 133);
  for (const k of v.key_acceptable) assert.equal(ed25519KeyAcceptable(hex(k.public_key_hex)), k.python, k.public_key_hex);
  assert.ok(v.key_acceptable.some((k: any) => k.python) && v.key_acceptable.some((k: any) => !k.python));
});
