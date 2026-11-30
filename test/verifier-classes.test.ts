// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The offline verifier's shared rules, one block per defect class of the conformance corpus (test/conformance.test.ts
// runs the corpus's rows; this file pins the same rules on records built here, with the forms GENERATED where a form can
// be generated): every failure carries its code; a non-canonical base64 spelling has no bytes (C7); the reading rule on
// every input and on the signed bytes (C8); what is displayed beside the envelope is what was signed, on every key path (C5);
// the post-quantum expectation comes from the pinned key file alone (C4).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { JsonRefusal, parseBounded } from "../src/json.ts";
import { KeyFileError, KeyRegistry, b64strict } from "../src/keys.ts";
import { Gate, signedOf } from "../src/gate.ts";
import { verifyRecord } from "../src/verify.ts";
import * as copy from "./support/canonical-copy.ts";
import { ACT_TYPE, argumentsObject, refundArgs } from "./support/clock.ts";

const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const ed = generateKeyPairSync("ed25519");
const edRaw = Buffer.from(ed.publicKey.export({ format: "jwk" }).x!, "base64url");
const ml = ml_dsa87.keygen(new Uint8Array(32).fill(9));
const ED_ID = "lab_ed25519", ML_ID = "lab_mldsa87";

type Entry = Record<string, unknown>;
function entry(keyId: string, algorithm: string, raw: Uint8Array, extra: Entry = {}): Entry {
  return { key_id: keyId, algorithm, public_key: Buffer.from(raw).toString("base64"), public_key_fingerprint: sha256(Buffer.from(raw)), status: "active",
    valid_from: "2026-01-01T00:00:00Z", valid_to: null, signer: "dev", ...extra };
}
const keyFile = (entries: unknown[]) => Buffer.from(JSON.stringify({ entries }));
const edOnly = () => KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw)]), { acceptSigners: null });
const both = () => KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw), entry(ML_ID, "mldsa87", ml.publicKey)]), { acceptSigners: null });

const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());
const decisionMd = (): Record<string, unknown> => ({ verdict: "allow", principal: "p", act_type: ACT_TYPE, act_hash: copy.actHash(ACT_TYPE, args),
  act_hash_alg: copy.ACT_HASH_ALG, display_projection_digest: copy.displayDigest(args), statement_id: "5".repeat(64), nonce: "n",
  not_after: "2026-11-09T12:02:00Z", exec_not_after: "2026-11-09T12:01:00Z" });

/** The signed text of a decision record (canonical bytes), with `md` as its metadata. */
function payloadOf(md: Record<string, unknown>, top: Record<string, unknown> = {}): string {
  return copy.encode({ chain_scope: "account:test", sequence: 1, receipt_type: "requisition.lab.decision.v0", subject_type: "t", subject_id: "s",
    status: "recorded", payload_hash: null, previous_hash: null, occurred_at: "2026-11-09T12:00:00Z", metadata: md, schema_version: 1, ...top }).toString();
}

/** An envelope over `payload` (any text, canonical or not), signed by the Ed25519 key or, with pq, the ML-DSA-87 key. */
function sign(payload: string, o: { pq?: boolean } = {}) {
  const bytes = Buffer.from(payload, "utf8");
  const sig = o.pq ? Buffer.from(ml_dsa87.sign(bytes, ml.secretKey)) : edSign(null, bytes, ed.privateKey);
  return { signature: sig.toString("base64"), key_id: o.pq ? ML_ID : ED_ID, signed_payload: payload, receipt_hash: sha256(bytes) };
}

/** A co-signed record: the record's Ed25519 signature and the ML-DSA-87 co-signature over the same bytes. */
function cosigned() {
  const md = { ...decisionMd(), cosign: { algorithm: "mldsa87", status: "signed", key_id: ML_ID } };
  const record = sign(payloadOf(md));
  const cosignature = { ...sign(record.signed_payload, { pq: true }) };
  return { record, cosignature };
}

/** Every other spelling of `text` (padded base64): the last character before the padding with its unused bits set. */
function nonCanonical(text: string): string[] {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const pad = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
  if (pad === 0) return [];
  const at = text.length - pad - 1;
  const unused = pad === 2 ? 4 : 2;
  const value = alphabet.indexOf(text[at]!);
  const out: string[] = [];
  for (let low = 1; low < 1 << unused; low++) out.push(text.slice(0, at) + alphabet[(value & ~((1 << unused) - 1)) | low] + text.slice(at + 1));
  return out;
}

const run = (input: { record: any; cosignature?: any }, o: Record<string, unknown> = {}) =>
  verifyRecord(input, { keys: both(), allowClassicalOnly: true, expect: { actType: ACT_TYPE, args }, ...o } as any);

// --- codes: every failure carries one, in the order of `failures` ----------------------------------------------------------

test("codes: a result carries one code per failure, in order; a pass carries none", () => {
  const ok = run({ record: sign(payloadOf(decisionMd())) });
  assert.equal(ok.ok, true, ok.failures.join("; "));
  assert.deepEqual((ok as any).codes, []);
  const good = sign(payloadOf(decisionMd()));
  const cases: [string, { record: any; cosignature?: any }, Record<string, unknown>, string[]][] = [
    ["not an envelope", { record: { signature: "x" } }, {}, ["record_malformed"]],
    ["receipt_hash of other bytes", { record: { ...good, receipt_hash: "0".repeat(64) } }, {}, ["receipt_hash_mismatch"]],
    ["a key the file does not hold", { record: { ...good, key_id: "nobody" } }, {}, ["registry_missing_key"]],
    ["another act", { record: good }, { expect: { actType: ACT_TYPE, args: { ...args, amount_minor: 1 } } }, ["act_hash_mismatch"]],
    ["no co-signature under requirePq", { record: good }, { requirePq: true }, ["pq_missing"]],
  ];
  const flipped = Buffer.from(good.signature, "base64");
  flipped[5] ^= 1;
  cases.push(["one flipped bit", { record: { ...good, signature: flipped.toString("base64") } }, {}, ["signature_invalid"]]);
  for (const [name, input, o, codes] of cases) {
    const res: any = run(input, o);
    assert.equal(res.ok, false, name);
    assert.deepEqual(res.codes, codes, `${name}: ${res.failures.join("; ")}`);
    assert.equal(res.codes.length, res.failures.length, name);
  }
});

// --- C7: one spelling of a signature, a co-signature and a key ----------------------------------------------------------

test("C7: every non-canonical spelling of the record's Ed25519 signature is signature_malformed (generated: all 15)", () => {
  const good = sign(payloadOf(decisionMd()));
  const spellings = nonCanonical(good.signature);
  assert.equal(spellings.length, 15);
  for (const s of spellings) {
    assert.equal(b64strict(s), null, s);
    const res: any = run({ record: { ...good, signature: s } });
    assert.deepEqual(res.codes, ["signature_malformed"], s);
    assert.equal(both().check({ ...good, signature: s }), "signature_malformed", s);
  }
});

test("C7: a signature that is not base64 of the algorithm's length is signature_malformed (Ed25519 and ML-DSA-87)", () => {
  const good = sign(payloadOf(decisionMd()));
  const raw = Buffer.from(good.signature, "base64");
  for (const s of ["!!!", "", raw.subarray(0, 63).toString("base64"), Buffer.concat([raw, Buffer.from([0])]).toString("base64"), good.signature + "\n"]) {
    assert.equal(both().check({ ...good, signature: s }), "signature_malformed", JSON.stringify(s));
  }
  const pq = sign(payloadOf(decisionMd()), { pq: true });
  const pqRaw = Buffer.from(pq.signature, "base64");
  assert.equal(both().check(pq), null);
  assert.equal(both().check({ ...pq, signature: pqRaw.subarray(1).toString("base64") }), "signature_malformed");
  for (const s of nonCanonical(pq.signature)) assert.equal(both().check({ ...pq, signature: s }), "signature_malformed", s);
});

test("C7: the KEY ENTRY FORM: a public_key in a non-canonical spelling, or a fingerprint absent or not its lower-case SHA-256, is key_fingerprint_mismatch", () => {
  const good = sign(payloadOf(decisionMd()));
  const canonical = Buffer.from(edRaw).toString("base64");
  const spellings = nonCanonical(canonical);
  assert.equal(spellings.length, 3);
  const forms: Entry[] = spellings.map((s) => ({ public_key: s }));
  forms.push({ public_key_fingerprint: undefined }, { public_key_fingerprint: null }, { public_key_fingerprint: sha256(edRaw).toUpperCase() },
    { public_key_fingerprint: "0".repeat(64) }, { public_key: canonical + "\n" }, { public_key: 7 });
  for (const form of forms) {
    const e = entry(ED_ID, "ed25519", edRaw, form);
    if (form.public_key_fingerprint === undefined && "public_key_fingerprint" in form) delete e.public_key_fingerprint;
    const keys = KeyRegistry.fromBytes(keyFile([e, entry(ML_ID, "mldsa87", ml.publicKey)]), { acceptSigners: null });
    assert.equal(keys.check(good), "key_fingerprint_mismatch", JSON.stringify(form));
    const res: any = verifyRecord({ record: good }, { keys, allowClassicalOnly: true });
    assert.deepEqual(res.codes, ["key_fingerprint_mismatch"], JSON.stringify(form));
    assert.equal(res.signature, "invalid", "a key the file names, of the wrong form: not an unknown key");
  }
  // the other forms an entry is held refused for, with their reasons; and a key id named twice, one entry refused, is an error
  const short = KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw.subarray(0, 31))]), { acceptSigners: null });
  assert.equal(short.check(good), "key_public_key_malformed");
  const identity = Buffer.alloc(32);
  identity[0] = 1; // the identity point: canonical, small order
  assert.equal(KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", identity)]), { acceptSigners: null }).check(good), "key_not_prime_order");
  assert.throws(() => KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw, { public_key_fingerprint: "0".repeat(64) }), entry(ED_ID, "ed25519", edRaw)]), { acceptSigners: null }),
    /names "lab_ed25519" twice/);
});

test("C7: a co-signature in a non-canonical spelling is cosignature_malformed (generated: all 15); one over other bytes is cosignature_invalid", () => {
  const { record, cosignature } = cosigned();
  assert.equal(run({ record, cosignature }, { requirePq: true, allowClassicalOnly: false }).ok, true);
  const spellings = nonCanonical(cosignature.signature);
  assert.equal(spellings.length, 15);
  for (const s of spellings) {
    const res: any = run({ record, cosignature: { ...cosignature, signature: s } }, { requirePq: true, allowClassicalOnly: false });
    assert.equal(res.codes[0], "cosignature_malformed", s);
  }
  const bad = Buffer.from(cosignature.signature, "base64");
  bad[10] ^= 1;
  assert.equal((run({ record, cosignature: { ...cosignature, signature: bad.toString("base64") } }) as any).codes[0], "cosignature_invalid");
  // not a four-field envelope beside a record that says it is co-signed: no co-signature, so stripped (the change of
  // 2026-11-29, round 2; it was cosignature_malformed)
  assert.equal((run({ record, cosignature: { signature: "x" } }) as any).codes[0], "cosignature_stripped", "not a four-field envelope");
  assert.equal((run({ record, cosignature: { ...cosignature, receipt_hash: "0".repeat(64) } }) as any).codes[0], "cosignature_invalid");
  assert.equal((run({ record }) as any).codes[0], "cosignature_stripped");
});

// --- C8: the reading rule (parseBounded) on every input and on the signed bytes ------------------------------------------

const hex4 = (n: number) => n.toString(16).padStart(4, "0");

test("C8: parseBounded refuses every lone surrogate, written as an escape (generated: all 2,048) or as a character, in a string or a name", () => {
  for (let u = 0xd800; u <= 0xdfff; u++) {
    for (const text of [`"\\u${hex4(u)}"`, `{"\\u${hex4(u)}":1}`, `["a\\u${hex4(u)}b"]`]) {
      assert.throws(() => parseBounded(text), (e: any) => e instanceof JsonRefusal && e.code === "unpaired_surrogate", text);
    }
  }
  for (const text of ['"\\udc00\\ud800"', '"\\ud800\\ud800"', '"\\ud83d"', '"\\ud83dx\\ude00"', '"' + "\ud800" + '"', '{"' + "\udfff" + '":0}']) {
    assert.throws(() => parseBounded(text), (e: any) => e instanceof JsonRefusal && e.code === "unpaired_surrogate", JSON.stringify(text));
  }
  // a pair, escaped, raw or mixed, is one character and is read; every high and every low surrogate in a pair
  for (let u = 0xd800; u <= 0xdbff; u++) assert.equal(parseBounded(`"\\u${hex4(u)}\\udc00"`), String.fromCharCode(u, 0xdc00));
  for (let u = 0xdc00; u <= 0xdfff; u++) assert.equal(parseBounded(`"\\ud800\\u${hex4(u)}"`), String.fromCharCode(0xd800, u));
  assert.equal(parseBounded('"' + "😀" + '"'), "\u{1f600}");
  assert.deepEqual(Object.keys(parseBounded('{"\\ud83d\\ude00":1}') as object), ["\u{1f600}"]);
  // the walk holds no recursion and no spread: a long flat array, and one ending in a lone surrogate, are answered
  assert.equal((parseBounded("[" + "0,".repeat(400_000) + "0]") as unknown[]).length, 400_001);
  assert.throws(() => parseBounded("[" + "0,".repeat(400_000) + '"\\ud800"]'), /unpaired surrogate/);
});

test("C8: the package exports the verifiers' reader, so a caller reads a record file as every verifier does", async () => {
  const index = await import("../src/index.ts");
  assert.equal(index.parseBounded, parseBounded);
});

test("C8: parseBounded refuses a negative zero written with an exponent and no fraction, and reads every other zero (generated)", () => {
  for (const sign of ["", "-"]) for (const fraction of ["", ".0", ".00"]) for (const e of ["", "e", "E"]) for (const esign of ["", "+", "-"]) for (const digits of ["0", "5", "400"]) {
    if (e === "" && (esign !== "" || digits !== "0")) continue;
    const lexeme = `${sign}0${fraction}${e ? e + esign + digits : ""}`;
    const refused = sign === "-" && fraction === "" && e !== "";
    for (const text of [lexeme, `[${lexeme}]`, `{"a":${lexeme}}`]) {
      if (refused) assert.throws(() => parseBounded(text), (x: any) => x instanceof JsonRefusal && x.code === "negative_zero_exponent", text);
      else assert.doesNotThrow(() => parseBounded(text), text);
    }
  }
});

test("C8: a signed_payload that holds a lone surrogate has no bytes: signed_payload_unreadable, never hashed or verified as U+FFFD", () => {
  // the signer signs the bytes of U+FFFD; the text handed over holds the lone surrogate those bytes would be read back from
  const md = { ...decisionMd(), account_note: "acct-�" };
  const real = sign(payloadOf(md));
  const lone = { ...real, signed_payload: real.signed_payload.replace("�", "\ud800") };
  assert.equal(Buffer.from(lone.signed_payload, "utf8").equals(Buffer.from(real.signed_payload, "utf8")), true, "the same bytes once encoded");
  const res: any = run({ record: lone });
  assert.equal(res.ok, false);
  assert.equal(res.codes[0], "signed_payload_unreadable");
  assert.equal(both().check(lone), "signed_payload_unreadable");
  // no bytes, so no hash is compared: a receipt_hash of other bytes adds no receipt_hash_mismatch
  assert.deepEqual((run({ record: { ...lone, receipt_hash: "0".repeat(64) } }) as any).codes.filter((c: string) => c === "receipt_hash_mismatch"), []);
  assert.equal((run({ record: { ...lone, receipt_hash: "0".repeat(64) } }) as any).codes[0], "signed_payload_unreadable");
  assert.throws(() => signedOf(lone), /unpaired surrogate/);
  assert.equal(run({ record: real }).ok, true, "the same record with the character it was signed over passes");
});

test("C8: signed bytes the reading rule refuses are signed_payload_unreadable on the Ed25519 and the ML-DSA-87 path", () => {
  const forms: [string, string][] = [["lone high surrogate", '"\\ud800"'], ["lone low surrogate", '"\\udfff"'], ["-0e5", "-0e5"], ["-0E5", "-0E5"],
    ["-0e+0", "-0e+0"], ["NaN", "NaN"], ["duplicate", '1,"account_note":2']];
  for (const [name, value] of forms) {
    const text = payloadOf({ ...decisionMd(), account_note: "PLACE" }).replace('"PLACE"', value);
    for (const pq of [false, true]) {
      const res: any = run({ record: sign(text, { pq }) });
      assert.equal(res.ok, false, `${name} ${pq ? "ML-DSA-87" : "Ed25519"}`);
      assert.equal(res.codes[0], "signed_payload_unreadable", `${name} ${pq ? "ML-DSA-87" : "Ed25519"}: ${res.failures.join("; ")}`);
    }
  }
});

// --- C5: DISPLAY-EVERY-PATH: a displayed member is compared with the signed member of its name, by type and value ---------

/** The record as a reader holds it after parseBounded: the envelope's text with `displayed` members added (raw JSON text). */
function displayed(envelope: Record<string, string>, members: Record<string, string>): any {
  const parts = Object.entries(envelope).map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`);
  for (const [k, raw] of Object.entries(members)) parts.push(`${JSON.stringify(k)}:${raw}`);
  return parseBounded(`{${parts.join(",")}}`);
}

test("C5: every signed top-level member displayed with another value is displayed_field_mismatch, on both key paths (generated)", () => {
  for (const pq of [false, true]) {
    const record = sign(payloadOf(decisionMd()), { pq });
    const signed = JSON.parse(record.signed_payload);
    assert.equal(run({ record: displayed(record, Object.fromEntries(Object.keys(signed).map((k) => [k, JSON.stringify(signed[k])]))) }).ok, true,
      "every signed member displayed with its own value passes");
    for (const name of Object.keys(signed)) {
      const other = typeof signed[name] === "string" ? '"other"' : signed[name] === null ? '"null"' : typeof signed[name] === "number" ? String(signed[name] + 1) : "{}";
      const res: any = run({ record: displayed(record, { [name]: other }) });
      assert.equal(res.ok, false, `${name} ${pq}`);
      assert.deepEqual(res.codes, ["displayed_field_mismatch"], `${name} ${pq ? "ML-DSA-87" : "Ed25519"}: ${res.failures.join("; ")}`);
    }
  }
});

test("C5: equality is by type and value, as the receipt verifiers compare (an integer is no float, true is no 1, -0.0 is no 0.0, member order is no difference)", () => {
  // the signed text carries a float and a nested object; the displayed forms are read by parseBounded, as a file is
  const text = payloadOf({ ...decisionMd(), account_note: "PLACE" }).replace('"payload_hash":null', '"payload_hash":{"b":[1,2.5],"a":0.0}');
  const record = sign(text);
  const cases: [string, boolean][] = [
    ['{"a":0.0,"b":[1,2.5]}', true], ['{"b":[1,2.50],"a":0.00}', true], ['{"b":[1,2.5],"a":0e0}', true],
    ['{"b":[1,2.5],"a":-0.0}', false], ['{"b":[1,2.5],"a":0}', false], ['{"b":[1.0,2.5],"a":0.0}', false], ['{"b":[2.5,1],"a":0.0}', false],
    ['{"b":[1,2.5]}', false], ['{"b":[1],"a":0.0}', false], ['{"b":[1,2.5,3],"a":0.0}', false], ['{"b":[1,2.5],"a":0.0,"c":null}', false], ['{"b":[true,2.5],"a":0.0}', false], ["null", false], ['"x"', false],
  ];
  for (const [raw, same] of cases) {
    const res: any = run({ record: displayed(record, { payload_hash: raw }) });
    assert.equal(res.ok, same, `${raw}: ${res.failures.join("; ")}`);
    if (!same) assert.deepEqual(res.codes, ["displayed_field_mismatch"], raw);
  }
  // sequence 1 (an integer) displayed as 1.0 or true
  const plain = sign(payloadOf(decisionMd()));
  for (const raw of ["1.0", "true", '"1"']) assert.deepEqual((run({ record: displayed(plain, { sequence: raw }) }) as any).codes, ["displayed_field_mismatch"], raw);
  assert.equal(run({ record: displayed(plain, { sequence: "1" }) }).ok, true);
});

test("C5: a displayed member the signed bytes do not carry is ignored, and public_key is never compared", () => {
  const record = sign(payloadOf(decisionMd()));
  for (const members of [{ replayed: "true" }, { verdict: '"deny"' }, { public_key: '"AAAA"' }, { cosignature: "{}" }] as Record<string, string>[]) {
    const res = run({ record: displayed(record, members) });
    assert.equal(res.ok, true, `${JSON.stringify(members)}: ${res.failures.join("; ")}`);
  }
  const withKey = sign(payloadOf(decisionMd(), { public_key: "signed-key" }));
  assert.equal(run({ record: displayed(withKey, { public_key: '"displayed-key"' }) }).ok, true, "public_key is ignored even when signed");
});

test("C5: the gate's signedOf applies the same rule to a record of a /v1 answer", () => {
  const record = sign(payloadOf(decisionMd()));
  assert.doesNotThrow(() => signedOf(displayed(record, { replayed: "false", sequence: "1" })));
  assert.throws(() => signedOf(displayed(record, { metadata: '{"verdict":"deny"}' })), /displays metadata/);
});

// --- C4: PQ-EXPECT: the expectation comes from the pinned key file and the flags, nothing else -------------------------------

test("C4: the KEY FILE FORM: an object entry whose algorithm is not exactly ed25519 or mldsa87 makes the file unread (key_algorithm_unknown), naming it; other elements set no expectation, and refuse the file (key_file_malformed)", () => {
  for (const algorithm of ["ML-DSA-87", "mldsa-87", "MLDSA87", "ml-dsa-87", "Ed25519", "ED25519", "ed25519 ", " mldsa87", "rsa", "", "mldsa44", 87, null, true, ["mldsa87"], { a: 1 }, undefined]) {
    const odd: Entry = { ...entry("odd_key", "mldsa87", ml.publicKey), algorithm };
    if (algorithm === undefined) delete odd.algorithm;
    let thrown: any = null;
    try {
      KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw), odd]), { acceptSigners: null });
    } catch (error) {
      thrown = error;
    }
    assert.ok(thrown instanceof KeyFileError, JSON.stringify(algorithm));
    assert.equal(thrown.code, "key_algorithm_unknown", JSON.stringify(algorithm));
    assert.match(thrown.message, /entry 1 \("odd_key"\)/, JSON.stringify(algorithm));
  }
  for (const element of [null, 1, "mldsa87", [], ["mldsa87"]]) {
    const keys = KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw), element]), { acceptSigners: null });
    assert.equal(keys.pqExpected(), false, JSON.stringify(element));
    // THE KEY FILE IS ONE TRUST ROOT: an element that is not an object is never dropped in silence
    assert.equal(keys.check(sign(payloadOf(decisionMd()))), "key_file_malformed", JSON.stringify(element));
  }
  // the other refusals at load carry their codes
  const code = (bytes: Buffer) => { try { KeyRegistry.fromBytes(bytes, { acceptSigners: null }); } catch (e: any) { return e.code; } return null; };
  assert.equal(code(Buffer.from("{")), "key_file_unreadable");
  assert.equal(code(Buffer.from("{}")), "key_file_unreadable");
  assert.equal(code(keyFile([entry(ED_ID, "ed25519", edRaw), entry(ED_ID, "ed25519", edRaw)])), "registry_duplicate_key");
});

test("C4: an ML-DSA-87 entry expects post-quantum whatever its signer, standing, window or form (generated); a file with none does not", () => {
  let n = 0;
  for (const signer of ["dev", "kms", undefined]) for (const status of ["active", "retired", "revoked", "compromised", "unknown"])
    for (const window of [{}, { valid_from: "2030-01-01T00:00:00Z" }, { valid_from: "soon" }, { valid_to: "2026-02-01T00:00:00Z" }])
      for (const form of [{}, { public_key_fingerprint: "0".repeat(64) }, { public_key: "AAAA" }, { key_id: 7 }]) {
        const m: Entry = { ...entry(ML_ID, "mldsa87", ml.publicKey), signer, status, ...window, ...form };
        if (signer === undefined) delete m.signer;
        const keys = KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw), m]), { acceptSigners: null });
        assert.equal(keys.pqExpected(), true, JSON.stringify(m));
        const record = sign(payloadOf(decisionMd()));
        const res: any = verifyRecord({ record }, { keys, expect: { actType: ACT_TYPE, args } });
        // an ML-DSA-87 entry that fails its own form (its window, its fingerprint, its key, its key_id) also refuses the
        // key file as a whole (THE KEY FILE IS ONE TRUST ROOT); the expectation holds whatever the form
        const malformed = (window as Record<string, unknown>).valid_from === "soon" || Object.keys(form).length > 0;
        assert.deepEqual(res.codes, malformed ? ["key_file_malformed", "pq_missing"] : ["pq_missing"], `${JSON.stringify(m)}: ${res.failures.join("; ")}`);
        const classical: any = verifyRecord({ record }, { keys, allowClassicalOnly: true, expect: { actType: ACT_TYPE, args } });
        assert.deepEqual(classical.codes, malformed ? ["key_file_malformed"] : [], JSON.stringify(m));
        n++;
      }
  assert.equal(n, 240);
  assert.equal(edOnly().pqExpected(), false);
  assert.equal(run({ record: sign(payloadOf(decisionMd())) }, { keys: edOnly(), allowClassicalOnly: false }).ok, true);
});

test("C4: requirePq wins over allowClassicalOnly; a met expectation is the record's own ML-DSA-87 signature or a valid co-signature", () => {
  const record = sign(payloadOf(decisionMd()));
  for (const keys of [edOnly(), both()]) {
    assert.deepEqual((verifyRecord({ record }, { keys, requirePq: true, allowClassicalOnly: true }) as any).codes, ["pq_missing"]);
  }
  assert.equal(verifyRecord({ record: sign(payloadOf(decisionMd()), { pq: true }) }, { keys: both(), requirePq: true }).ok, true);
  const { record: r2, cosignature } = cosigned();
  assert.equal(verifyRecord({ record: r2, cosignature }, { keys: both(), requirePq: true }).ok, true);
});

test("C4: a co-signature that is not valid, or stripped, leaves the expectation unmet: its own code, then pq_missing", () => {
  const { record, cosignature } = cosigned();
  const bad = Buffer.from(cosignature.signature, "base64");
  bad[3] ^= 1;
  const keys = both();
  assert.deepEqual((verifyRecord({ record, cosignature: { ...cosignature, signature: bad.toString("base64") } }, { keys }) as any).codes, ["cosignature_invalid", "pq_missing"]);
  assert.deepEqual((verifyRecord({ record, cosignature: { ...cosignature, signature: "!" } }, { keys }) as any).codes, ["cosignature_malformed", "pq_missing"]);
  assert.deepEqual((verifyRecord({ record }, { keys }) as any).codes, ["cosignature_stripped", "pq_missing"]);
  assert.deepEqual((verifyRecord({ record }, { keys, allowClassicalOnly: true }) as any).codes, ["cosignature_stripped"], "stripped is refused whatever the expectation");
  // the co-signature's key entry must pass the KEY ENTRY FORM (and, failing it, refuses the key file as a whole: THE KEY
  // FILE IS ONE TRUST ROOT) and the key rule
  const badEntry = KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw), entry(ML_ID, "mldsa87", ml.publicKey, { public_key_fingerprint: "0".repeat(64) })]), { acceptSigners: null });
  assert.deepEqual((verifyRecord({ record, cosignature }, { keys: badEntry }) as any).codes, ["key_file_malformed", "cosignature_invalid", "pq_missing"]);
  const revoked = KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw), entry(ML_ID, "mldsa87", ml.publicKey, { status: "revoked" })]), { acceptSigners: null });
  assert.deepEqual((verifyRecord({ record, cosignature }, { keys: revoked }) as any).codes, ["cosignature_invalid", "pq_missing"]);
});

test("C4: the gate expects post-quantum by the same rule: any ML-DSA-87 entry of the pinned file, unless allowClassicalOnly", () => {
  const otherSigner = KeyRegistry.fromBytes(keyFile([entry(ED_ID, "ed25519", edRaw), entry(ML_ID, "mldsa87", ml.publicKey, { signer: "kms", valid_from: "2030-01-01T00:00:00Z" })]), { acceptSigners: null });
  const record = sign(payloadOf(decisionMd()));
  const md = JSON.parse(record.signed_payload).metadata;
  const gate = new Gate({} as any, {} as any, { approvalBaseUrl: "http://x", keys: otherSigner });
  assert.throws(() => (gate as any).cosigned({}, record, md), /post-quantum required by the pinned key file/);
  const lax = new Gate({} as any, {} as any, { approvalBaseUrl: "http://x", keys: otherSigner, allowClassicalOnly: true } as any);
  assert.equal((lax as any).cosigned({}, record, md), false);
  const plain = new Gate({} as any, {} as any, { approvalBaseUrl: "http://x", keys: edOnly() });
  assert.equal((plain as any).cosigned({}, record, md), false);
});

// --- C14: the expected act is an argument, judged before any record --------------------------------------------------------

test("C14: an expected act that cannot be derived (an empty act type, arguments that are not an object) throws before anything is checked", () => {
  const unreadable = sign(payloadOf(decisionMd()).replace('"n"', "-0e5"));
  for (const record of [sign(payloadOf(decisionMd())), unreadable, { signature: "not an envelope" }]) {
    assert.throws(() => verifyRecord({ record: record as any }, { keys: both(), allowClassicalOnly: true, expect: { actType: "", args } }), /act_type_not_a_string/);
    assert.throws(() => verifyRecord({ record: record as any }, { keys: both(), allowClassicalOnly: true, expect: { actType: ACT_TYPE, args: [] } }), /not_an_object/);
  }
});
