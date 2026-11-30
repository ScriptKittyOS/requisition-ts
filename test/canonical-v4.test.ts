// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// canonical_payload.v4: src/canonical.ts encodeV4 / canonicalizeV4, and src/verify.ts recomputing the act
// hash under the one label it derives (ACT_HASH_ALG, v3); a record naming any other label is refused.
//
// The differential: every row of the shared vector file (test/vectors/canonical_v4, a byte copy of requisition's
// canonical version 4 fixture folder, both files pinned by SHA-256) gives exactly the row's canonical bytes, or a
// refusal with the row's reason. With CANONICAL_V4_RESULTS_DIR set the answers are written to
// <dir>/typescript.jsonl for requisition's four-way comparison tool.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as c from "../src/canonical.ts";
import { parseBounded, parseStrict, JsonRefusal, NumberLexeme } from "../src/json.ts";
import { KeyRegistry } from "../src/keys.ts";
import { verifyRecord } from "../src/verify.ts";
import { VECTORS } from "./support/vectors.ts";
import { throwsCode } from "./support/assert-code.ts";

const FIXTURES = process.env.CANONICAL_V4_FIXTURES || join(VECTORS, "canonical_v4");
const PINS: Record<string, string> = {
  "vectors.jsonl": "994c7ead2259b0fbbe5201b29f189e84d25c16bc6f12cc3c3a5a5d5cd4643f98",
  "negative/cases.jsonl": "ef5a499a9ed1e8fe336eee104e49457f9e157c4b760a8f46e1d2948c0964d669",
};
const REASONS = ["duplicate_key", "float_refused", "integer_out_of_range", "invalid_utf8", "lone_surrogate", "malformed_json", "negative_zero", "too_deep"];
const V3 = "sha384+canonical_payload.v3", V4 = "sha384+canonical_payload.v4";
const MAX = 2 ** 53 - 1;
const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const sha384 = (b: Buffer) => createHash("sha384").update(b).digest("hex");
const cp = (n: number) => String.fromCodePoint(n);
const BS = String.fromCharCode(0x5c); // one backslash

type Row = { id: string; input_b64: string; expect: "bytes" | "refuse"; canonical_b64?: string; reason?: string; base?: string; edit?: { offset: number; delete: number; insert_b64: string } };
const read = (name: string): Row[] => readFileSync(join(FIXTURES, name), "utf8").split("\n").filter((l) => l !== "").map((l) => JSON.parse(l));
const rows = (): Row[] => Object.keys(PINS).flatMap(read);
const expected = (r: Row) => (r.expect === "bytes" ? { id: r.id, result: "bytes", canonical_b64: r.canonical_b64 } : { id: r.id, result: "refuse", reason: r.reason });
function answer(r: Row) {
  try {
    return { id: r.id, result: "bytes", canonical_b64: c.canonicalizeV4(Buffer.from(r.input_b64, "base64")).toString("base64") };
  } catch (e) {
    if (!(e instanceof c.CanonicalRefusal)) throw e;
    return { id: r.id, result: "refuse", reason: e.code };
  }
}
const refuses = (fn: () => unknown, code: string, label = "") => throwsCode(fn, c.CanonicalRefusal, code, label);

// --- the differential ---------------------------------------------------------------------------------

test("the vector file and the negative set are the pinned bytes", () => {
  for (const [name, pin] of Object.entries(PINS)) assert.equal(sha256(readFileSync(join(FIXTURES, name))), pin, name);
  const all = rows();
  assert.equal(all.length, 376);
  assert.equal(new Set(all.map((r) => r.id)).size, 376);
  assert.deepEqual([...new Set(all.filter((r) => r.expect === "refuse").map((r) => r.reason))].sort(), REASONS);
});

test("canonicalizeV4 gives every row exactly its canonical bytes, or the refusal and its reason", () => {
  const all = rows();
  const answers = all.map(answer);
  const dir = process.env.CANONICAL_V4_RESULTS_DIR;
  if (dir) {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "typescript.jsonl"), answers.map((a) => JSON.stringify(a) + "\n").join(""));
  }
  const wrong = all.map((r, i) => [answers[i], expected(r)]).filter(([got, want]) => JSON.stringify(got) !== JSON.stringify(want));
  assert.deepEqual(wrong.slice(0, 5), []);
  assert.equal(answers.length, 376);
});

test("the recorded bytes of every accepted row are what the RFC 8785 reference method gives (JSON.parse, sorted names, JSON.stringify)", () => {
  // independent of src/: ECMAScript's own serialiser is the one RFC 8785 is defined by
  const jcs = (v: unknown): string =>
    Array.isArray(v) ? "[" + v.map(jcs).join(",") + "]"
    : v !== null && typeof v === "object" ? "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + jcs((v as any)[k])).join(",") + "}"
    : JSON.stringify(v);
  let n = 0;
  for (const r of read("vectors.jsonl")) {
    if (r.expect !== "bytes") continue;
    // JSON.parse defines a "__proto__" member as an own property, so Object.keys lists it like any other name
    assert.equal(jcs(JSON.parse(Buffer.from(r.input_b64, "base64").toString("utf8"))), Buffer.from(r.canonical_b64!, "base64").toString("utf8"), r.id);
    n++;
  }
  assert.equal(n, 132);
});

test("every negative case is one contiguous edit of an accepted row, refused for its declared reason", () => {
  const accepted = new Map(read("vectors.jsonl").filter((r) => r.expect === "bytes").map((r) => [r.id, r]));
  const cases = read("negative/cases.jsonl");
  assert.equal(cases.length, 34);
  for (const k of cases) {
    const base = Buffer.from(accepted.get(k.base!)!.input_b64, "base64");
    const mutated = Buffer.concat([base.subarray(0, k.edit!.offset), Buffer.from(k.edit!.insert_b64, "base64"), base.subarray(k.edit!.offset + k.edit!.delete)]);
    assert.deepEqual(mutated, Buffer.from(k.input_b64, "base64"), k.id);
    assert.notDeepEqual(mutated, base, k.id);
    refuses(() => c.canonicalizeV4(mutated), k.reason!, k.id);
  }
  assert.deepEqual([...new Set(cases.map((k) => k.reason))].sort(), REASONS);
});

// --- the rules, at the encoder (no reader in front) -----------------------------------------------------

test("the integer bound is the ENCODER's: 2^53-1 is written, 2^53 and beyond are integer_out_of_range", () => {
  assert.equal(c.encodeV4(MAX).toString(), "9007199254740991");
  assert.equal(c.encodeV4(-MAX).toString(), "-9007199254740991");
  for (const out of [2 ** 53, -(2 ** 53), 2 ** 63, 2 ** 64, 1e30, 2n ** 53n, -(2n ** 64n)]) {
    refuses(() => c.encodeV4(out), "integer_out_of_range", String(out));
    refuses(() => c.encodeV4({ a: [0, { amount_minor: out }] }), "integer_out_of_range", `nested ${out}`);
  }
  refuses(() => c.encodeV4(new NumberLexeme("9".repeat(5000))), "integer_out_of_range");
  refuses(() => c.encodeV4(1n), "unencodable", "a bigint is never written, in bound or not");
  // how such a value is carried under v4: as a string
  assert.equal(c.encodeV4({ amount: "18446744073709551616" }).toString(), '{"amount":"18446744073709551616"}');
});

test("v3 is untouched: encode still writes what it wrote, and the label this SDK sends is still v3", () => {
  assert.equal(c.ACT_HASH_ALG, V3);
  assert.deepEqual([...c.ACT_HASH_ALGS], [V3]);
  assert.equal((c as unknown as Record<string, unknown>).ACT_HASH_ALG_V4, undefined);
  assert.equal(c.encode({ k: cp(0x1f) }).toString(), `{"k":"${BS}u001F"}`);
  assert.equal(c.encodeV4({ k: cp(0x1f) }).toString(), `{"k":"${BS}u001f"}`);
  const differ = [...Array(0x20).keys()].filter((n) => !c.encode(cp(n)).equals(c.encodeV4(cp(n))));
  assert.deepEqual(differ, [0x0b, 0x0e, 0x0f, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f]);
});

test("zero, floats and literals", () => {
  assert.equal(c.encodeV4(0).toString(), "0");
  assert.equal(c.encodeV4(-0).toString(), "0", "the number -0 is integer zero");
  for (const f of [1.5, -2.5e-7, NaN, Infinity, -Infinity]) refuses(() => c.encodeV4(f), "float_refused", String(f));
  for (const text of ["1.0", "1e2", "-0.0", "4.50", "1e400", "0.1"]) refuses(() => c.canonicalizeV4(text), "float_refused", text);
  refuses(() => c.canonicalizeV4("[-0,0]"), "negative_zero", "the integer lexeme -0 (erratum 7920)");
  assert.equal(c.encodeV4([true, false, null]).toString(), "[true,false,null]");
});

test("strings are escaped as RFC 8785 3.2.2.2; names sort by UTF-16 code units; a lone surrogate is refused", () => {
  const short: Record<number, string> = { 0x08: "b", 0x09: "t", 0x0a: "n", 0x0c: "f", 0x0d: "r" };
  for (let n = 0; n < 0x20; n++) {
    const want = BS + (short[n] ?? "u" + n.toString(16).padStart(4, "0"));
    assert.equal(c.encodeV4(cp(n)).toString(), `"${want}"`, `U+${n.toString(16)}`);
  }
  assert.equal(c.encodeV4('"' + BS).toString(), `"${BS}"${BS}${BS}"`);
  for (const raw of ["/", cp(0x7f), cp(0x80), cp(0xe9), cp(0x2028), cp(0x1f600)]) assert.equal(c.encodeV4(raw).toString(), `"${raw}"`);
  assert.notDeepEqual(c.encodeV4(cp(0xe9)), c.encodeV4("e" + cp(0x301)), "no normalisation");
  assert.equal(c.encodeV4({ [cp(0xff61)]: 1, [cp(0x10000)]: 2 }).toString(), `{"${cp(0x10000)}":2,"${cp(0xff61)}":1}`);
  assert.equal(c.encodeV4({ b: 1, a: { d: 1, c: 2 }, "": 0, aa: 3 }).toString(), '{"":0,"a":{"c":2,"d":1},"aa":3,"b":1}');
  // JS-hostile names: integer-like names are not reordered, __proto__ is an ordinary member
  assert.equal(c.canonicalizeV4('{"10":1,"2":2,"__proto__":3}').toString(), '{"10":1,"2":2,"__proto__":3}');
  for (const lone of [String.fromCharCode(0xd800), String.fromCharCode(0xdc00), "a" + String.fromCharCode(0xd83d) + "z"]) {
    refuses(() => c.encodeV4(lone), "lone_surrogate");
    refuses(() => c.encodeV4({ [lone]: 1 }), "lone_surrogate");
  }
});

test("other values are refused; 64 containers are written and the 65th is too_deep", () => {
  for (const v of [undefined, () => 1, Symbol("s"), new Date(0), new Map(), new Uint8Array(1), Object.create({ a: 1 })]) refuses(() => c.encodeV4(v), "unencodable", String(v));
  let nested: unknown = [];
  for (let i = 0; i < 63; i++) nested = [nested];
  assert.equal(c.encodeV4(nested).toString(), "[".repeat(64) + "]".repeat(64));
  refuses(() => c.encodeV4([nested]), "too_deep");
  refuses(() => c.canonicalizeV4("[".repeat(65) + "]".repeat(65)), "too_deep");
});

test("the reader refuses what is not strict JSON, with the shared codes", () => {
  refuses(() => c.canonicalizeV4('{"a":1,"a":2}'), "duplicate_key");
  refuses(() => c.canonicalizeV4(`{"a":1,"${BS}u0061":2}`), "duplicate_key");
  for (const text of ["NaN", "Infinity", "-Infinity", "", "[1,]", "01", "'a'"]) refuses(() => c.canonicalizeV4(text), "malformed_json", text);
  refuses(() => c.canonicalizeV4(Buffer.from([0xef, 0xbb, 0xbf, 0x31])), "malformed_json", "a byte order mark");
  refuses(() => c.canonicalizeV4(Buffer.from([0x22, 0xff, 0x22])), "invalid_utf8");
  refuses(() => c.canonicalizeV4(`"${BS}ud800"`), "lone_surrogate");
  refuses(() => c.canonicalizeV4("9007199254740992"), "integer_out_of_range");
  refuses(() => c.canonicalizeV4("1".repeat(5000)), "integer_out_of_range");
});

test("the reader refuses the integer lexeme -0 as negative_zero (RFC 8785 erratum 7920), right after float_refused", () => {
  for (const text of ["-0", " -0 ", "[-0]", "[0,-0]", '{"a":-0}', '{"a":[{"b":{"c":[-0]}}]}', "[1,-1,-0,0]"]) refuses(() => c.canonicalizeV4(text), "negative_zero", text);
  refuses(() => c.canonicalizeV4(Buffer.from("-0")), "negative_zero", "the same from bytes");
  assert.equal(c.canonicalizeV4('{"-0":"-0","a":[0,-1]}').toString(), '{"-0":"-0","a":[0,-1]}', "a string -0 and -1 are not -0");
  for (const text of ["-0.0", "-0e0", "-0E+0", "-0.0e-0"]) refuses(() => c.canonicalizeV4(text), "float_refused", `${text}: not an integer lexeme`);
  refuses(() => c.canonicalizeV4("-00"), "malformed_json");
  // the order: ... lone_surrogate, float_refused, negative_zero, integer_out_of_range, whatever the positions
  for (const text of ["[-0,1.5]", "[1.5,-0]"]) refuses(() => c.canonicalizeV4(text), "float_refused", text);
  for (const text of ["[-0,9007199254740992]", "[9007199254740992,-0]", "[99999999999999999,-0]", "[-0," + "9".repeat(5000) + "]"]) refuses(() => c.canonicalizeV4(text), "negative_zero", text.slice(0, 40));
  refuses(() => c.canonicalizeV4(`[-0,"${BS}ud800"]`), "lone_surrogate");
  refuses(() => c.canonicalizeV4('{"a":-0,"a":1}'), "duplicate_key");
  refuses(() => c.canonicalizeV4('{"a":1,"a":-0}'), "duplicate_key");
  refuses(() => c.canonicalizeV4("[-0,]"), "malformed_json");
  refuses(() => c.canonicalizeV4("[".repeat(65) + "-0" + "]".repeat(65)), "too_deep");
  refuses(() => c.canonicalizeV4(Buffer.concat([Buffer.from('[-0,"'), Buffer.from([0xff]), Buffer.from('"]')])), "invalid_utf8");
});

test("only canonicalizeV4 asks about -0: parseStrict and parseBounded still read it as 0, and encodeV4 writes the number -0 as 0", () => {
  for (const read of [(t: string) => parseStrict(t), (t: string) => parseBounded(t)]) {
    assert.ok(Object.is(read("-0"), 0));
    assert.ok(Object.is((read('{"a":[-0]}') as any).a[0], 0));
  }
  assert.ok(Object.is(parseStrict("-0", { numberLexemes: "any" }), 0), "the option alone does not refuse");
  assert.equal(c.encodeV4(-0).toString(), "0", "the encoder is unchanged: the refusal is the reader's, from the lexeme");
});

test("parseStrict is unchanged by default: a number that is not a finite double is still malformed_json", () => {
  throwsCode(() => parseStrict("1e400"), JsonRefusal, "malformed_json");
  throwsCode(() => parseStrict("9".repeat(400)), JsonRefusal, "malformed_json");
  assert.ok(parseStrict("9".repeat(400), { numberLexemes: "any" }) instanceof NumberLexeme);
  assert.equal(parseStrict("12"), 12);
});

// --- one label is derived; any other is refused ------------------------------------------------------------------------

const ARGS = { amount_minor: 4200, currency: "USD", memo: "refund 7" };
const CONTROL = { memo: cp(0x1f) };

test("actHash derives under the v3 label only; the v4 label is refused like any unknown label", () => {
  const want = sha384(c.encodeV4({ ...ARGS, act_type: "payments.refund_send" }));
  assert.equal(c.actHash("payments.refund_send", ARGS), want, "no control character: v3 hashes the same bytes");
  assert.equal(c.actHash("payments.refund_send", ARGS, V3), want);
  const isUnknown = (e: unknown) => e instanceof c.CanonicalRefusal && e.code === "act_hash_alg_unknown";
  assert.throws(() => c.actHash("payments.refund_send", ARGS, V4), isUnknown);
  for (const unknown of ["sha384+canonical_payload.v5", "sha256+rfc8785-v1", ""]) refuses(() => c.actHash("payments.refund_send", ARGS, unknown), "act_hash_alg_unknown", unknown);
  assert.ok(c.encodeV4({ ...ARGS, act_type: "payments.refund_send" }).length > 0, "the v4 encoder is still there");
});

const ed = generateKeyPairSync("ed25519");
const edRaw = Buffer.from(ed.publicKey.export({ format: "jwk" }).x!, "base64url");
const ED_ID = "requisition_lab_dev_ed25519_v0";
const registry = () => KeyRegistry.fromBytes(Buffer.from(JSON.stringify({ entries: [{ key_id: ED_ID, algorithm: "ed25519", public_key: edRaw.toString("base64"),
  public_key_fingerprint: sha256(edRaw), status: "active", valid_from: "2026-01-01T00:00:00Z", valid_to: null, signer: "dev" }] })), { acceptSigners: null });

function record(label: unknown, actHash: string) {
  const metadata: Record<string, unknown> = { verdict: "allow", act_type: "note.write", act_hash: actHash, display_projection_digest: c.displayDigest(CONTROL) };
  if (label !== undefined) metadata.act_hash_alg = label;
  const payload = JSON.stringify({ chain_scope: "account:test", sequence: 1, receipt_type: "requisition.lab.decision.v0", status: "recorded",
    occurred_at: "2026-11-09T12:00:00Z", metadata, schema_version: 1 });
  const bytes = Buffer.from(payload);
  return { signature: edSign(null, bytes, ed.privateKey).toString("base64"), key_id: ED_ID, signed_payload: payload, receipt_hash: sha256(bytes) };
}
const check = (label: unknown, actHash: string) => verifyRecord({ record: record(label, actHash) }, { keys: registry(), allowClassicalOnly: true, expect: { actType: "note.write", args: CONTROL } });

const v4Hash = () => createHash("sha384").update(c.encodeV4({ ...CONTROL, act_type: "note.write" })).digest("hex");

test("verifyRecord recomputes under v3; a record that says the v4 label is a mismatch on act_hash_alg", () => {
  const h3 = c.actHash("note.write", CONTROL, V3), h4 = v4Hash();
  assert.equal(check(V3, h3).ok, true, check(V3, h3).failures.join("; "));
  for (const hash of [h3, h4]) {
    const res = check(V4, hash);
    assert.equal(res.ok, false);
    assert.match(res.failures.join("; "), /act_hash_alg/);
  }
});

test("verifyRecord: a record with NO act_hash_alg member is refused with its own reason, not as a label mismatch (F2)", () => {
  // every producer of a record that binds an act writes the member, so a record
  // without it is not a server record; `undefined` makes the helper leave the member out, `null` writes JSON null
  for (const hash of [c.actHash("note.write", CONTROL, V3), v4Hash()]) {
    const absent = check(undefined, hash);
    assert.equal(absent.signature, "ok", "genuinely signed: only the member is missing");
    assert.equal(absent.ok, false);
    assert.equal(absent.binding, "mismatch");
    assert.match(absent.failures.join("; "), /act_hash_alg: absent/);
    const nulled = check(null, hash);
    assert.equal(nulled.ok, false);
    assert.doesNotMatch(nulled.failures.join("; "), /act_hash_alg: absent/, "a present null is a label this SDK does not know, the other reason");
  }
});

test("verifyRecord: a record under a label it does not derive is never a pass", () => {
  const h3 = c.actHash("note.write", CONTROL, V3), h4 = v4Hash();
  for (const label of [V4, "sha384+canonical_payload.v5", "sha256+rfc8785-v1", "", null, 4, [V4], undefined]) for (const hash of [h3, h4]) {
    const res = check(label, hash);
    assert.equal(res.signature, "ok", "the record is genuinely signed: only the label is at fault");
    assert.equal(res.ok, false, `label ${JSON.stringify(label)}`);
    assert.match(res.failures.join("; "), /act_hash_alg/);
  }
});
