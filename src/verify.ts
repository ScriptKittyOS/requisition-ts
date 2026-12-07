// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The offline verifier: one record (a four-field envelope, optionally with its ML-DSA-87 co-signature)
// checked against a pinned key file, the co-signature rules, require-PQ and, when given, the act it
// must bind. Mirrors requisition-aws bin/verify_offline.py and gate.py's _signed/_cosigned, and is
// tolerant exactly where they are: named members are bound, other signed members are ignored.
//
// WHAT A PASS SAYS (the same rule and the same text in every Requisition verifier; test/vectors/pass_lines_vectors.v1.json
// holds its rows). A result with ok true carries `notice`, one fixed sentence (PASS_NOTICE): a pass shows the bytes were
// signed under the key supplied, and it is not permission to act. `timeLines` then says what the signed bytes say about a
// deadline, for two kinds of record and no other, read from the signed bytes (windowKind): a decision that allowed carries
// the verdict "allow" (its deadline is exec_not_after, or not_after when that is absent; its start is decided_at), and a
// statement is a record whose signed receipt_type is WINDOW_STATEMENT_TYPE, with no verdict member and with exp (its
// deadline is exp, its start nbf). The first member that is PRESENT decides. Every other record has no window: a verdict
// that is not "allow" allowed nothing, a record of another kind that signs exp is no statement, and a record with no
// verdict and no exp is neither kind (a caller grant signs not_after, the day the grant ends, which is no
// deadline for an execution). The deadline is reported as what the record says, in its kind's sentence, followed by "No
// time was compared." With the option `at` (one instant, YYYY-MM-DDTHH:MM:SSZ; any other value throws before anything is
// checked) the last line says instead whether the record's window was open at that instant: from its start up to, and
// not at, the deadline, by comparing the signed text; a record that signs no start has only its end compared, and the
// line says so. `ok` never depends on a time: an expired decision is still a valid record. A result with ok false
// carries notice null and no lines.
//
// WHAT IS DISPLAYED IS WHAT WAS SIGNED (on every key path: Ed25519, ML-DSA-87). A member of the record beside the four
// envelope fields whose name is a top-level member of the signed bytes is compared with that signed member, as the
// receipt verifiers compare (sameValue: by type and value; an integer is never a float, true never 1, a float by its exact
// value and its sign, an object by its members whatever their order). A difference is displayed_field_mismatch. A
// displayed member the signed bytes do not carry is ignored (a /v1 answer carries such members, e.g. `replayed`), and
// so is `public_key`. Read the record with parseBounded, so that a float written 1.0 stays a float.
//
// CODES. Every failure carries one code, in `codes`, in the order of `failures` (the codes the command-line verifiers end a
// refusal with, `verdict_code: <code>`): record_malformed (not a four-field envelope), receipt_hash_mismatch,
// signed_payload_unreadable, signed_metadata_missing, displayed_field_mismatch, the key check's reason (registry_missing_key, key_fingerprint_mismatch,
// key_public_key_malformed, key_not_prime_order, key_file_malformed, the key rule's reasons, key_file_unreadable,
// signature_malformed, signature_invalid), cosignature_stripped (cosign.status signed and no co-signature: none, or a value
// that is not a four-field envelope), cosignature_malformed (a co-signature whose signature has no canonical bytes),
// cosignature_invalid, pq_missing, act_hash_mismatch (the record does not bind the expected act).
//
// ONE RECORD, ONE ANSWER (cosignatureOf; the conformance corpus's class Q, and every Python verifier of these records):
// the co-signature of a record is the member "cosignature" beside the four fields of the record's own envelope when that
// member is a four-field envelope itself, else the one given beside the record (verifyRecord's `cosignature`, a /v1
// answer's member); a value that is not a four-field envelope of text members (null, false, "", [], {}, a partial
// envelope) is no co-signature, wherever it sits. One inside the envelope and a DIFFERENT one beside it are two: which
// is meant is not read (CosignatureAmbiguous is thrown: nothing was judged); the same one in both places (sameValue) is
// one.
// readRecordFile reads a record file's bytes (the bare record, or the {decision, cosignature} form of a /v1 answer) by
// the reading rule and this rule; verifyRecordFile is readRecordFile then verifyRecord. The gate (src/gate.ts) reads a
// /v1 answer by the same function.

import { ACT_HASH_ALG, actHash, displayDigest } from "./canonical.ts";
import { NumberLexeme, parseBounded } from "./json.ts";
import type { KeyRegistry, Envelope } from "./keys.ts";
import { isPlainObject, sha256hex } from "./util.ts";

export const ENVELOPE_FIELDS = ["signature", "key_id", "signed_payload", "receipt_hash"] as const;
export const OUTCOME_NOTE = "outcome reported by the caller (not proof the effect happened)";

export const PASS_NOTICE = "A pass shows these bytes were signed under the key you supplied. It is not permission to act. Whether an action may run is decided by the issuing system when it runs.";
// each kind: the sentence its deadline is reported in (up to the instant), the members read as its end, and as its start
type WindowKind = { sentence: string; end: readonly string[]; start: readonly string[] };
const WINDOW_DECISION: WindowKind = { sentence: "This decision allowed execution until ", end: ["exec_not_after", "not_after"], start: ["decided_at"] };
const WINDOW_STATEMENT: WindowKind = { sentence: "This statement was valid until ", end: ["exp"], start: ["nbf"] };
// the signed receipt_type of a statement record, the only kind whose exp is reported
const WINDOW_STATEMENT_TYPE = "requisition.lab.statement.v0";
const DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const VERIFY_OPTIONS = new Set(["keys", "requirePq", "allowClassicalOnly", "expect", "at"]);

export type Expect = { actType: string; args: unknown; principal?: string };

export type VerifyResult = {
  ok: boolean;
  kind: string | null;
  signature: "ok" | "invalid" | "unknown_key";
  pq: "checked" | "absent" | "invalid";
  pqWhy: string | null;
  binding: "ok" | "mismatch" | "not_checked";
  failures: string[];
  /** One code per failure, in the order of `failures` (CODES, above); empty when ok is true. */
  codes: string[];
  outcomeNote: string | null;
  /** PASS_NOTICE when ok is true, else null. */
  notice: string | null;
  /** What the signed bytes say about a deadline, and about the time given as `at` (WHAT A PASS SAYS, above); empty when ok is false. */
  timeLines: string[];
  /** ONE DEFAULT ACCEPT SET (src/keys.ts): true when ok is true and a key that signed what was checked (the record, a
   *  co-signature that verified) is not a lab KMS key, its signer accepted beyond the default: a LAB PASS, never trust. */
  lab: boolean;
};

/** Exactly `YYYY-MM-DDTHH:MM:SSZ` (ASCII digits only) and a real calendar instant: the one form a time is read in. */
function windowInstant(value: unknown): value is string {
  if (typeof value !== "string" || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(value) || value.length !== 20) return false;
  const year = Number(value.slice(0, 4)), month = Number(value.slice(5, 7)), day = Number(value.slice(8, 10));
  if (month < 1 || month > 12 || Number(value.slice(11, 13)) > 23 || Number(value.slice(14, 16)) > 59 || Number(value.slice(17, 19)) > 59) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  return day >= 1 && day <= (month === 2 && leap ? 29 : DAYS[month - 1]!);
}

const own = (o: Record<string, unknown>, name: string): boolean => Object.prototype.hasOwnProperty.call(o, name);

/** The kind of record a deadline is reported for, or null. A signed verdict decides alone: a record that carries one is a
 *  decision, and it allowed only when the verdict is the text "allow". A record that carries none is a statement when its
 *  signed receipt_type (`kind`) is WINDOW_STATEMENT_TYPE and it carries exp, and is neither kind otherwise. */
function windowKind(kind: unknown, metadata: Record<string, unknown>): WindowKind | null {
  if (own(metadata, "verdict")) return metadata.verdict === "allow" ? WINDOW_DECISION : null;
  if (kind !== WINDOW_STATEMENT_TYPE) return null;
  return own(metadata, "exp") ? WINDOW_STATEMENT : null;
}

/** The lines about the record's window (WHAT A PASS SAYS, above); `at` is null or an accepted instant. */
function windowLines(recordKind: unknown, metadata: Record<string, unknown>, at: string | null): string[] {
  const kind = windowKind(recordKind, metadata);
  const endName = kind?.end.find((name) => own(metadata, name));
  if (endName === undefined) return at === null ? [] : ["No time was compared: this record carries no execution window."];
  const end = metadata[endName];
  if (!windowInstant(end)) {
    return [`The signed ${endName} is not a readable instant, so no deadline is reported.`,
      at === null ? "No time was compared." : `No time was compared: the signed ${endName} is not a readable instant.`];
  }
  const lines = [`${kind!.sentence}${end}.`];
  if (at === null) return [...lines, "No time was compared."];
  const startName = kind!.start.find((name) => own(metadata, name));
  if (startName === undefined) {
    if (at < end) return [...lines, `At ${at} the window was open (until ${end}; the record signs no start, so none was compared).`];
    return [...lines, `At ${at} the window was closed (it ended at ${end}).`];
  }
  const start = metadata[startName];
  if (!windowInstant(start)) return [...lines, `No time was compared: the signed ${startName} is not a readable instant.`];
  if (at < start) return [...lines, `At ${at} the window was closed (it opened at ${start}).`];
  if (at >= end) return [...lines, `At ${at} the window was closed (it ended at ${end}).`];
  return [...lines, `At ${at} the window was open (from ${start}, until ${end}).`];
}

type Tag = "null" | "bool" | "str" | "int" | "float" | "list" | "object" | "other";

function tagOf(v: unknown): Tag {
  if (v === null) return "null";
  if (typeof v === "boolean") return "bool";
  if (typeof v === "string") return "str";
  if (typeof v === "number") return Number.isInteger(v) ? "int" : "float";
  if (v instanceof NumberLexeme) return /[.eE]/.test(v.text) ? "float" : "int";
  if (Array.isArray(v)) return "list";
  return isPlainObject(v) ? "object" : "other";
}

/** The receipt verifiers' equality (verify_receipt's `tagged`): by type and value. An integer is compared as an integer,
 *  a float by its exact value and its sign (-0.0 is not 0.0), an object by its members whatever their order; a value of
 *  no JSON type equals nothing. */
export function sameValue(a: unknown, b: unknown): boolean {
  const tag = tagOf(a);
  if (tag !== tagOf(b)) return false;
  switch (tag) {
    case "null": return true;
    case "bool": case "str": return a === b;
    case "int": return BigInt(a instanceof NumberLexeme ? a.text : (a as number)) === BigInt(b instanceof NumberLexeme ? b.text : (b as number));
    case "float": return Object.is(a instanceof NumberLexeme ? Number(a.text) : a, b instanceof NumberLexeme ? Number(b.text) : b);
    case "list": {
      const x = a as unknown[], y = b as unknown[];
      return x.length === y.length && x.every((item, i) => sameValue(item, y[i]));
    }
    case "object": {
      const x = a as Record<string, unknown>, y = b as Record<string, unknown>;
      const names = Object.keys(x);
      return names.length === Object.keys(y).length && names.every((name) => own(y, name) && sameValue(x[name], y[name]));
    }
    default: return false;
  }
}

/** WHAT IS DISPLAYED IS WHAT WAS SIGNED (the header): the names of the displayed members that contradict the signed bytes. */
export function displayedMismatches(record: Record<string, unknown>, signed: Record<string, unknown>): string[] {
  return Object.keys(record).filter((name) => !(ENVELOPE_FIELDS as readonly string[]).includes(name) && name !== "public_key" && own(signed, name)
    && !sameValue(record[name], signed[name]));
}

const isEnvelope = (v: unknown): v is Envelope => isPlainObject(v) && ENVELOPE_FIELDS.every((k) => typeof v[k] === "string");

/** Two different co-signatures for one record (ONE RECORD, ONE ANSWER, the header): which one is meant is not read. */
export class CosignatureAmbiguous extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CosignatureAmbiguous";
  }
}

/** ONE RECORD, ONE ANSWER (the header): the one co-signature of `record` (whatever it is) given `beside`, the value that
 *  came beside it; null when there is none. Throws CosignatureAmbiguous for two different ones. */
export function cosignatureOf(record: unknown, beside: unknown = null): Envelope | null {
  const inside = isPlainObject(record) && isEnvelope(record.cosignature) ? record.cosignature : null;
  const other = isEnvelope(beside) ? beside : null;
  if (inside === null) return other;
  if (other === null || sameValue(other, inside)) return inside;
  throw new CosignatureAmbiguous("the record carries a co-signature inside its own four fields and two co-signatures in all: which one is meant is not read");
}

/** A record file's bytes, read by the reading rule (parseBounded): the bare record, or the {decision, cosignature} form of
 *  a /v1 answer; its one co-signature by cosignatureOf. Throws what parseBounded throws, and CosignatureAmbiguous. */
export function readRecordFile(data: Buffer | string): { record: Envelope; cosignature: Envelope | null } {
  const file: unknown = parseBounded(data);
  const wrapped = isPlainObject(file) && own(file, "decision");
  const record = (wrapped ? file.decision : file) as Envelope;
  return { record, cosignature: cosignatureOf(record, wrapped ? file.cosignature : null) };
}

/** readRecordFile, then verifyRecord with the same options. */
export function verifyRecordFile(data: Buffer | string, o: Parameters<typeof verifyRecord>[1]): VerifyResult {
  return verifyRecord(readRecordFile(data), o);
}

export function verifyRecord(input: { record: Envelope; cosignature?: unknown }, o: { keys: KeyRegistry; requirePq?: boolean; allowClassicalOnly?: boolean; expect?: Expect; at?: string }): VerifyResult {
  // an option this function does not take is refused, never skipped: a skipped `At` would be a pass with no comparison
  if (Object.keys(o).some((name) => !VERIFY_OPTIONS.has(name))) throw new Error("an option given to verifyRecord is not one it takes (keys, requirePq, allowClassicalOnly, expect, at)");
  // the time is judged as an argument, before anything is checked; it changes no verdict
  if (o.at !== undefined && !windowInstant(o.at)) throw new Error("at must be one instant of the form YYYY-MM-DDTHH:MM:SSZ");
  // the expected act is an argument too: derived here, before any record is read, so an act that cannot be derived (an
  // empty act type, arguments that are not an object: CanonicalRefusal) is never answered as a judged record
  const expected = o.expect === undefined ? null
    : { actHash: actHash(o.expect.actType, o.expect.args, ACT_HASH_ALG), displayDigest: displayDigest(o.expect.args) };
  const res: VerifyResult = { ok: false, kind: null, signature: "invalid", pq: "absent", pqWhy: null, binding: "not_checked", failures: [], codes: [], outcomeNote: null, notice: null, timeLines: [], lab: false };
  const fail = (code: string, text: string): void => {
    res.failures.push(text);
    res.codes.push(code);
  };
  const record = input.record;
  if (!isEnvelope(record)) {
    fail("record_malformed", "record is not a four-field envelope");
    return res;
  }
  // ONE RECORD, ONE ANSWER (the header): two different co-signatures are not read, before anything is judged
  const cos = cosignatureOf(record, input.cosignature ?? null);
  // the signed bytes are read by the reading rule (parseBounded) on every key path; a text that holds an unpaired
  // surrogate has no UTF-8 bytes, so it is neither hashed nor verified (Buffer.from would read it as U+FFFD)
  let signed: any = null;
  if (!record.signed_payload.isWellFormed()) fail("signed_payload_unreadable", "signed_payload holds an unpaired surrogate: it has no UTF-8 bytes");
  else {
    if (sha256hex(Buffer.from(record.signed_payload, "utf8")) !== record.receipt_hash) fail("receipt_hash_mismatch", "receipt_hash is not the SHA-256 of signed_payload");
    try {
      signed = parseBounded(record.signed_payload);
    } catch (error: any) {
      fail("signed_payload_unreadable", `signed_payload is not strict JSON: ${error?.code ?? error}`);
    }
  }
  if (signed !== null && (!isPlainObject(signed) || !isPlainObject(signed.metadata))) {
    fail("signed_metadata_missing", "signed_payload carries no metadata");
    signed = null;
  }
  if (signed !== null) {
    for (const name of displayedMismatches(record, signed)) fail("displayed_field_mismatch", `the record displays ${name} other than its signed bytes say`);
  }
  const md = signed?.metadata ?? {};
  res.kind = signed && typeof signed.receipt_type === "string" ? signed.receipt_type : null;
  if (res.kind === "requisition.lab.outcome.v0") res.outcomeNote = OUTCOME_NOTE;

  // the key check: the key file's entry (its form, THE KEY RULE), then the signature; its reason is the code
  const reason = o.keys.check(record);
  if (reason === "registry_missing_key") {
    res.signature = "unknown_key";
    fail(reason, `signature ${reason}`);
  } else if (reason !== null) {
    res.signature = "invalid";
    fail(reason, `signature invalid under the key rule: ${reason}`);
  } else res.signature = "ok";
  const primaryPq = o.keys.algorithm(record.key_id) === "mldsa87" && res.signature === "ok";

  // the co-signature rules (gate._cosigned); `met`: an ML-DSA-87 signature over these bytes was checked here. The one
  // co-signature (`cos`, read above): a value that is not a four-field envelope of text members (null, empty, another
  // type) is none, so the record that says it is co-signed and carries such a value was stripped
  let met = primaryPq;
  const cosign = isPlainObject(md.cosign) ? md.cosign : null;
  const status: string | null = cosign && typeof cosign.status === "string" ? cosign.status : null;
  if (cos === null) {
    if (status === "signed") {
      res.pqWhy = "stripped";
      fail("cosignature_stripped", "the record says it is co-signed (cosign.status signed) but no co-signature came: stripped");
    } else if (primaryPq) {
      res.pq = "checked";
    } else {
      res.pqWhy = status ?? "none";
    }
  } else if (cos.signed_payload !== record.signed_payload || cos.receipt_hash !== record.receipt_hash) {
    res.pq = "invalid";
    fail("cosignature_invalid", "the co-signature does not cover the record's own bytes");
  } else if (status !== "signed" || cos.key_id !== cosign?.key_id) {
    res.pq = "invalid";
    fail("cosignature_invalid", "the co-signature's key_id is not the signed cosign.key_id, or cosign.status is not signed");
  } else {
    // the co-signature's own key check; a key of the file that is not ML-DSA-87 verifies no co-signature
    const why = o.keys.check(cos, { cosignature: true }) ?? (o.keys.algorithm(cos.key_id) === "mldsa87" ? null : "not an ML-DSA-87 key");
    if (why === null) {
      res.pq = "checked";
      met = true;
    } else {
      res.pq = "invalid";
      fail(why === "signature_malformed" ? "cosignature_malformed" : "cosignature_invalid", `the ML-DSA-87 co-signature does not verify under the pinned key file (${why})`);
    }
  }

  // THE POST-QUANTUM EXPECTATION: requirePq, or the pinned key file holds an ML-DSA-87 entry and allowClassicalOnly is not
  // given (src/keys.ts); requirePq wins. Nothing of the record enters it. Unmet: pq_missing, after any co-signature failure.
  if (!met && (o.requirePq || (!o.allowClassicalOnly && o.keys.pqExpected()))) {
    const why = res.pqWhy ?? (res.pq === "invalid" ? "the co-signature did not verify" : "none");
    fail("pq_missing", o.requirePq ? `post-quantum required: ${why}`
      : `post-quantum required by the pinned key file (it holds an ML-DSA-87 key; allowClassicalOnly lifts it): ${why}`);
  }

  if (o.expect && expected && signed) {
    const wrong: string[] = [];
    // The act hash is recomputed under v3, the one label this file derives under; any other signed label (the v4
    // string included: withdrawn before release) is a mismatch on act_hash_alg, never a pass.
    const alg = ACT_HASH_ALG;
    const want: Record<string, unknown> = { act_type: o.expect.actType, act_hash: expected.actHash, act_hash_alg: alg };
    if (o.expect.principal !== undefined) want.principal = o.expect.principal;
    if (res.kind === "requisition.lab.statement.v0") want.display_digest = expected.displayDigest;
    if (res.kind === "requisition.lab.decision.v0") want.display_projection_digest = expected.displayDigest;
    for (const [k, v] of Object.entries(want)) if (md[k] !== v && !(k === "act_hash_alg" && !Object.prototype.hasOwnProperty.call(md, k))) wrong.push(k);
    // F2: no act_hash_alg member is not a label that differs. Every producer of a record that binds an act writes one, and
    // the list of kinds exempt from it is EMPTY here (a CEASE binds no act hash and fails act_hash above)
    const absent = !Object.prototype.hasOwnProperty.call(md, "act_hash_alg");
    res.binding = wrong.length || absent ? "mismatch" : "ok";
    if (wrong.length) fail("act_hash_mismatch", `the record does not bind the expected act: ${wrong.join(", ")}`);
    if (absent) fail("act_hash_mismatch", "act_hash_alg: absent (the signed record carries no act_hash_alg member)");
  }
  res.ok = res.failures.length === 0;
  if (res.ok) {
    // ONE DEFAULT ACCEPT SET: a lab pass unless A KMS PASS: the record's signed signer is kms and every key file entry that
    // holds a key that signed (the record's, or a co-signature's that verified) says signer kms
    res.lab = o.keys.isLabRecord(record) || (res.pq === "checked" && !primaryPq && cos !== null && o.keys.isLabKey(cos.key_id));
    res.notice = PASS_NOTICE;
    res.timeLines = windowLines(res.kind, md, o.at ?? null);
  }
  return res;
}
