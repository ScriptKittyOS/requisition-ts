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

import { ACT_HASH_ALG, actHash, displayDigest } from "./canonical.ts";
import { parseBounded } from "./json.ts";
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
  outcomeNote: string | null;
  /** PASS_NOTICE when ok is true, else null. */
  notice: string | null;
  /** What the signed bytes say about a deadline, and about the time given as `at` (WHAT A PASS SAYS, above); empty when ok is false. */
  timeLines: string[];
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

const isEnvelope = (v: unknown): v is Envelope => isPlainObject(v) && ENVELOPE_FIELDS.every((k) => typeof v[k] === "string");

export function verifyRecord(input: { record: Envelope; cosignature?: Envelope | null }, o: { keys: KeyRegistry; requirePq?: boolean; allowClassicalOnly?: boolean; expect?: Expect; at?: string }): VerifyResult {
  // an option this function does not take is refused, never skipped: a skipped `At` would be a pass with no comparison
  if (Object.keys(o).some((name) => !VERIFY_OPTIONS.has(name))) throw new Error("an option given to verifyRecord is not one it takes (keys, requirePq, allowClassicalOnly, expect, at)");
  // the time is judged as an argument, before anything is checked; it changes no verdict
  if (o.at !== undefined && !windowInstant(o.at)) throw new Error("at must be one instant of the form YYYY-MM-DDTHH:MM:SSZ");
  const res: VerifyResult = { ok: false, kind: null, signature: "invalid", pq: "absent", pqWhy: null, binding: "not_checked", failures: [], outcomeNote: null, notice: null, timeLines: [] };
  const record = input.record;
  if (!isEnvelope(record)) {
    res.failures.push("record is not a four-field envelope");
    return res;
  }
  if (sha256hex(Buffer.from(record.signed_payload, "utf8")) !== record.receipt_hash) res.failures.push("receipt_hash is not the SHA-256 of signed_payload");
  let signed: any = null;
  try {
    signed = parseBounded(record.signed_payload);
  } catch (error: any) {
    res.failures.push(`signed_payload is not strict JSON: ${error?.code ?? error}`);
  }
  if (signed !== null && (!isPlainObject(signed) || !isPlainObject(signed.metadata))) {
    res.failures.push("signed_payload carries no metadata");
    signed = null;
  }
  const md = signed?.metadata ?? {};
  res.kind = signed && typeof signed.receipt_type === "string" ? signed.receipt_type : null;
  if (res.kind === "requisition.lab.outcome.v0") res.outcomeNote = OUTCOME_NOTE;

  const alg = o.keys.algorithm(record.key_id);
  if (alg === null) res.signature = "unknown_key";
  else {
    const reason = o.keys.check(record);
    res.signature = reason === null ? "ok" : "invalid";
    if (reason !== null) res.failures.push(`signature invalid under the key rule: ${reason}`);
  }
  if (res.signature === "unknown_key") res.failures.push(`signature ${res.signature}`);
  const primaryPq = alg === "mldsa87" && res.signature === "ok";

  // the co-signature rules (gate._cosigned)
  const cos = input.cosignature ?? null;
  const cosign = isPlainObject(md.cosign) ? md.cosign : null;
  const status: string | null = cosign && typeof cosign.status === "string" ? cosign.status : null;
  if (cos === null) {
    if (status === "signed") {
      res.pqWhy = "stripped";
      res.failures.push("the record says it is co-signed (cosign.status signed) but no co-signature came: stripped");
    } else if (primaryPq) {
      res.pq = "checked";
    } else {
      res.pqWhy = status ?? "none";
      // the pinned key file decides too (an ML-DSA-87 key of the record's signer), unless allowClassicalOnly
      if (o.requirePq) res.failures.push(`post-quantum required: ${res.pqWhy}`);
      else if (!o.allowClassicalOnly && o.keys.pqExpected(record)) res.failures.push(`post-quantum required by the pinned key file: ${res.pqWhy}`);
    }
  } else if (!isEnvelope(cos)) {
    res.pq = "invalid";
    res.failures.push("the co-signature is not a four-field envelope");
  } else if (cos.signed_payload !== record.signed_payload || cos.receipt_hash !== record.receipt_hash) {
    res.pq = "invalid";
    res.failures.push("the co-signature does not cover the record's own bytes");
  } else if (status !== "signed" || cos.key_id !== cosign?.key_id) {
    res.pq = "invalid";
    res.failures.push("the co-signature's key_id is not the signed cosign.key_id, or cosign.status is not signed");
  } else if (o.keys.algorithm(cos.key_id) !== "mldsa87" || !o.keys.verify(cos)) {
    res.pq = "invalid";
    res.failures.push("the ML-DSA-87 co-signature does not verify under the pinned key file");
  } else {
    res.pq = "checked";
  }

  if (o.expect && signed) {
    const wrong: string[] = [];
    // The act hash is recomputed under v3, the one label this file derives under; any other signed label (the v4
    // string included: withdrawn before release) is a mismatch on act_hash_alg, never a pass.
    const alg = ACT_HASH_ALG;
    const want: Record<string, unknown> = { act_type: o.expect.actType, act_hash: actHash(o.expect.actType, o.expect.args, alg), act_hash_alg: alg };
    if (o.expect.principal !== undefined) want.principal = o.expect.principal;
    if (res.kind === "requisition.lab.statement.v0") want.display_digest = displayDigest(o.expect.args);
    if (res.kind === "requisition.lab.decision.v0") want.display_projection_digest = displayDigest(o.expect.args);
    for (const [k, v] of Object.entries(want)) if (md[k] !== v && !(k === "act_hash_alg" && !Object.prototype.hasOwnProperty.call(md, k))) wrong.push(k);
    // F2: no act_hash_alg member is not a label that differs. Every producer of a record that binds an act writes one, and
    // the list of kinds exempt from it is EMPTY here (a CEASE binds no act hash and fails act_hash above)
    const absent = !Object.prototype.hasOwnProperty.call(md, "act_hash_alg");
    res.binding = wrong.length || absent ? "mismatch" : "ok";
    if (wrong.length) res.failures.push(`the record does not bind the expected act: ${wrong.join(", ")}`);
    if (absent) res.failures.push("act_hash_alg: absent (the signed record carries no act_hash_alg member)");
  }
  res.ok = res.failures.length === 0;
  if (res.ok) {
    res.notice = PASS_NOTICE;
    res.timeLines = windowLines(res.kind, md, o.at ?? null);
  }
  return res;
}
