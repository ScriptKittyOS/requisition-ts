// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The offline verifier: one record (a four-field envelope, optionally with its ML-DSA-87 co-signature)
// checked against a pinned key file, the co-signature rules, require-PQ and, when given, the act it
// must bind. Mirrors requisition-aws bin/verify_offline.py and gate.py's _signed/_cosigned, and is
// tolerant exactly where they are: named members are bound, other signed members are ignored.

import { ACT_HASH_ALG, actHash, displayDigest } from "./canonical.ts";
import { parseBounded } from "./json.ts";
import type { KeyRegistry, Envelope } from "./keys.ts";
import { isPlainObject, sha256hex } from "./util.ts";

export const ENVELOPE_FIELDS = ["signature", "key_id", "signed_payload", "receipt_hash"] as const;
export const OUTCOME_NOTE = "outcome reported by the caller (not proof the effect happened)";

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
};

const isEnvelope = (v: unknown): v is Envelope => isPlainObject(v) && ENVELOPE_FIELDS.every((k) => typeof v[k] === "string");

export function verifyRecord(input: { record: Envelope; cosignature?: Envelope | null }, o: { keys: KeyRegistry; requirePq?: boolean; allowClassicalOnly?: boolean; expect?: Expect }): VerifyResult {
  const res: VerifyResult = { ok: false, kind: null, signature: "invalid", pq: "absent", pqWhy: null, binding: "not_checked", failures: [], outcomeNote: null };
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
  return res;
}
