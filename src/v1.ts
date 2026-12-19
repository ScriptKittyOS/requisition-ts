// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// RECORD VERSION 1: a port of the offline verifier kit's verifier of version 1 (verify_receipt.py, judge_v1; its
// VERDICTS.md, "Record version 1"), answering the first refusal as a code in place of an exit. A record of version 1 is
// an envelope {signed_payload, receipt_hash, signatures}: receipt_hash is the SHA-384 of the signed bytes (lower-case
// hex), and each line of signatures is {key_id, algorithm, signature}, an ML-DSA-87 (FIPS 204) or ECDSA P-384 (FIPS
// 186-5, SHA-384, the 96 bytes r || s) signature over those bytes. It is judged under the relying party's FLOOR (nss: an
// ML-DSA-87 line decides alone; commercial: an ML-DSA-87 and an ECDSA P-384 line, both of which must verify) and a key
// file of version 1 (entries with SHA-384 fingerprints, a signing window valid_from to sign_until and a verification
// window ending at verify_until), at an instant of verification. No signer set is applied: the key file given is the
// relying party's trust (the record format, section 7.5).
// THE ORDER (the first refusal is the answer): the envelope (envelope_malformed; a member signature or key_id of
// version 0 beside it is one); its receipt hash (receipt_hash_mismatch); the key file's entries list
// (registry_missing_key); then each line in the order of the envelope: a key_id that is the empty text or one the key
// file does not name is not looked at; a key_id named twice (registry_duplicate_key); an algorithm this file does not
// know (line_algorithm_unknown); not its key's algorithm (line_algorithm_mismatch); a key of another algorithm than
// version 1's (key_algorithm_not_v1); an algorithm the floor does not name is not looked at; THE KEY RULE OF VERSION 1
// over every entry that holds the line's public key, the first in V1_KEY_RULE's order (key_algorithm_not_v1,
// key_revoked, key_status_unusable, key_window_unreadable, signed_instant_unreadable, key_not_valid_at_signing,
// key_verification_ended); the public key and its fingerprint (public_key_malformed, key_fingerprint_mismatch); every
// other entry of the key file read (key_file_malformed: the key file is one trust root); the signature's form
// (signature_malformed); the bound on the signed bytes (signed_bytes_over_bound, over 4,096 bytes); the signature
// (signature_invalid). Then every algorithm the floor requires has a line that verified (required_line_missing).
// ML-DSA-87 by the pinned noble tree (src/pq.ts); ECDSA P-384 by the arithmetic below, a copy of the kit's.
// test/record-v1.test.ts runs every case of test/vectors/record_v1_reader_vectors.v1.json (records the issuing system's
// lab path wrote, and generated mutations of them and of their key file, each with the kit verifier's answer).

import { createHash } from "node:crypto";
import { parseBounded } from "./json.ts";
import { MLDSA87_PUBLIC_BYTES, MLDSA87_SIGNATURE_BYTES, verifyMldsa87 } from "./pq.ts";
import { b64strict } from "./keys.ts";
import { isPlainObject } from "./util.ts";

export const FLOORS: Readonly<Record<string, readonly string[]>> = { nss: ["mldsa87"], commercial: ["mldsa87", "ecdsa_p384"] };
export const V1_ALGORITHMS: readonly string[] = ["mldsa87", "ecdsa_p384"];
const V1_KNOWN: readonly string[] = [...V1_ALGORITHMS, "ed25519"];
const V1_LINE = ["key_id", "algorithm", "signature"] as const;
// THE ENVELOPE OF VERSION 1 IS CLOSED: exactly these three members; a member beside them (a displayed verdict, kind,
// status or sequence, a co-signature, a note, a member of a record of version 0) is no part of the record, never shown
const V1_ENVELOPE = ["signed_payload", "receipt_hash", "signatures"] as const;
export const V1_SIGNED_BYTES_BOUND = 4096;
export const V1_KEY_RULE: readonly string[] = ["key_algorithm_not_v1", "key_revoked", "key_status_unusable", "key_window_unreadable",
  "signed_instant_unreadable", "key_not_valid_at_signing", "key_verification_ended"];
const ED25519_PUBLIC_BYTES = 32;
const DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

const own = (o: object, name: string): boolean => Object.prototype.hasOwnProperty.call(o, name);
const member = (o: unknown, name: string): unknown => (isPlainObject(o) && own(o, name) ? o[name] : undefined);
const sha384hex = (data: Uint8Array): string => createHash("sha384").update(data).digest("hex");

/** A record of version 1: an object with a member signatures (the kit's verifier dispatches the same way). */
export function isRecordV1(value: unknown): boolean {
  return isPlainObject(value) && own(value, "signatures");
}

/** The instant as text that compares in time order, or null: exactly YYYY-MM-DDTHH:MM:SSZ, a real date and time. */
export function v1Instant(value: unknown): string | null {
  if (typeof value !== "string" || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(value)) return null;
  const year = Number(value.slice(0, 4)), month = Number(value.slice(5, 7)), day = Number(value.slice(8, 10));
  if (month < 1 || month > 12 || Number(value.slice(11, 13)) > 23 || Number(value.slice(14, 16)) > 59 || Number(value.slice(17, 19)) > 59) return null;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = month === 2 && leap ? 29 : DAYS[month - 1];
  return day >= 1 && day <= days ? value : null;
}

// --- ECDSA P-384 (FIPS 186-5 section 6.4.2, SHA-384): the kit's arithmetic, in BigInt ---------------------------------
const P = 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n;
const N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
const B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn;
const G: [bigint, bigint] = [0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
  0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn];
type Jacobian = [bigint, bigint, bigint];

const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;
const big = (bytes: Uint8Array): bigint => (bytes.length === 0 ? 0n : BigInt("0x" + Buffer.from(bytes).toString("hex")));

function inverse(a: bigint, m: bigint): bigint {
  // Fermat: m is prime (p and n both are)
  let result = 1n, base = mod(a, m), e = m - 2n;
  while (e > 0n) {
    if (e & 1n) result = (result * base) % m;
    base = (base * base) % m;
    e >>= 1n;
  }
  return result;
}

/** [x, y] when raw is the 97 bytes 0x04 || X || Y of a point on P-384 with X and Y below p, else null. */
export function p384PublicKey(raw: Uint8Array): [bigint, bigint] | null {
  if (raw.length !== 97 || raw[0] !== 4) return null;
  const x = big(raw.subarray(1, 49)), y = big(raw.subarray(49));
  if (x >= P || y >= P || mod(y * y - (x * x * x - 3n * x + B), P) !== 0n) return null;
  return [x, y];
}

/** [r, s] when raw is the 96 bytes r || s, big-endian, with 1 <= r, s <= n - 1, else null. */
export function p384Signature(raw: Uint8Array): [bigint, bigint] | null {
  if (raw.length !== 96) return null;
  const r = big(raw.subarray(0, 48)), s = big(raw.subarray(48));
  return r >= 1n && r < N && s >= 1n && s < N ? [r, s] : null;
}

function double([x1, y1, z1]: Jacobian): Jacobian {
  if (z1 === 0n || y1 === 0n) return [1n, 1n, 0n];
  const delta = (z1 * z1) % P, gamma = (y1 * y1) % P, beta = (x1 * gamma) % P;
  const alpha = mod(3n * (x1 - delta) * (x1 + delta), P);
  const x3 = mod(alpha * alpha - 8n * beta, P);
  const z3 = mod((y1 + z1) * (y1 + z1) - gamma - delta, P);
  const y3 = mod(alpha * (4n * beta - x3) - 8n * gamma * gamma, P);
  return [x3, y3, z3];
}

function add(p1: Jacobian, p2: Jacobian): Jacobian {
  const [x1, y1, z1] = p1, [x2, y2, z2] = p2;
  if (z1 === 0n) return p2;
  if (z2 === 0n) return p1;
  const z1z1 = (z1 * z1) % P, z2z2 = (z2 * z2) % P;
  const u1 = (x1 * z2z2) % P, u2 = (x2 * z1z1) % P;
  const s1 = (y1 * z2 * z2z2) % P, s2 = (y2 * z1 * z1z1) % P;
  if (u1 === u2) return s1 === s2 ? double(p1) : [1n, 1n, 0n];
  const h = mod(u2 - u1, P), r = mod(s2 - s1, P);
  const hh = (h * h) % P, hhh = (h * hh) % P, v = (u1 * hh) % P;
  const x3 = mod(r * r - hhh - 2n * v, P);
  const y3 = mod(r * (v - x3) - s1 * hhh, P);
  return [x3, y3, (h * z1 * z2) % P];
}

/** True when signature (r || s) is a valid ECDSA P-384 signature with SHA-384 over message under publicKey
 *  (0x04 || X || Y); false for every other input. */
export function p384Verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  const point = p384PublicKey(publicKey), pair = p384Signature(signature);
  if (point === null || pair === null) return false;
  const [r, s] = pair;
  const e = big(createHash("sha384").update(message).digest());
  const w = inverse(s, N);
  const u1 = (e * w) % N, u2 = (r * w) % N;
  const g: Jacobian = [G[0], G[1], 1n], q: Jacobian = [point[0], point[1], 1n];
  const both = add(g, q);
  let total: Jacobian = [1n, 1n, 0n];
  const bits = Math.max(u1.toString(2).length, u2.toString(2).length);
  for (let bit = BigInt(bits - 1); bit >= 0n; bit--) {
    total = double(total);
    const a = (u1 >> bit) & 1n, b = (u2 >> bit) & 1n;
    if (a && b) total = add(total, both);
    else if (a) total = add(total, g);
    else if (b) total = add(total, q);
  }
  const [x, , z] = total;
  if (z === 0n) return false;
  return ((x * inverse((z * z) % P, P)) % P) % N === r;
}

// --- the key rule and the key file of version 1 ------------------------------------------------------------------------

/** null when the entry lets its key sign the record at `occurred` and be verified at `instant`, else the first refusal
 *  in V1_KEY_RULE's order. A member written as null and an absent one are alike. */
export function v1KeyStanding(entry: unknown, occurred: string | null, instant: string): string | null {
  if (!V1_ALGORITHMS.includes(member(entry, "algorithm") as string)) return "key_algorithm_not_v1";
  const status = member(entry, "status");
  const signUntil = member(entry, "sign_until") ?? null, verifyUntil = member(entry, "verify_until") ?? null;
  if (status === "compromised" || status === "revoked") return "key_revoked";
  if ((status !== "active" && status !== "retired") || (status === "retired" && signUntil === null)) return "key_status_unusable";
  const validFrom = v1Instant(member(entry, "valid_from"));
  const signsUntil = signUntil === null ? null : v1Instant(signUntil);
  const verifiesUntil = verifyUntil === null ? null : v1Instant(verifyUntil);
  if (validFrom === null || (signUntil !== null && signsUntil === null) || (verifyUntil !== null && verifiesUntil === null)
    || (verifyUntil !== null && signUntil === null) || (verifiesUntil !== null && verifiesUntil < (signsUntil as string))) {
    return "key_window_unreadable";
  }
  if (occurred === null) return "signed_instant_unreadable";
  if (occurred < validFrom || (signsUntil !== null && occurred >= signsUntil)) return "key_not_valid_at_signing";
  if (verifiesUntil !== null && instant >= verifiesUntil) return "key_verification_ended";
  return null;
}

/** null when an entry of a key file of version 1 is one this file reads, else what fails, in words. */
export function v1EntryFormFault(item: unknown): string | null {
  if (!isPlainObject(item)) return "is not an object";
  if (!["key_id", "algorithm", "public_key_fingerprint"].every((name) => typeof member(item, name) === "string")) {
    return "has no key_id, algorithm or public_key_fingerprint that is text";
  }
  if (member(item, "key_id") === "") return "has a key_id that is the empty text, which names no key";
  const raw = b64strict(member(item, "public_key"));
  if (raw === null) return "has no public_key that is canonical base64";
  if (member(item, "public_key_fingerprint") !== sha384hex(raw)) return "does not hash to its own public_key_fingerprint (the SHA-384 of its public_key)";
  const algorithm = member(item, "algorithm");
  if ((algorithm === "mldsa87" && raw.length !== MLDSA87_PUBLIC_BYTES) || (algorithm === "ecdsa_p384" && p384PublicKey(raw) === null)
    || (algorithm === "ed25519" && raw.length !== ED25519_PUBLIC_BYTES)) {
    return `does not hold the raw form of an ${algorithm} key`;
  }
  return null;
}

export type V1Verdict = { code: string | null; why: string; lines: string[] };

/** The verdict on a record of version 1 (THE ORDER, the header): code null when it verifies under `floor` and the key
 *  file `keyFile` (its parsed JSON) at `instant`, else the first refusal. Throws on a floor that is not nss or
 *  commercial and on an instant that is not one (the caller's arguments, judged before anything is). */
export function judgeV1(record: unknown, keyFile: unknown, floor: string, instant: string): V1Verdict {
  if (!own(FLOORS, floor)) throw new Error("floor must be nss or commercial");
  if (v1Instant(instant) === null) throw new Error("the instant of verification must be one instant of the form YYYY-MM-DDTHH:MM:SSZ");
  const refuse = (code: string, why: string): V1Verdict => ({ code, why, lines: [] });
  const payload = member(record, "signed_payload"), receiptHash = member(record, "receipt_hash"), lines = member(record, "signatures");
  if (typeof payload !== "string" || typeof receiptHash !== "string" || !Array.isArray(lines)
    || Object.keys(record as object).sort().join("\n") !== [...V1_ENVELOPE].sort().join("\n")
    || !lines.every((line) => isPlainObject(line) && Object.keys(line as object).sort().join("\n") === [...V1_LINE].sort().join("\n")
      && V1_LINE.every((n) => typeof member(line, n) === "string"))
    || new Set(lines.map((line) => JSON.stringify([member(line, "key_id"), member(line, "algorithm")]))).size !== lines.length) {
    return refuse("envelope_malformed", "not an envelope of exactly signed_payload (text), receipt_hash (text) and signatures (a list of lines whose key_id, algorithm and signature are text): the envelope is closed, and a member beside the three is no part of the record");
  }
  // a text that holds an unpaired surrogate has no UTF-8 bytes: its hash cannot be the receipt_hash's
  if (!payload.isWellFormed()) return refuse("receipt_hash_mismatch", "the signed_payload holds an unpaired surrogate: it has no UTF-8 bytes");
  const signedBytes = Buffer.from(payload, "utf8");
  if (sha384hex(signedBytes) !== receiptHash) return refuse("receipt_hash_mismatch", "the receipt_hash is not the SHA-384 of the signed bytes");
  const entries = member(keyFile, "entries");
  if (!Array.isArray(entries)) return refuse("registry_missing_key", "the key file of version 1 carries no entries list");
  let signed: unknown = null;
  try {
    signed = parseBounded(payload);
  } catch {
    signed = null;
  }
  const occurred = v1Instant(member(signed, "occurred_at"));
  const required = FLOORS[floor], verified: string[] = [], report: string[] = [];
  for (const [index, line] of (lines as Record<string, string>[]).entries()) {
    const keyId = line.key_id, algorithm = line.algorithm;
    const shown = `line ${index + 1} (key_id ${JSON.stringify(keyId).slice(0, 128)}, ${JSON.stringify(algorithm).slice(0, 64)})`;
    const named = keyId === "" ? [] : entries.filter((e) => member(e, "key_id") === keyId);
    if (named.length === 0) {
      report.push(`${shown}: not looked at`);
      continue;
    }
    if (named.length > 1) return refuse("registry_duplicate_key", `${shown}: the key file names its key_id ${named.length} times`);
    const entry = named[0];
    if (!V1_KNOWN.includes(algorithm)) return refuse("line_algorithm_unknown", `${shown} names an algorithm this verifier does not know`);
    if (algorithm !== member(entry, "algorithm")) return refuse("line_algorithm_mismatch", `${shown} names an algorithm that is not its key's`);
    if (!V1_ALGORITHMS.includes(algorithm)) return refuse("key_algorithm_not_v1", `${shown} is under a key of an algorithm that signs no record of version 1`);
    if (!required.includes(algorithm)) {
      report.push(`${shown}: not looked at: the floor ${floor} rests on ${required.join(" and ")}`);
      continue;
    }
    const rawKey = b64strict(member(entry, "public_key"));
    const group = [entry, ...entries.filter((e) => isPlainObject(e) && e !== entry && rawKey !== null && b64strict(member(e, "public_key"))?.equals(rawKey))];
    const reasons = group.map((e) => v1KeyStanding(e, occurred, instant)).filter((r): r is string => r !== null);
    if (reasons.length) {
      const reason = reasons.reduce((a, b) => (V1_KEY_RULE.indexOf(a) <= V1_KEY_RULE.indexOf(b) ? a : b));
      return refuse(reason, `${shown}: the key rule of version 1 refuses its key (${reason})`);
    }
    if (rawKey === null) return refuse("public_key_malformed", `${shown}: the key's public_key is not canonical base64`);
    if (member(entry, "public_key_fingerprint") !== sha384hex(rawKey)) return refuse("key_fingerprint_mismatch", `${shown}: the key's public_key does not hash to its fingerprint`);
    if (algorithm === "mldsa87" ? rawKey.length !== MLDSA87_PUBLIC_BYTES : p384PublicKey(rawKey) === null) {
      return refuse("public_key_malformed", `${shown}: the key's public_key is not the raw form of ${algorithm}`);
    }
    for (const [n, other] of entries.entries()) {
      const fault = other === entry ? null : v1EntryFormFault(other);
      if (fault !== null) return refuse("key_file_malformed", `${shown}: the key file's entry ${n} ${fault}: the key file is one trust root, refused as a whole`);
    }
    const rawSignature = b64strict(line.signature);
    if (rawSignature === null || (algorithm === "mldsa87" ? rawSignature.length !== MLDSA87_SIGNATURE_BYTES : p384Signature(rawSignature) === null)) {
      return refuse("signature_malformed", `${shown}: the signature is not the form of ${algorithm}`);
    }
    if (signedBytes.length > V1_SIGNED_BYTES_BOUND) {
      return refuse("signed_bytes_over_bound", `${shown}: the signed bytes are ${signedBytes.length} bytes; a record of version 1 signs at most ${V1_SIGNED_BYTES_BOUND}`);
    }
    const valid = algorithm === "mldsa87" ? verifyMldsa87(rawKey, rawSignature, signedBytes) : p384Verify(rawSignature, signedBytes, rawKey);
    if (!valid) return refuse("signature_invalid", `${shown}: the signature does not check out against the key file's public key`);
    verified.push(algorithm);
    report.push(`${shown}: VALID`);
  }
  const missing = required.filter((name) => !verified.includes(name));
  if (missing.length) {
    return refuse("required_line_missing", `the floor ${floor} requires a line that verifies for each of ${required.join(", ")}, and the record has none for ${missing.join(", ")}`);
  }
  return { code: null, why: "", lines: report };
}

// THE FAMILY and THE AUTHORITY GROUP of a record of version 1: the two rules every reader of one holds alike, under
// lab-verify's codes (the offline verifier kit's lab-verify; requisition-aws verify_chain.py holds the same text). A
// record whose signatures verify is still refused when its signed schema_version is not requisition.receipt.v1, its
// receipt_type is not one of the record kinds of version 1 (V1_KINDS, a closed list: an unknown or misspelt kind is not
// of the family) or its metadata.profile is not production (lab_record_family_unsupported); and when the authority
// group it states is not the record format's (lab_authority_group_inconsistent): the statement and the allow decision
// carry the whole group (V1_GROUP) and it meets the consistency table (v1GroupFault: the hands each approval_rule
// requires, V1_RULE_HANDS; record_only signs no sanctioner under an assumed or observation basis; self_authorized seats
// the requester, a human, alone under an assumed basis; one_approver seats one sanctioner and two_person two distinct
// ones, never the requester, under a given basis whose ref is an id; one approval record (96 lower-case hex) and one
// approver_authenticators entry per seat; the approval records distinct); any other record, and a deny decision,
// carries no member of it; no record carries hands_evidence; a statement signs no verdict and a decision the verdict
// allow or deny. test/record-v1.test.ts holds v1GroupFault to the issuing system's own answer on every group of the
// vectors' bank (authority_groups), and both rules to every forged record of the vectors (forged_records).
export const V1_KINDS: readonly string[] = [
  "requisition.act_type.v1", "requisition.approval.v1", "requisition.authenticator_allow_list.v1",
  "requisition.caller_grant.v1", "requisition.decision.v1", "requisition.log.key_transition.v1",
  "requisition.outcome.v1", "requisition.passkey_enrolment.v1", "requisition.refusal.v1", "requisition.statement.v1",
  "requisition.use.v1", "requisition.window_rule.v1",
];
export const V1_SCHEMA = "requisition.receipt.v1";
export const V1_PROFILE = "production";
export const V1_AUTHORITY_KINDS: readonly string[] = ["requisition.statement.v1", "requisition.decision.v1"];
/** The verdicts each kind signs: a decision allow or deny, the window ledger's refusal refuse; no other kind signs one. */
export const V1_VERDICTS: Readonly<Record<string, readonly string[]>> = {
  "requisition.decision.v1": ["allow", "deny"],
  "requisition.refusal.v1": ["refuse"],
};
export const V1_GROUP: readonly string[] = ["approval_rule", "authority_basis", "requester", "sanctioners", "approval_records",
  "approver_authenticators", "hands"];
export const V1_RULE_HANDS: Readonly<Record<string, string>> = {
  record_only: "no-person", self_authorized: "one-person", one_approver: "one-person", two_person: "two-account, two-passkey",
};
export const V1_BASIS_KINDS: readonly string[] = ["given", "assumed", "observation"];
export const V1_PRINCIPAL_TYPES: readonly string[] = ["human", "service", "device", "agent", "workload"];
export const V1_AUTHENTICATOR_CLASSES: readonly string[] = ["fips_attested", "attested", "unattested"];

const has = (o: Record<string, unknown>, name: string): boolean => Object.prototype.hasOwnProperty.call(o, name);
const isId = (v: unknown): boolean => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const isHash = (v: unknown): boolean => typeof v === "string" && /^[0-9a-f]{96}$/.test(v);
const isRef = (v: unknown): boolean => typeof v === "string" && v.length >= 1 && v.length <= 128 && /^[\x20-\x7e]+$/.test(v);
const keysAre = (o: Record<string, unknown>, names: string[]): boolean =>
  JSON.stringify(Object.keys(o).sort()) === JSON.stringify(names);
const show = (v: unknown): string => String(v).slice(0, 64);

/** THE FAMILY of a record of version 1 (above): null when it is of the family, else what is not. */
export function v1FamilyFault(signed: Record<string, unknown>, md: Record<string, unknown>): string | null {
  if (signed.schema_version !== V1_SCHEMA || typeof signed.receipt_type !== "string" || !V1_KINDS.includes(signed.receipt_type)
      || md.profile !== V1_PROFILE) {
    return `the record of version 1 is of a family this reader does not read (signed schema_version ${show(signed.schema_version)}, receipt_type ${show(signed.receipt_type)}, profile ${show(md.profile)}): it is not judged`;
  }
  return null;
}

/** THE AUTHORITY GROUP's consistency table over a group's members (above): null when it holds, else what does not. */
export function v1GroupFault(group: Record<string, unknown>): string | null {
  const rule = group.approval_rule, basis = group.authority_basis, requester = group.requester, hands = group.hands;
  const seats = group.sanctioners, records = group.approval_records, classes = group.approver_authenticators;
  if (!(typeof rule === "string" && has(V1_RULE_HANDS, rule) && typeof hands === "string" && V1_RULE_HANDS[rule] === hands)) {
    return `its hands ${show(hands)} is not the hands its approval_rule ${show(rule)} requires`;
  }
  if (!(isPlainObject(basis) && keysAre(basis, ["kind", "ref"]) && typeof basis.kind === "string"
        && V1_BASIS_KINDS.includes(basis.kind) && isRef(basis.ref))) return "its authority_basis is not {kind, ref} of a known kind";
  if (!(isPlainObject(requester) && keysAre(requester, ["id", "type", "user_id"]) && typeof requester.type === "string"
        && V1_PRINCIPAL_TYPES.includes(requester.type) && typeof requester.id === "string" && requester.id !== ""
        && (requester.user_id === null || isId(requester.user_id)))) return "its requester is not {type, id, user_id} of a known type";
  if (!(Array.isArray(seats) && Array.isArray(records) && Array.isArray(classes) && records.length === seats.length
        && classes.length === seats.length && seats.every(isId) && records.every(isHash)
        && classes.every((c) => typeof c === "string" && V1_AUTHENTICATOR_CLASSES.includes(c)))) {
    return "its sanctioners, approval_records and approver_authenticators are not one entry per seat, each of its form";
  }
  if (new Set(records).size !== records.length) return "two of its seats name one approval record";
  const user = requester.user_id;
  const seated = typeof user === "string" && seats.includes(user);
  const given = basis.kind === "given" && isId(basis.ref);
  let held: boolean;
  if (rule === "record_only") held = seats.length === 0 && (basis.kind === "assumed" || basis.kind === "observation");
  else if (rule === "self_authorized") held = requester.type === "human" && typeof user === "string" && seats.length === 1 && seats[0] === user && basis.kind === "assumed";
  else if (rule === "one_approver") held = seats.length === 1 && given && !seated;
  else held = seats.length === 2 && seats[0] !== seats[1] && given && !seated;
  return held ? null : `its seats and basis are not what its approval_rule ${show(rule)} requires`;
}

/** THE AUTHORITY GROUP of a record of version 1 of the family (above): null when it holds, else what does not. */
export function v1AuthorityFault(signed: Record<string, unknown>, md: Record<string, unknown>): string | null {
  if (has(md, "hands_evidence")) return "it carries hands_evidence, a member no record signs";
  const kind = signed.receipt_type, verdict = md.verdict;
  // a member verdict is signed by its kind only (V1_VERDICTS): a refusal or an outcome that signs "allow" is no allow
  const verdicts: readonly string[] = typeof kind === "string" && own(V1_VERDICTS, kind) ? V1_VERDICTS[kind]! : [];
  if (verdicts.length > 0 && !verdicts.includes(verdict as string)) return `a ${show(kind)} signs the verdict ${verdicts.join(" or ")}, and it signs ${show(verdict)}`;
  if (verdicts.length === 0 && has(md, "verdict")) return `a ${show(kind)} signs no verdict (a decision and a refusal do), and it signs ${show(verdict)}`;
  const authority = kind === V1_AUTHORITY_KINDS[0] || (kind === V1_AUTHORITY_KINDS[1] && verdict === "allow");
  const present = V1_GROUP.filter((name) => has(md, name));
  if (!authority) {
    return present.length === 0 ? null
      : `an evidence record (a ${show(kind)}${verdict === "deny" ? " whose verdict is deny" : ""}) signs no member of the authority group, and it signs ${present.join(", ")}`;
  }
  const missing = V1_GROUP.filter((name) => !has(md, name));
  if (missing.length) return `an authority record carries the whole authority group, and it lacks ${missing.join(", ")}`;
  return v1GroupFault(md);
}
