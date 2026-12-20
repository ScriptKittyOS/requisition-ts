// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The lab key file and in-process signature checks: a port of requisition-aws requisition_aws/keys.py. A lab record
// is the four-field envelope {signature, key_id, signed_payload, receipt_hash}; the signature covers the UTF-8
// bytes of signed_payload. Ed25519 by node:crypto; ML-DSA-87 by src/pq.ts.
// THE KEY ENTRY FORM (every signature check here): an entry's public_key is read as canonical padded base64 only (b64strict:
// any other spelling has no bytes), and its public_key_fingerprint must be present and be the lower-case hex SHA-256 of
// those bytes. An entry that fails it is held, not skipped: a record of that key id is refused key_fingerprint_mismatch
// (key_public_key_malformed for a key of the wrong length, key_not_prime_order for an Ed25519 key that is not a canonical
// prime-order point), never answered as an unknown key. A key id named by two entries is an error (KeyFileError).
// A signature that is not canonical base64 of the algorithm's length (64 bytes, ML-DSA-87's 4,627) is signature_malformed;
// one of that form that does not verify is signature_invalid.
// THE KEY RULE (the issuing server's key rule is its text and test/vectors/key_rule_vectors.v1.json its
// vectors, run against every verifier): for a record whose signed `occurred_at` is T and a key entry E, in this
// order: status compromised/revoked -> key_revoked; status not active/retired (or retired with no valid_to) ->
// key_status_unusable; valid_from/valid_to unreadable -> key_window_unreadable; T unreadable ->
// signed_instant_unreadable; not valid_from <= T < valid_to (null: open) -> key_not_valid_at_signing; an accepted
// signers set is given and E.signer is not in it -> signer_not_accepted. ONE PUBLIC KEY, ONE STANDING: the rule is
// applied to every held entry whose public key is the record's entry's (keyStandingOfEntries), and the first refusal in
// the rule's order is the answer, so one public key under two ids takes the strictest standing of its entries (a
// revoked, compromised or retired entry beats an active one; the narrower window holds). THE KEY FILE IS ONE TRUST ROOT
// (default deny): once the record's own entry is held, every other entry of the key file must pass its own form (an
// object; a key_id that is text; a public_key that is canonical base64 of its algorithm's length; a
// public_key_fingerprint that is the SHA-256 of those bytes; a valid_from that is an instant and a valid_to that is null
// or an instant), else the record is refused key_file_malformed: no entry is dropped in silence, so a compromised entry
// in a form this file does not read never leaves its key's standing. THE KEY ID IS BOUND: where the
// signed metadata names a key_id, the envelope's key_id must be that text (key_id_mismatch); a co-signature is bound by
// its caller to the signed cosign.key_id instead (check(cos, { cosignature: true })). Otherwise the signature is checked.
// `check` returns the reason (or registry_missing_key, an entry-form reason, key_file_malformed, signature_malformed,
// signature_invalid, key_file_unreadable); `verify` is `check === null`.
// As requisition-aws keys.ed25519_key_acceptable (both sides agree): an Ed25519 key that is small-order or not a canonical
// point encoding is skipped at load (decoded by @noble/curves 2.4.0, strict, not ZIP-215).
// THE KEY FILE FORM, before any record is checked: every object element of `entries` names its algorithm exactly
// "ed25519" or "mldsa87"; a file with any other is not read (KeyFileError, code key_algorithm_unknown, naming the entry).
// An element that is not an object fails its own form (THE KEY FILE IS ONE TRUST ROOT). A KeyFileError carries a code: key_file_unreadable, key_algorithm_unknown,
// registry_duplicate_key, key_config_invalid.
// THE POST-QUANTUM EXPECTATION (pqExpected) comes from the pinned file alone: it is true when the file holds at least one
// object entry whose algorithm is "mldsa87", whatever that entry's signer, status, window or form, and whatever the record
// claims. A caller that pins an ML-DSA-87 key and accepts Ed25519-only records says so (allowClassicalOnly).
// ONE DEFAULT ACCEPT SET (keys.py's): the constructor, fromBytes and fromFile accept the signer "kms" alone unless given
// `acceptSigners` (since 0.3.0; before, their default was every signer), so a development key's record is refused
// signer_not_accepted; `acceptSigners: null` accepts every signer, explicitly. A pass is a KMS pass only when the
// record's signed metadata.signer is "kms" and every entry of the key file that holds the record's public key says
// signer "kms"; any other pass is a LAB PASS: `judge` answers it with `lab` true, `isLabRecord` says so of a record and
// `isLabKey` of a key id (true unless every entry that holds that key's public key says "kms"), and verifyRecord's
// result carries `lab`.
// LIMIT (keys.py's): a key fetched from the lab is served by the lab, not a trust root: pin the file.

import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { configSeconds, configSigners } from "./config.ts";
import { parseBounded } from "./json.ts";
import { MLDSA87_PUBLIC_BYTES, MLDSA87_SIGNATURE_BYTES, ensureTree, verifyMldsa87 } from "./pq.ts";
import { isPlainObject, sha256hex } from "./util.ts";

export const ED25519 = "ed25519";
export const MLDSA87 = "mldsa87";
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

export type Envelope = { signature: string; key_id: string; signed_payload: string; receipt_hash: string };

export class KeyFileError extends Error {
  /** key_file_unreadable | key_algorithm_unknown | registry_duplicate_key | key_config_invalid */
  readonly code: string;
  constructor(message: string, code = "key_file_unreadable") {
    super(message);
    this.name = "KeyFileError";
    this.code = code;
  }
}

/** Python's base64.b64decode(validate=True): the alphabet with correct padding only; null otherwise. */
export function b64strict(value: unknown): Buffer | null {
  if (typeof value !== "string" || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) return null;
  const out = Buffer.from(value, "base64");
  return out.toString("base64") === value ? out : null;
}

/** Ed25519 by node:crypto over a raw 32-byte key, no screening. Under a small-order or non-canonical key the answer differs
 * between Node versions, so a key is used only when `ed25519KeyAcceptable` accepts it. */
export function ed25519Verify(rawPublicKey: Uint8Array, signature: Uint8Array, message: Uint8Array): boolean {
  try {
    if (rawPublicKey.length !== 32) return false;
    const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(rawPublicKey)]), format: "der", type: "spki" });
    return cryptoVerify(null, message, key, signature);
  } catch {
    return false;
  }
}

/** A canonical encoding of a point of the PRIME-ORDER subgroup other than the identity ([L]P is the
 * identity). That refuses small-order, non-canonical and MIXED-order keys (a prime-order point plus a torsion point), on which
 * verifiers that reduce h mod L and verifiers that do not answer differently for one signature. An honest key a*B is prime order. */
export function ed25519KeyAcceptable(rawPublicKey: Uint8Array): boolean {
  const { ed25519 } = ensureTree(); // the pinned tree first (PinnedTreeChanged), outside the catch below
  try {
    if (rawPublicKey.length !== 32) return false;
    const point = ed25519.Point.fromBytes(Uint8Array.from(rawPublicKey), false);
    return !point.is0() && point.isTorsionFree();
  } catch {
    return false;
  }
}

const GROUP_ORDER_L = 2n ** 252n + 27742317777372353535851937790883648493n;

/** 64 bytes, R a canonical point encoding (the strict decode of a key) and S < L: the one signature encoding every verifier accepts. */
export function ed25519SignatureCanonical(signature: Uint8Array): boolean {
  const { ed25519 } = ensureTree(); // the pinned tree first (PinnedTreeChanged), outside the catch below
  try {
    if (signature.length !== 64) return false;
    ed25519.Point.fromBytes(Uint8Array.from(signature.subarray(0, 32)), false);
    let s = 0n;
    for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(signature[i]);
    return s < GROUP_ORDER_L;
  } catch {
    return false;
  }
}

const INSTANT_SHAPE = "dddd-dd-ddTdd:dd:ddZ";

/** Exactly `YYYY-MM-DDTHH:MM:SSZ` (ASCII digits only), the one spelling every verifier accepts, naming a real date and
 *  time (the record format specification, section 1.3): month 01 to 12, a day that month has in that year of the
 *  proleptic Gregorian calendar, hour 00 to 23, minute and second 00 to 59. A text of that form that names no real date
 *  or time (30 February, 24:00:00, a leap second) is not an instant, and is never compared as text. */
function isInstant(value: unknown): value is string {
  if (typeof value !== "string" || value.length !== 20) return false;
  for (let i = 0; i < 20; i++) {
    const c = value[i], m = INSTANT_SHAPE[i];
    if (m === "d" ? !(c >= "0" && c <= "9") : c !== m) return false;
  }
  const year = Number(value.slice(0, 4)), month = Number(value.slice(5, 7)), day = Number(value.slice(8, 10));
  if (month < 1 || month > 12 || Number(value.slice(11, 13)) > 23 || Number(value.slice(14, 16)) > 59 ||
      Number(value.slice(17, 19)) > 59) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  return day >= 1 && day <= [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]!;
}

export type KeyMeta = { status: unknown; valid_from: unknown; valid_to: unknown; signer: unknown };

/** THE KEY RULE (see the header): null when `entry` may be used for a record signed at `occurredAt`, else the reason. */
export function keyStanding(entry: KeyMeta, occurredAt: unknown, acceptSigners: ReadonlySet<string> | null = null): string | null {
  if (acceptSigners !== null && acceptSigners.size === 0) throw new Error("an empty accepted-signers set is a configuration error, never 'any'");
  const status = entry.status;
  if (status === "compromised" || status === "revoked") return "key_revoked";
  const validFrom = entry.valid_from, validTo = entry.valid_to ?? null;
  if ((status !== "active" && status !== "retired") || (status === "retired" && validTo === null)) return "key_status_unusable";
  if (!isInstant(validFrom) || (validTo !== null && !isInstant(validTo))) return "key_window_unreadable";
  if (!isInstant(occurredAt)) return "signed_instant_unreadable";
  if (occurredAt < validFrom || (validTo !== null && occurredAt >= validTo)) return "key_not_valid_at_signing";
  if (acceptSigners !== null && !(typeof entry.signer === "string" && acceptSigners.has(entry.signer))) return "signer_not_accepted";
  return null;
}

const KEY_RULE_ORDER = ["key_revoked", "key_status_unusable", "key_window_unreadable", "signed_instant_unreadable",
  "key_not_valid_at_signing", "signer_not_accepted"];

/** THE KEY RULE over every well-formed entry that holds one public key, the record's own entry among them: null when each
 *  lets the key sign at `occurredAt`, else the first reason in the rule's order (one public key, one standing: the
 *  strictest of its entries). */
export function keyStandingOfEntries(entries: KeyMeta[], occurredAt: unknown, acceptSigners: ReadonlySet<string> | null = null): string | null {
  const refused = entries.map((entry) => keyStanding(entry, occurredAt, acceptSigners)).filter((reason): reason is string => reason !== null);
  if (refused.length === 0) return null;
  return refused.reduce((first, reason) => (KEY_RULE_ORDER.indexOf(reason) < KEY_RULE_ORDER.indexOf(first) ? reason : first));
}

function signedOf(envelope: unknown): Record<string, unknown> | null {
  if (!isPlainObject(envelope) || typeof envelope.signed_payload !== "string") return null;
  try {
    const signed = parseBounded(envelope.signed_payload);
    return isPlainObject(signed) ? signed : null;
  } catch {
    return null;
  }
}

function occurredAtOf(envelope: unknown): unknown {
  const signed = signedOf(envelope);
  return signed === null ? null : signed.occurred_at;
}

/** True when the record's signed metadata names a key_id (whatever its value) that is not the envelope's key_id: the
 *  key_id is outside the signed bytes, and the signed one is the record's own (key_id_mismatch). */
export function signedKeyIdDiffers(envelope: unknown): boolean {
  const metadata = signedOf(envelope)?.metadata;
  return isPlainObject(metadata) && Object.prototype.hasOwnProperty.call(metadata, "key_id") && isPlainObject(envelope)
    && metadata.key_id !== envelope.key_id;
}

// `malformed`: the key id of every entry that fails its own form (THE KEY FILE IS ONE TRUST ROOT), or a fresh symbol for
// an entry with no key id that is text, so it is never the record's
type Parsed = { ed: Map<string, Buffer>; ml: Map<string, Buffer>; meta: Map<string, KeyMeta>; refused: Map<string, string>; pqDeclared: boolean; malformed: unknown[] };

const shown = (v: unknown): string => (v === undefined ? "absent" : JSON.stringify(v) ?? String(v));

/** THE KEY ENTRY FORM (see the header): the entry's raw key, or the reason a record of its key id is refused. */
function entryForm(entry: Record<string, unknown>, pq: boolean): { raw: Buffer } | { reason: string } {
  const raw = b64strict(entry.public_key);
  if (raw === null || typeof entry.public_key_fingerprint !== "string" || sha256hex(raw) !== entry.public_key_fingerprint) return { reason: "key_fingerprint_mismatch" };
  if (raw.length !== (pq ? MLDSA87_PUBLIC_BYTES : 32)) return { reason: "key_public_key_malformed" };
  if (!pq && !ed25519KeyAcceptable(raw)) return { reason: "key_not_prime_order" };
  return { raw };
}

/** EVERY status is held (with its window and signer): what a key may sign is the rule's, decided at `check`. */
function parseKeyFile(data: Buffer | string): Parsed {
  ensureTree(); // @noble/curves screens keys below; the pinned tree is checked first (PinnedTreeChanged)
  let parsed: unknown;
  try {
    parsed = parseBounded(data);
  } catch (error: any) {
    throw new KeyFileError(`key file is not JSON: ${error?.message ?? error}`);
  }
  const entries = isPlainObject(parsed) ? parsed.entries : undefined;
  if (!Array.isArray(entries)) throw new KeyFileError("key file has no entries list");
  // THE KEY FILE FORM (the header), over the whole file before any entry is read
  entries.forEach((entry, i) => {
    if (isPlainObject(entry) && entry.algorithm !== ED25519 && entry.algorithm !== MLDSA87) {
      throw new KeyFileError(`key file entry ${i} (${shown(entry.key_id)}) has algorithm ${shown(entry.algorithm)}: only "ed25519" and "mldsa87" are read`, "key_algorithm_unknown");
    }
  });
  const pqDeclared = entries.some((entry) => isPlainObject(entry) && entry.algorithm === MLDSA87);
  const ed = new Map<string, Buffer>(), ml = new Map<string, Buffer>(), meta = new Map<string, KeyMeta>(), refused = new Map<string, string>();
  const malformed: unknown[] = [];
  for (const entry of entries) {
    if (!isPlainObject(entry)) {
      malformed.push(Symbol("an entry that is not an object"));
      continue;
    }
    const pq = entry.algorithm === MLDSA87;
    const keyId = entry.key_id;
    if (typeof keyId !== "string") {
      malformed.push(Symbol("an entry with no key_id that is text"));
      continue;
    }
    if (ed.has(keyId) || ml.has(keyId) || refused.has(keyId)) throw new KeyFileError(`key file names ${JSON.stringify(keyId)} twice`, "registry_duplicate_key");
    const form = entryForm(entry, pq);
    if ("reason" in form) {
      refused.set(keyId, form.reason);
      // a key of the wrong form fails THE KEY FILE IS ONE TRUST ROOT; a well-formed Ed25519 key that is not a prime-order
      // point is a key check of its own (its records are refused key_not_prime_order), not a form of the file
      if (form.reason !== "key_not_prime_order") malformed.push(keyId);
      continue;
    }
    // the window's form: a record of this key id is told key_window_unreadable by the key rule, any other record of this
    // key file key_file_malformed
    const validTo = entry.valid_to ?? null;
    if (!isInstant(entry.valid_from) || (validTo !== null && !isInstant(validTo))) malformed.push(keyId);
    (pq ? ml : ed).set(keyId, form.raw);
    meta.set(keyId, { status: entry.status, valid_from: entry.valid_from, valid_to: entry.valid_to, signer: entry.signer });
  }
  return { ed, ml, meta, refused, pqDeclared, malformed };
}

export type KeyRegistryOptions = { acceptSigners?: Iterable<string> | null };
export type KeyFileOptions = KeyRegistryOptions & { maxAgeSeconds?: number; clock?: () => number };

/** ONE DEFAULT ACCEPT SET: the signers the constructors accept when they are given none. */
export const DEFAULT_ACCEPT_SIGNERS: ReadonlySet<string> = new Set(["kms"]);
const KMS_SIGNER = "kms";

function signersOf(accept: Iterable<string> | null | undefined): ReadonlySet<string> | null {
  if (accept === undefined) return DEFAULT_ACCEPT_SIGNERS;
  if (accept === null) return null;
  if (typeof accept === "string") throw new KeyFileError("acceptSigners is a set of signer labels, not a string", "key_config_invalid");
  const signers = new Set(accept);
  if (signers.size === 0) throw new KeyFileError("accept_signers is empty: an empty accepted-signers set is a configuration error, never 'any'", "key_config_invalid");
  return signers;
}

export class KeyRegistry {
  private ed: Map<string, Buffer>;
  private ml: Map<string, Buffer>;
  private meta: Map<string, KeyMeta>;
  private refused: Map<string, string>;
  private pqDeclared: boolean;
  private malformed: unknown[];
  readonly acceptSigners: ReadonlySet<string> | null;
  private source: { path: string; maxAge: number; clock: () => number; stamp: string | null; loadedAt: number; failed: string | null } | null = null;

  constructor(entries: Map<string, Buffer>, mldsa87: Map<string, Buffer> = new Map(), meta: Map<string, KeyMeta> = new Map(), o: KeyRegistryOptions = {},
    refused: Map<string, string> = new Map(), pqDeclared: boolean = mldsa87.size > 0, malformed: unknown[] = []) {
    this.ed = entries; // a key with no meta has no standing: refused (default deny)
    this.ml = mldsa87;
    this.meta = meta;
    this.refused = refused; // key id -> the KEY ENTRY FORM reason its records are refused with
    this.pqDeclared = pqDeclared; // the file holds an ML-DSA-87 entry (THE POST-QUANTUM EXPECTATION)
    this.malformed = malformed; // the entries that fail their own form (THE KEY FILE IS ONE TRUST ROOT)
    this.acceptSigners = signersOf(o.acceptSigners);
  }

  static fromBytes(data: Buffer | string, o: KeyRegistryOptions = {}): KeyRegistry {
    const p = parseKeyFile(data);
    return new KeyRegistry(p.ed, p.ml, p.meta, o, p.refused, p.pqDeclared, p.malformed);
  }

  /** The key file read from `path`, re-read when its mtime, size or inode changes and at the latest every
   * `maxAgeSeconds`, so a retirement or revocation reaches a running gate. A file that cannot be read or
   * parsed on a re-read fails CLOSED (every check answers key_file_unreadable) until a good read. */
  static fromFile(path: string, o: KeyFileOptions = {}): KeyRegistry {
    const maxAge = o.maxAgeSeconds ?? 300;
    if (!(maxAge > 0)) throw new KeyFileError("maxAgeSeconds must be positive", "key_config_invalid");
    const clock = o.clock ?? (() => Date.now() / 1000);
    const registry = KeyRegistry.fromBytes(readFileSync(path), o);
    registry.source = { path, maxAge, clock, stamp: KeyRegistry.stamp(path), loadedAt: clock(), failed: null };
    return registry;
  }

  private static stamp(path: string): string | null {
    try {
      const st = statSync(path, { bigint: true });
      return `${st.mtimeNs}:${st.size}:${st.ino}`;
    } catch {
      return null;
    }
  }

  private refresh(): void {
    const src = this.source;
    if (src === null) return;
    const stamp = KeyRegistry.stamp(src.path);
    if (stamp === src.stamp && src.clock() - src.loadedAt < src.maxAge) return;
    try {
      const p = parseKeyFile(readFileSync(src.path));
      this.ed = p.ed; this.ml = p.ml; this.meta = p.meta; this.refused = p.refused; this.pqDeclared = p.pqDeclared; this.malformed = p.malformed; src.failed = null;
    } catch (error: any) {
      src.failed = String(error?.message ?? error);
      this.ed = new Map(); this.ml = new Map(); this.meta = new Map(); this.refused = new Map(); this.malformed = [];
    }
    src.stamp = stamp;
    src.loadedAt = src.clock();
  }

  algorithm(keyId: string): "ed25519" | "mldsa87" | null {
    this.refresh();
    if (this.ed.has(keyId)) return ED25519;
    if (this.ml.has(keyId)) return MLDSA87;
    return null;
  }

  statusOf(keyId: string): string | null {
    this.refresh();
    const status = this.meta.get(keyId)?.status;
    return typeof status === "string" ? status : null;
  }

  /** THE POST-QUANTUM EXPECTATION (the header): true when the pinned file holds an ML-DSA-87 entry. Nothing of a record
   * enters it (not its signer, its signed instant or its `cosign` claim), nor the entry's signer, standing or window.
   * Holding an ML-DSA-87 key is enough on every construction path: no argument of the constructor leaves it off. */
  pqExpected(): boolean {
    this.refresh();
    return this.pqDeclared || this.ml.size > 0;
  }

  /** null when the record's signature verifies under a key the rule lets sign at its signed instant, else the reason.
   *  `cosignature`: the envelope is a co-signature over a record's bytes, whose key the caller binds to the signed
   *  cosign.key_id; the record's own metadata.key_id is then not its key's. */
  check(envelope: unknown, o: { cosignature?: boolean } = {}): string | null {
    this.refresh();
    if (this.source !== null && this.source.failed !== null) return "key_file_unreadable";
    if (!isPlainObject(envelope) || typeof envelope.key_id !== "string" || typeof envelope.signed_payload !== "string") return "signature_invalid";
    const mlRaw = this.ml.get(envelope.key_id);
    const edRaw = this.ed.get(envelope.key_id);
    if (mlRaw === undefined && edRaw === undefined) return this.refused.get(envelope.key_id) ?? "registry_missing_key";
    // THE KEY FILE IS ONE TRUST ROOT: another entry of the key file that fails its own form refuses the record
    const keyId = envelope.key_id;
    if (this.malformed.some((other) => other !== keyId)) return "key_file_malformed";
    // a text with an unpaired surrogate has no UTF-8 bytes: nothing was signed that it could be read back from
    if (!envelope.signed_payload.isWellFormed()) return "signed_payload_unreadable";
    // ONE PUBLIC KEY, ONE STANDING: every held entry of the same algorithm whose key is this entry's is judged
    const held = mlRaw !== undefined ? this.ml : this.ed, selected = (mlRaw ?? edRaw)!;
    const none: KeyMeta = { status: null, valid_from: null, valid_to: null, signer: null };
    const group = [...held.entries()].filter(([, raw]) => raw.equals(selected)).map(([keyId]) => this.meta.get(keyId) ?? none);
    const reason = keyStandingOfEntries(group, occurredAtOf(envelope), this.acceptSigners);
    if (reason !== null) return reason;
    if (o.cosignature !== true && signedKeyIdDiffers(envelope)) return "key_id_mismatch";
    const signature = b64strict(envelope.signature);
    if (signature === null || signature.length !== (mlRaw !== undefined ? MLDSA87_SIGNATURE_BYTES : 64)) return "signature_malformed";
    const message = Buffer.from(envelope.signed_payload, "utf8");
    const ok = mlRaw !== undefined ? verifyMldsa87(mlRaw, signature, message) : ed25519SignatureCanonical(signature) && ed25519Verify(edRaw!, signature, message);
    return ok ? null : "signature_invalid";
  }

  verify(envelope: unknown, o: { cosignature?: boolean } = {}): boolean {
    return this.check(envelope, o) === null;
  }

  /** True unless `keyId` is held and every held entry of the key file that holds its public key (the same algorithm, the
   *  same bytes: ONE PUBLIC KEY, ONE STANDING) says signer "kms": a pass under it is a lab pass. */
  isLabKey(keyId: unknown): boolean {
    this.refresh();
    if (typeof keyId !== "string") return true;
    const held = this.ml.has(keyId) ? this.ml : this.ed;
    const raw = held.get(keyId);
    if (raw === undefined) return true;
    return [...held.entries()].some(([other, otherRaw]) => otherRaw.equals(raw) && this.meta.get(other)?.signer !== KMS_SIGNER);
  }

  /** True unless the record is A KMS PASS's: its signed metadata.signer is "kms" and its key is not a lab key (isLabKey). */
  isLabRecord(envelope: unknown): boolean {
    if (!isPlainObject(envelope)) return true;
    const metadata = signedOf(envelope)?.metadata;
    const signer = isPlainObject(metadata) ? metadata.signer : undefined;
    return signer !== KMS_SIGNER || this.isLabKey(envelope.key_id);
  }

  /** `check`'s reason, and whether a pass is a lab pass (ONE DEFAULT ACCEPT SET, the header). */
  judge(envelope: unknown, o: { cosignature?: boolean } = {}): { reason: string | null; lab: boolean } {
    const reason = this.check(envelope, o);
    return { reason, lab: reason === null && this.isLabRecord(envelope) };
  }
}

/** The proxy's key configuration (`requisition.keys_file` and its siblings): `accept_signers` defaults to ["kms"] (KMS
 * custody bounds what verifies; "any" lifts it; an empty list is refused) and `keys_max_age_seconds` to 300 (a finite
 * number above zero; anything else is a ConfigError, src/config.ts). */
export function keysFromConfig(r: { keys_file?: string; accept_signers?: unknown; keys_max_age_seconds?: number }): KeyRegistry {
  if (!r.keys_file) throw new KeyFileError("requisition.keys_file is required: an unchecked allow is never forwarded", "key_config_invalid");
  let accept: string[] | null;
  try {
    accept = configSigners(r as Record<string, unknown>, "requisition", "accept_signers"); // the one reader (src/config.ts)
  } catch (error: any) {
    throw new KeyFileError(error?.message ?? 'requisition.accept_signers is a non-empty list of signer labels, or "any"', "key_config_invalid");
  }
  const maxAgeSeconds = configSeconds(r as Record<string, unknown>, "requisition", "keys_max_age_seconds", 300);
  return KeyRegistry.fromFile(r.keys_file, { acceptSigners: accept, maxAgeSeconds });
}
