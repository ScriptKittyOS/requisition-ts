// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The lab key file and in-process signature checks: a port of requisition-aws requisition_aws/keys.py. A lab record
// is the four-field envelope {signature, key_id, signed_payload, receipt_hash}; the signature covers the UTF-8
// bytes of signed_payload. A raw key whose length or public_key_fingerprint does not match is skipped; a key id
// twice is an error. Ed25519 by node:crypto; ML-DSA-87 by src/pq.ts.
// THE KEY RULE (the issuing server's key rule is its text and test/vectors/key_rule_vectors.v1.json its
// vectors, run against every verifier): for a record whose signed `occurred_at` is T and a key entry E, in this
// order: status compromised/revoked -> key_revoked; status not active/retired (or retired with no valid_to) ->
// key_status_unusable; valid_from/valid_to unreadable -> key_window_unreadable; T unreadable ->
// signed_instant_unreadable; not valid_from <= T < valid_to (null: open) -> key_not_valid_at_signing; an accepted
// signers set is given and E.signer is not in it -> signer_not_accepted. Otherwise the signature is checked.
// `check` returns the reason (or unknown_key / signature_invalid / key_file_unreadable); `verify` is `check === null`.
// As requisition-aws keys.ed25519_key_acceptable (both sides agree): an Ed25519 key that is small-order or not a canonical
// point encoding is skipped at load (decoded by @noble/curves 2.4.0, strict, not ZIP-215).
// LIMIT (keys.py's): a key fetched from the lab is served by the lab, not a trust root: pin the file.

import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519.js";
import { configSeconds } from "./config.ts";
import { parseBounded } from "./json.ts";
import { MLDSA87_PUBLIC_BYTES, ensureTree, verifyMldsa87 } from "./pq.ts";
import { isPlainObject, sha256hex } from "./util.ts";

export const ED25519 = "ed25519";
export const MLDSA87 = "mldsa87";
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

export type Envelope = { signature: string; key_id: string; signed_payload: string; receipt_hash: string };

export class KeyFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KeyFileError";
  }
}

/** Python's base64.b64decode(validate=True): the alphabet with correct padding only; null otherwise. */
export function b64strict(value: unknown): Buffer | null {
  if (typeof value !== "string" || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) return null;
  const out = Buffer.from(value, "base64");
  return out.toString("base64") === value ? out : null;
}

/** Ed25519 by node:crypto over a raw 32-byte key, no screening (the parity surface with Python's cryptography). */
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

/** Exactly `YYYY-MM-DDTHH:MM:SSZ` (ASCII digits only), the one spelling every verifier accepts. */
function isInstant(value: unknown): value is string {
  if (typeof value !== "string" || value.length !== 20) return false;
  for (let i = 0; i < 20; i++) {
    const c = value[i], m = INSTANT_SHAPE[i];
    if (m === "d" ? !(c >= "0" && c <= "9") : c !== m) return false;
  }
  return true;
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

function occurredAtOf(envelope: unknown): unknown {
  if (!isPlainObject(envelope) || typeof envelope.signed_payload !== "string") return null;
  try {
    const signed = parseBounded(envelope.signed_payload);
    return isPlainObject(signed) ? signed.occurred_at : null;
  } catch {
    return null;
  }
}

type Parsed = { ed: Map<string, Buffer>; ml: Map<string, Buffer>; meta: Map<string, KeyMeta> };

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
  const ed = new Map<string, Buffer>(), ml = new Map<string, Buffer>(), meta = new Map<string, KeyMeta>();
  for (const entry of entries) {
    if (!isPlainObject(entry) || (entry.algorithm !== ED25519 && entry.algorithm !== MLDSA87)) continue;
    const pq = entry.algorithm === MLDSA87;
    const keyId = entry.key_id;
    if (typeof keyId !== "string") continue;
    const raw = b64strict(entry.public_key);
    if (raw === null) continue;
    if (raw.length !== (pq ? MLDSA87_PUBLIC_BYTES : 32) || sha256hex(raw) !== entry.public_key_fingerprint) continue;
    if (!pq && !ed25519KeyAcceptable(raw)) continue;
    if (ed.has(keyId) || ml.has(keyId)) throw new KeyFileError(`key file names ${JSON.stringify(keyId)} twice`);
    (pq ? ml : ed).set(keyId, raw);
    meta.set(keyId, { status: entry.status, valid_from: entry.valid_from, valid_to: entry.valid_to, signer: entry.signer });
  }
  return { ed, ml, meta };
}

export type KeyRegistryOptions = { acceptSigners?: Iterable<string> | null };
export type KeyFileOptions = KeyRegistryOptions & { maxAgeSeconds?: number; clock?: () => number };

function signersOf(accept: Iterable<string> | null | undefined): ReadonlySet<string> | null {
  if (accept === null || accept === undefined) return null;
  if (typeof accept === "string") throw new KeyFileError("acceptSigners is a set of signer labels, not a string");
  const signers = new Set(accept);
  if (signers.size === 0) throw new KeyFileError("accept_signers is empty: an empty accepted-signers set is a configuration error, never 'any'");
  return signers;
}

export class KeyRegistry {
  private ed: Map<string, Buffer>;
  private ml: Map<string, Buffer>;
  private meta: Map<string, KeyMeta>;
  readonly acceptSigners: ReadonlySet<string> | null;
  private source: { path: string; maxAge: number; clock: () => number; stamp: string | null; loadedAt: number; failed: string | null } | null = null;

  constructor(entries: Map<string, Buffer>, mldsa87: Map<string, Buffer> = new Map(), meta: Map<string, KeyMeta> = new Map(), o: KeyRegistryOptions = {}) {
    this.ed = entries; // a key with no meta has no standing: refused (default deny)
    this.ml = mldsa87;
    this.meta = meta;
    this.acceptSigners = signersOf(o.acceptSigners);
  }

  static fromBytes(data: Buffer | string, o: KeyRegistryOptions = {}): KeyRegistry {
    const p = parseKeyFile(data);
    return new KeyRegistry(p.ed, p.ml, p.meta, o);
  }

  /** The key file read from `path`, re-read when its mtime, size or inode changes and at the latest every
   * `maxAgeSeconds`, so a retirement or revocation reaches a running gate. A file that cannot be read or
   * parsed on a re-read fails CLOSED (every check answers key_file_unreadable) until a good read. */
  static fromFile(path: string, o: KeyFileOptions = {}): KeyRegistry {
    const maxAge = o.maxAgeSeconds ?? 300;
    if (!(maxAge > 0)) throw new KeyFileError("maxAgeSeconds must be positive");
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
      this.ed = p.ed; this.ml = p.ml; this.meta = p.meta; src.failed = null;
    } catch (error: any) {
      src.failed = String(error?.message ?? error);
      this.ed = new Map(); this.ml = new Map(); this.meta = new Map();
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

  /** True when the pinned file holds an ML-DSA-87 key of the SAME signer as the record's key that was usable at the
   * record's signed instant: the file says this signer signs post-quantum, whatever the record's own `cosign`
   * member claims. */
  pqExpected(envelope: unknown): boolean {
    this.refresh();
    const keyId = isPlainObject(envelope) ? envelope.key_id : undefined;
    const mine = typeof keyId === "string" ? this.meta.get(keyId) : undefined;
    const at = occurredAtOf(envelope);
    if (mine === undefined || at === null || at === undefined) return false;
    for (const [id, m] of this.meta) if (this.ml.has(id) && m.signer === mine.signer && keyStanding(m, at) === null) return true;
    return false;
  }

  /** null when the record's signature verifies under a key the rule lets sign at its signed instant, else the reason. */
  check(envelope: unknown): string | null {
    this.refresh();
    if (this.source !== null && this.source.failed !== null) return "key_file_unreadable";
    if (!isPlainObject(envelope) || typeof envelope.key_id !== "string" || typeof envelope.signed_payload !== "string") return "signature_invalid";
    const mlRaw = this.ml.get(envelope.key_id);
    const edRaw = this.ed.get(envelope.key_id);
    if (mlRaw === undefined && edRaw === undefined) return "unknown_key";
    const reason = keyStanding(this.meta.get(envelope.key_id) ?? { status: null, valid_from: null, valid_to: null, signer: null }, occurredAtOf(envelope), this.acceptSigners);
    if (reason !== null) return reason;
    const signature = b64strict(envelope.signature);
    if (signature === null) return "signature_invalid";
    const message = Buffer.from(envelope.signed_payload, "utf8");
    const ok = mlRaw !== undefined ? verifyMldsa87(mlRaw, signature, message) : ed25519SignatureCanonical(signature) && ed25519Verify(edRaw!, signature, message);
    return ok ? null : "signature_invalid";
  }

  verify(envelope: unknown): boolean {
    return this.check(envelope) === null;
  }
}

/** The proxy's key configuration (`requisition.keys_file` and its siblings): `accept_signers` defaults to ["kms"] (KMS
 * custody bounds what verifies; "any" lifts it; an empty list is refused) and `keys_max_age_seconds` to 300 (a finite
 * number above zero; anything else is a ConfigError, src/config.ts). */
export function keysFromConfig(r: { keys_file?: string; accept_signers?: unknown; keys_max_age_seconds?: number }): KeyRegistry {
  if (!r.keys_file) throw new KeyFileError("requisition.keys_file is required: an unchecked allow is never forwarded");
  let accept: string[] | null;
  if (r.accept_signers === undefined) accept = ["kms"];
  else if (r.accept_signers === "any") accept = null;
  else if (Array.isArray(r.accept_signers) && r.accept_signers.length > 0 && r.accept_signers.every((x) => typeof x === "string" && x !== "")) accept = r.accept_signers as string[];
  else throw new KeyFileError('requisition.accept_signers is a non-empty list of signer labels, or "any"');
  const maxAgeSeconds = configSeconds(r as Record<string, unknown>, "requisition", "keys_max_age_seconds", 300);
  return KeyRegistry.fromFile(r.keys_file, { acceptSigners: accept, maxAgeSeconds });
}
