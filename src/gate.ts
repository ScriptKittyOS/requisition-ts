// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The SDK flow (propose, awaitDecision, execute, reportOutcome, claim) and every check on Requisition's
// answers: a port of requisition-aws requisition_aws/gate.py, plus F1, the relying party's own memory: every
// signed record read, after its signature checks, enters the store's position memory (a different record
// at a held position: authority_equivocated), and `claim` is the one atomic claim (statement + the approval
// it names) before acting on an allow. Every failure is a RequisitionError: never act.
// The release (one approval, one effect, across instances): Requisition answers an exact retry of an execute with the
// same signed decision and the same `release_id`; only the unsigned member `replayed` changes from false to true
// (Requisition states the rule for a gate: pass a call through only on `replayed: false`). An allow leaves this
// gate only when this store holds its release, which it writes only from an answer that says `replayed` is exactly
// the boolean false (the first answer; this store's own later retry, `replayed: true`, finds it); anything else is
// ReleaseRefused. A second instance with its own store, sent the same bytes, gets `replayed: true`, holds no release,
// and never acts.
// WHEN the release is written: as soon as an allow's first answer is bound by the checks that read nothing (its
// envelope's receipt_hash is the SHA-256 of its signed bytes, the record type, the verdict and code, the members equal
// to the body sent, the signed exec_not_after, `replayed` exactly false, `release_id` the signed subject_id of a nonce
// claim, in the form Requisition issues them: a lower-case UUID), in ONE store transaction with the answer, and BEFORE
// the local steps that can fail for a while (the key file read, the co-signature, the position memory, the other store
// writes). A failure there fails the call closed; its retry, answered `replayed: true`, finds the release, and acts
// once the decision verifies. The release is keyed on the pair (`release_id`, the receipt hash of the decision that
// answer carried), and a release counts only for a fully checked decision with that same receipt hash (`release`).
// That gives nothing away: `replayed` is unsigned, so whoever can alter an answer can say `false` before or after the
// signature check alike. A forged first answer writes a row under its own receipt hash, which no genuine decision has:
// it is never read, and it does not stand in the way of the genuine first answer, which writes its own row. What an
// answer that does not verify can write is bounded: one row per answer read, keyed on a UUID and a SHA-256 (and the
// client reads no answer over MAX_ANSWER_BYTES).
// Exactly once: Requisition makes one nonce claim per (caller, nonce), signs ONE decision payload for it (an exact
// retry gets the same bytes, another body is refused) and says `replayed: false` on exactly one answer per claim. So
// for a release_id R there is one genuine receipt hash H, and honest traffic writes (R, H) into exactly one store,
// the one that read that answer; a row (R, H') can only come from a payload the lab key did not sign, and no verified
// decision has hash H'. Within a store, the single-use claim (`claim`: the approval and the statement, one transaction)
// decides once. Across stores, `replayed` decides: the limit is an answer altered in transit (TLS stands against it).

import { ACT_HASH_ALG, ArgsSchema, actHash, checkArguments, displayDigest, encode } from "./canonical.ts";
import { RequisitionError, RequisitionRefused, UUID_FORM, instant, parseInstant, type Client, type Json } from "./client.ts";
import { NumberLexeme, parseBounded, parseStrict } from "./json.ts";
import type { KeyRegistry, Envelope } from "./keys.ts";
import { Store, type Admission } from "./store.ts";
import { codePointCompare, isPlainObject, sha256hex, sleep } from "./util.ts";
import { CosignatureAmbiguous, cosignatureOf, displayedMismatches } from "./verify.ts";

export const DECISION_TYPE = "requisition.lab.decision.v0"; // the receipt_type Requisition signs into a decision
export const STATEMENT_TYPE = "requisition.lab.statement.v0"; // the receipt_type Requisition signs into a statement
export const OUTCOME_TYPE = "requisition.lab.outcome.v0"; // the outcome record type
export const NONCE_CLAIM_TYPE = "requisition.lab.nonce_claim"; // the subject_type Requisition signs into a decision; its subject_id is the release_id
export const ENVELOPE = ["signature", "key_id", "signed_payload", "receipt_hash"] as const;
export const CLOSING_DENIES = new Set(["statement_spent", "approval_revoked", "approval_expired_at_execution",
  "statement_unknown", "statement_key_unknown"]);
/** The members gate.py binds (statement: _read's `expected`; decision: _check_decision's `bound` + digest). */
export const STATEMENT_BOUND = ["request_id", "principal", "act_type", "act_hash", "act_hash_alg", "display_digest"] as const;
export const DECISION_BOUND = ["principal", "act_type", "act_hash", "act_hash_alg", "statement_id", "nonce", "not_after"] as const;
const RELEASE_MESSAGES: Record<string, string> = {
  release_unreadable: "the allow's answer does not say, readably, whether it is the first answer of its nonce claim (replayed must be the boolean true or false, release_id a nonce claim id: a lower-case UUID); refused (fail closed)",
  release_mismatch: "the allow's release_id is not the nonce claim its signed decision names; refused (fail closed)",
  release_replayed: "Requisition answered this execute as a retry (replayed: true) and this store holds no release for it: the first answer went elsewhere (another instance, or an answer that never arrived here), so the approval may already have been acted on; refused, a new call needs a new approval",
};
const FENCE_MESSAGES: Record<string, string> = {
  authority_equivocated: "Requisition signed a different record at a chain position this relying party already holds (both kept as evidence); refused",
  approval_already_used: "this approval was already acted on here; a re-minted statement for it is refused",
  statement_already_used: "this statement was already acted on here",
  approval_unknown: "the approval this statement names is not known here; refused (fail closed)",
};

/** An answer whose signed record does not bind what the adapter sent: never run on it. */
export class RecordInvalid extends RequisitionError {
  constructor(message: string) {
    super(message);
    this.name = "RecordInvalid";
  }
}

/** A stored execute body whose not_after has passed: fail closed, never re-sign. */
export class StaleExecute extends RequisitionError {
  constructor(message: string) {
    super(message);
    this.name = "StaleExecute";
  }
}

/** The relying party's own memory refuses (F1): never act on it. */
export class FenceRefused extends RequisitionError {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "FenceRefused";
    this.code = code;
  }
}

/** An allow that may not be acted on here: its answer is not the first answer of its nonce claim and this store holds
 * no release for it, or the answer does not say which it is. Codes: release_unreadable, release_mismatch,
 * release_replayed. Never act on it. */
export class ReleaseRefused extends RequisitionError {
  readonly code: string;
  constructor(code: string) {
    super(`${code}: ${RELEASE_MESSAGES[code] ?? "refused"}`);
    this.name = "ReleaseRefused";
    this.code = code;
  }
}

/** An allow whose signed exec_not_after has passed by the time it would be claimed: never act on it. */
export class AllowExpired extends RequisitionError {
  readonly code = "exec_not_after_passed";
  constructor(execNotAfter: string | null) {
    super(`the allow's exec_not_after (${execNotAfter}) has passed; refused`);
    this.name = "AllowExpired";
  }
}

export type Sanction = {
  requestId: string;
  actType: string;
  actHash: string;
  /** The key the proposal is kept under in the store: (caller, act_hash) when a caller was given, else the act hash. */
  proposalKey: string;
  /** The tool the proposal was made through (propose's `tool`, as the proposal stored it); null when none was given. */
  tool: string | null;
  status: "pending" | "sanctioned" | "refused";
  approvalUrl: string;
  statementId: string | null;
  statement: Envelope | null;
  approvalId: string | null;
  refusedCode: string | null;
  filedNow: boolean;
  cosignature: Envelope | null;
  /** ONE DEFAULT ACCEPT SET (src/keys.ts): the statement verified under a key (or with a co-signature under a key) that is
   *  not a lab KMS key, its signer accepted beyond the key file's default set: a LAB PASS, never trust. */
  lab: boolean;
};

export type Decision = {
  verdict: "allow" | "deny";
  code: string | null;
  statementId: string;
  execNotAfter: string | null;
  decision: Envelope;
  response: Json;
  /** LOCAL: this store had already stored the execute body before this send. It is NOT Requisition's `replayed`
   * member and says nothing about whether the allow may be acted on; `released` does. */
  replayed: boolean;
  /** Requisition's `release_id` (the nonce claim; the signed decision's subject_id), set on a released allow. */
  releaseId: string | null;
  /** True only on a checked allow whose release this store holds (written when an answer for this call said
   * `replayed: false` here), under this decision's receipt hash. `execute`
   * and `replayStored` throw ReleaseRefused for any other allow; `runnable` and `claim` check it again. */
  released: boolean;
  nonce: string;
  signatureChecked: boolean;
  metadata: Json;
  pqChecked: boolean;
  /** The decision's one co-signature (ONE RECORD, ONE ANSWER, src/verify.ts cosignatureOf), or null. */
  cosignature: Envelope | null;
  allowed: boolean;
  /** ONE DEFAULT ACCEPT SET (src/keys.ts): the decision verified under a key (or with a co-signature under a key) that is
   *  not a lab KMS key, its signer accepted beyond the key file's default set: a LAB PASS, never trust. */
  lab: boolean;
};

export type GateOptions = {
  approvalBaseUrl: string;
  keys?: KeyRegistry | null;
  clock?: () => number;
  notAfterSeconds?: number;
  configuredSecrets?: readonly string[];
  requirePq?: boolean;
  /** Lift the pinned file's post-quantum policy (an ML-DSA-87 key of the record's signer expects an ML-DSA-87 signature). Explicit. */
  allowClassicalOnly?: boolean;
  /** A propose without a caller adopts an open request of the principal found through Requisition's act-hash lookup
   * (default false: it files its own). The lookup answers EVERY open request of the principal, a request a proxy
   * filed for one of its callers included, so with this on the principal must not be shared with a proxy. Said once
   * through `warn` when the Gate is built. A proxy refuses a Gate with it on. */
  adoptOpenRequests?: boolean;
  /** Where the Gate's one warning goes (default: a line on standard error). */
  warn?: (message: string) => void;
};

export const ADOPT_WARNING = "adoptOpenRequests is on: a propose without a caller adopts ANY open request of this principal "
  + "found through Requisition's act-hash lookup, including requests a proxy filed for its callers; this principal must not be "
  + "shared with a proxy";

/** The arguments object of the demo's argument rows: {agent, session, tool, args} (tool = the act type). A v2 row
 * (G2) adds tool_digest: the digest of the tool definition the call is made under (gate.py). */
export function argumentsObject(agent: string, session: string, tool: string, toolArgs: unknown, toolDigest?: string | null): Json {
  const out: Json = { agent, session, tool, args: toolArgs };
  if (toolDigest !== undefined && toolDigest !== null) out.tool_digest = toolDigest;
  return out;
}

/** The propose idempotency key: stable across a takeover of the same reservation. */
export function idempotencyKeyFor(actHashHex: string, token: string): string {
  return sha256hex(encode(["requisition-aws/propose", actHashHex, token]));
}

function pyJson(v: unknown): string {
  // json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str), for the float case
  if (v instanceof NumberLexeme) return v.text;
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? JSON.stringify(String(v));
  if (Array.isArray(v)) return "[" + v.map(pyJson).join(",") + "]";
  const keys = Object.keys(v).sort(codePointCompare);
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + pyJson((v as Json)[k])).join(",") + "}";
}

/** The bytes an outcome's result_digest covers (gate.py result_bytes): bytes as given; a string as UTF-8;
 * else CanonicalPayload v3, or (outside v3's domain) compact JSON with sorted keys. */
export function resultBytes(result: unknown): Buffer {
  if (result instanceof Uint8Array) return Buffer.from(result);
  if (typeof result === "string") return Buffer.from(result, "utf8");
  try {
    return encode(result);
  } catch {
    return Buffer.from(pyJson(result), "utf8");
  }
}

export function resultDigest(result: unknown): string {
  return sha256hex(resultBytes(result));
}

/** ONE RECORD, ONE ANSWER (src/verify.ts cosignatureOf) for a /v1 answer: the one co-signature of `envelope`, the record
 *  the answer wraps, given the answer's member beside it; two different ones are refused (RecordInvalid). */
function answerCosignature(answer: Json, envelope: Envelope): Envelope | null {
  try {
    return cosignatureOf(envelope, (answer as Record<string, unknown>).cosignature ?? null);
  } catch (error) {
    if (error instanceof CosignatureAmbiguous) throw new RecordInvalid(`the answer carries two co-signatures for one record (one inside its four fields, another beside it): which one is meant is not read`);
    throw error;
  }
}

/** gate._signed: the four-field envelope, receipt_hash = sha256(signed_payload), a JSON object with metadata, and no
 *  displayed member that contradicts the signed member of its name. */
export function signedOf(envelope: unknown): Json {
  if (!isPlainObject(envelope) || !ENVELOPE.every((k) => typeof envelope[k] === "string")) throw new RecordInvalid("record is not a four-field envelope");
  // the reading rule (parseBounded) on the signed bytes: a text with an unpaired surrogate has no UTF-8 bytes to hash
  if (!envelope.signed_payload.isWellFormed()) throw new RecordInvalid("signed_payload holds an unpaired surrogate: it has no UTF-8 bytes");
  if (sha256hex(Buffer.from(envelope.signed_payload, "utf8")) !== envelope.receipt_hash) throw new RecordInvalid("receipt_hash is not the SHA-256 of signed_payload");
  let signed: unknown;
  try {
    signed = parseBounded(envelope.signed_payload);
  } catch {
    throw new RecordInvalid("signed_payload is not a JSON object");
  }
  if (!isPlainObject(signed) || !isPlainObject(signed.metadata)) throw new RecordInvalid("signed_payload carries no metadata");
  // what is displayed beside the envelope is what was signed (src/verify.ts): a member that contradicts it is refused
  const shown = displayedMismatches(envelope, signed);
  if (shown.length) throw new RecordInvalid(`the record displays ${shown.join(", ")} other than its signed bytes say`);
  return signed;
}

export class Gate {
  readonly client: Client;
  readonly store: Store;
  readonly keys: KeyRegistry | null;
  readonly requirePq: boolean;
  readonly allowClassicalOnly: boolean;
  readonly adoptOpenRequests: boolean;
  readonly outcomeRecords: Json[] = [];
  private readonly approvalBase: string;
  private readonly clock: () => number;
  private readonly notAfterSeconds: number;
  private readonly secrets: readonly string[];

  constructor(client: Client, store: Store, o: GateOptions) {
    const nas = o.notAfterSeconds ?? 120;
    if (!(nas > 0 && nas <= 300)) throw new Error("notAfterSeconds must be in (0, 300]"); // Requisition's bound on not_after
    if (o.requirePq && !o.keys) throw new Error("require_pq needs a pinned key file: an unchecked signature proves nothing");
    this.client = client;
    this.store = store;
    this.keys = o.keys ?? null;
    this.requirePq = !!o.requirePq;
    this.allowClassicalOnly = !!o.allowClassicalOnly;
    if (o.adoptOpenRequests !== undefined && typeof o.adoptOpenRequests !== "boolean") throw new Error("adoptOpenRequests is true or false");
    this.adoptOpenRequests = o.adoptOpenRequests === true;
    if (this.adoptOpenRequests) (o.warn ?? ((m: string) => { process.stderr.write(`requisition-ts: ${m}\n`); }))(ADOPT_WARNING);
    this.approvalBase = o.approvalBaseUrl.replace(/\/+$/, "");
    this.clock = o.clock ?? (() => Date.now() / 1000);
    this.notAfterSeconds = nas;
    this.secrets = o.configuredSecrets ?? [];
  }

  now(): Date {
    return new Date(this.clock() * 1000);
  }

  approvalUrl(approvalId: string | null): string {
    return `${this.approvalBase}/approvals` + (approvalId ? `/${approvalId}` : "");
  }

  // --- propose (deduplicated per caller and act_hash) ------------------------------------------------

  /** File (or find) the sanction request for this act. With `caller` (the proxy passes the caller its transport
   * verified), proposals are kept per (caller, act_hash): another caller never finds this one, and Requisition's
   * act-hash lookup is not consulted, because it answers every request of the principal and cannot tell callers apart
   * (a request found there may be another caller's). Without `caller` (the SDK used by one party on its own behalf),
   * proposals are kept on the act hash; an open request of the principal is adopted through the lookup only with
   * `adoptOpenRequests: true` (off by default: it files its own request). */
  async propose(actType: string, args: Json, o: { schema?: ArgsSchema | null; caller?: string; tool?: string } = {}): Promise<Sanction> {
    if (o.tool !== undefined && (typeof o.tool !== "string" || o.tool === "")) throw new Error("a tool is a non-empty string");
    checkArguments(args, this.secrets);
    o.schema?.validate(args, this.secrets);
    const ah = actHash(actType, args);
    const pk = Store.proposalKey(o.caller, ah);
    const bound = o.caller !== undefined;
    for (let attempt = 0; attempt < 2; attempt++) {
      let existing = this.store.openProposal(pk);
      if (existing === null || existing.state === "filing") {
        const [reserved, record] = this.store.reserveProposal(pk, actType, o.tool !== undefined ? { tool: o.tool } : {});
        if (!reserved) {
          if (record.state === "filing") throw new RequisitionError("another invocation is filing this proposal; retry");
          existing = record;
        } else {
          let found: string | null;
          let requestId: string;
          try {
            found = bound || !this.adoptOpenRequests ? null : await this.lookupOpen(ah);
            requestId = found ?? (await this.client.propose(actType, args, { idempotencyKey: idempotencyKeyFor(ah, record.token) })).request_id;
          } catch (error) {
            this.store.releaseReservation(pk, record);
            throw error;
          }
          const filed = this.store.recordFiled(pk, record, requestId);
          const sanction = await this.readRequest(filed.request_id, actType, ah, args, pk);
          sanction.filedNow = found === null;
          sanction.tool = typeof filed.tool === "string" ? filed.tool : null;
          return sanction;
        }
      }
      try {
        const sanction = await this.readRequest(existing.request_id, actType, ah, args, pk);
        sanction.tool = typeof existing.tool === "string" ? existing.tool : null; // the tool it was proposed through
        return sanction;
      } catch (error) {
        if (!(error instanceof RequisitionRefused) || error.code !== "sanction_request_unknown") throw error;
        this.store.closeProposal(pk, existing.request_id, "sanction_request_unknown"); // a rebuilt database: file anew
      }
    }
    throw new RequisitionError("could not file or find a sanction request");
  }

  private async lookupOpen(ah: string): Promise<string | null> {
    const rows = await this.client.findByActHash(ah);
    if (!rows || !rows.length) return null;
    for (const wanted of ["sanctioned", "pending"]) {
      for (const row of rows) {
        if (row.status !== wanted) continue;
        if (wanted === "sanctioned" && row.spent !== false) continue;
        return row.request_id;
      }
    }
    return null;
  }

  async read(sanction: Sanction, args: Json): Promise<Sanction> {
    const read = await this.readRequest(sanction.requestId, sanction.actType, sanction.actHash, args, sanction.proposalKey ?? sanction.actHash);
    read.tool = sanction.tool ?? null;
    return read;
  }

  /** Poll until sanctioned or refused, or the deadline (then the pending answer). Each answer is checked. */
  async awaitDecision(sanction: Sanction, args: Json, o: { deadlineMs: number; pollMs?: number; signal?: AbortSignal }): Promise<Sanction> {
    const end = performance.now() + o.deadlineMs;
    let wait = Math.max(1, o.pollMs ?? 1000);
    let current = sanction;
    for (;;) {
      current = await this.read(current, args);
      if (current.status !== "pending") return current;
      const left = end - performance.now();
      if (left <= 0 || o.signal?.aborted) return current;
      await sleep(Math.min(wait, left));
      wait = Math.min(wait * 2, 5000);
    }
  }

  private async readRequest(requestId: string, actType: string, ah: string, args: Json, pk: string): Promise<Sanction> {
    const answer = await this.client.getRequest(requestId);
    const sanction: Sanction = { requestId, actType, actHash: ah, proposalKey: pk, tool: null, status: answer.status, approvalUrl: this.approvalUrl(null),
      statementId: null, statement: null, approvalId: null, refusedCode: null, filedNow: false, cosignature: null, lab: false };
    if (answer.status === "refused") {
      sanction.refusedCode = answer.refused_code ?? null;
      this.store.closeProposal(pk, requestId, `refused:${sanction.refusedCode}`);
    } else if (answer.status === "sanctioned") {
      const envelope = answer.statement;
      const signed = signedOf(envelope);
      const md = signed.metadata;
      if (signed.receipt_type !== STATEMENT_TYPE) throw new RecordInvalid("statement record has another receipt_type");
      if (answer.statement_id !== envelope.receipt_hash) throw new RecordInvalid("statement_id is not the statement's receipt_hash");
      const expected: Record<string, string> = { request_id: requestId, principal: this.client.principal, act_type: actType,
        act_hash: ah, act_hash_alg: ACT_HASH_ALG, display_digest: displayDigest(args) };
      const wrong = Object.keys(expected).filter((k) => md[k] !== expected[k]);
      if (wrong.length) throw new RecordInvalid(`statement does not bind what was proposed: ${wrong.join(", ")}`);
      const statementReason = this.keys !== null ? this.keys.check(envelope) : null;
      if (statementReason !== null) throw new RecordInvalid(`statement signature does not verify under the pinned lab key (${statementReason})`);
      const statementPq = this.cosigned(answer, envelope, md);
      this.remember(envelope);
      sanction.lab = this.lab(answer, envelope, statementPq);
      sanction.cosignature = answerCosignature(answer, envelope);
      sanction.statementId = envelope.receipt_hash;
      sanction.statement = envelope;
      sanction.approvalId = typeof md.approval_request_id === "string" ? md.approval_request_id : null;
      sanction.approvalUrl = this.approvalUrl(sanction.approvalId);
      this.store.updateProposal(pk, requestId, { statement_id: sanction.statementId });
    }
    return sanction;
  }

  // --- execute (idempotent by the stored body) ------------------------------------------------------

  async execute(sanction: Sanction, args: Json, key: string): Promise<Decision> {
    if (sanction.status !== "sanctioned" || !sanction.statementId) throw new RequisitionError("not sanctioned");
    let stored = this.store.get("executes", key);
    let created = false;
    if (stored === null) {
      const notAfter = instant(new Date(this.now().getTime() + this.notAfterSeconds * 1000));
      const body = this.client.executeBody(sanction.actType, args, sanction.statementId, key, notAfter);
      [created, stored] = this.store.claimExecute(key, sanction.requestId, body, notAfter, { proposal_key: sanction.proposalKey ?? sanction.actHash,
        ...(typeof sanction.tool === "string" ? { tool: sanction.tool } : {}) });
    }
    return this.send(key, stored, args, !created);
  }

  /** A stored execute body under `key`, replayed verbatim; null if none. Stale: StaleExecute. */
  async replayStored(key: string, args: Json): Promise<Decision | null> {
    const stored = this.store.get("executes", key);
    if (stored === null) return null;
    return this.send(key, stored, args, true);
  }

  private async send(key: string, stored: Json, args: Json, replayed: boolean): Promise<Decision> {
    const notAfter = parseInstant(stored.not_after);
    if (notAfter === null || notAfter.getTime() <= this.now().getTime()) {
      throw new StaleExecute("the stored execute body's not_after has passed; refusing to re-sign a new one");
    }
    const body = Store.bodyOf(stored);
    const sent = parseStrict(body) as Json;
    const response = await this.client.execute(body);
    const decision = this.checkDecision(key, response, sent, args, replayed); // an allow's first answer: its release is written in here
    this.store.recordResponse(key, response);
    if (decision.allowed || (decision.code !== null && CLOSING_DENIES.has(decision.code))) {
      // the proposal this execute came from (an execute stored by 0.2.0 names none: its proposal was keyed on the act hash)
      const pk = typeof stored.proposal_key === "string" ? stored.proposal_key : sent.act_hash;
      this.store.closeProposal(pk, stored.request_id, decision.allowed ? "spent" : decision.code!);
    }
    if (decision.allowed) this.release(decision); // an allow that is not released never leaves the gate
    return decision;
  }

  /** What an execute answer says about its release, read from Requisition's own members (never the local `replayed`)
   * and the decision's signed bytes, with no I/O: the nonce claim (`release_id`) and whether this is the first answer
   * (`replayed` exactly false). A refusal code instead when `replayed` is not a boolean or `release_id` not a nonce
   * claim id in the form Requisition issues them, a lower-case UUID (release_unreadable: so nothing of another size or
   * form is ever written), or when `release_id` is not the signed subject_id of a nonce claim (release_mismatch). */
  private static releaseOf(response: Json, signed: Json): { id: string; first: boolean } | string {
    const id = Object.prototype.hasOwnProperty.call(response, "release_id") ? response.release_id : undefined;
    const replayed = Object.prototype.hasOwnProperty.call(response, "replayed") ? response.replayed : undefined;
    if (typeof id !== "string" || id === "" || (replayed !== true && replayed !== false)) return "release_unreadable";
    if (!UUID_FORM.test(id) || id !== id.toLowerCase()) return "release_unreadable";
    // Requisition signs the nonce claim's id as the decision's subject_id: the release_id must be that claim
    if (signed.subject_type !== NONCE_CLAIM_TYPE || signed.subject_id !== id) return "release_mismatch";
    return { id, first: replayed === false };
  }

  /** The release rule, for an allow whose every other check has passed (its signature included). It reads the STORE,
   * never the answer alone: this store must hold the release (this nonce claim, THIS checked decision's receipt hash).
   * The store holds it only because an answer for this call carrying this very payload said `replayed: false` here
   * (`checkDecision`); so the instance that received the first answer acts, also on its own retry (answered
   * `replayed: true`), and any other store refuses. A `replayed: true` answer never writes a release. Missing, null or
   * non-boolean `replayed`, a `release_id` that is not a lower-case UUID (release_unreadable); a `release_id` that is
   * not the signed decision's subject (release_mismatch); no release held for this payload (release_replayed), also
   * when this store holds a release of another payload for the same nonce claim (a forged answer's): ReleaseRefused. */
  private release(decision: Decision): void {
    const bound = Gate.releaseOf(decision.response, signedOf(decision.decision));
    if (typeof bound === "string") throw new ReleaseRefused(bound);
    if (this.store.heldRelease(bound.id, decision.decision.receipt_hash) === null) throw new ReleaseRefused("release_replayed");
    decision.releaseId = bound.id;
    decision.released = true;
  }

  private checkDecision(key: string, response: Json, sent: Json, args: Json, replayed: boolean): Decision {
    const envelope = response.decision;
    const signed = signedOf(envelope);
    const md = signed.metadata;
    if (response.receipt_hash !== envelope.receipt_hash) throw new RecordInvalid("response receipt_hash is not the decision's");
    if (signed.receipt_type !== DECISION_TYPE) throw new RecordInvalid("decision record has another receipt_type");
    if (md.verdict !== response.verdict || (md.code ?? null) !== (response.code ?? null)) throw new RecordInvalid("the response's verdict or code is not the signed one");
    const wrong: string[] = DECISION_BOUND.filter((k) => md[k] !== sent[k]);
    if (md.display_projection_digest !== displayDigest(args)) wrong.push("display_projection_digest");
    if (wrong.length) throw new RecordInvalid(`decision does not bind what was sent: ${wrong.join(", ")}`);
    if (md.verdict === "allow") {
      if (md.exec_not_after !== response.exec_not_after || parseInstant(md.exec_not_after) === null) throw new RecordInvalid("an allow without a signed exec_not_after");
      // Every check above reads only the answer and what was sent. An allow's first answer is written HERE, with its
      // release, in one transaction, before the steps below that can fail locally (the header says why that is sound).
      // Nothing is refused here: the release rule is applied to the fully checked decision (`release`).
      const bound = Gate.releaseOf(response, signed);
      if (typeof bound !== "string" && bound.first) this.store.recordAnswer(key, response, bound.id, envelope.receipt_hash);
    }
    let checked = false;
    if (this.keys !== null) {
      const decisionReason = this.keys.check(envelope);
      if (decisionReason !== null) throw new RecordInvalid(`decision signature does not verify under the pinned lab key (${decisionReason})`);
      checked = true;
    }
    const pqChecked = this.cosigned(response, envelope, md);
    this.remember(envelope);
    return { verdict: md.verdict, code: md.code ?? null, statementId: md.statement_id, execNotAfter: md.exec_not_after ?? null,
      decision: envelope, response, replayed, releaseId: null, released: false, nonce: md.nonce, signatureChecked: checked, metadata: md,
      pqChecked, cosignature: answerCosignature(response, envelope), allowed: md.verdict === "allow", lab: checked && this.lab(response, envelope, pqChecked) };
  }

  /** The outcome record for an allow that was acted on. Never throws: the effect has happened. */
  async reportOutcome(decision: Decision, succeeded: boolean, result: unknown, detailCode?: string): Promise<string> {
    if (!decision.allowed) return "not recorded: not an allow";
    let answer: Json | null;
    try {
      answer = await this.client.reportOutcome(decision.statementId, decision.decision.receipt_hash,
        succeeded ? "succeeded" : "failed", resultDigest(result), detailCode);
    } catch (error: any) {
      if (error instanceof RequisitionRefused) return `not recorded: ${error.code} (HTTP ${error.status})`;
      return `not recorded: ${error?.name ?? "Error"}`;
    }
    if (answer === null) return "unsupported";
    const record = answer.record;
    let signed: Json;
    try {
      signed = signedOf(record);
    } catch {
      return "not recorded: the answer carries no outcome record bound to this allow";
    }
    const md = signed.metadata;
    if (signed.receipt_type !== OUTCOME_TYPE || md.decision_receipt_hash !== decision.decision.receipt_hash || md.statement_id !== decision.statementId) {
      return "not recorded: the answer carries no outcome record bound to this allow";
    }
    if (this.keys === null) return "not recorded: no pinned key file";
    const outcomeReason = this.keys.check(record);
    if (outcomeReason !== null) return `not recorded: the outcome record's signature does not verify (${outcomeReason})`;
    try {
      this.remember(record);
    } catch (error: any) {
      return `not recorded: ${error?.code ?? error?.name ?? "Error"}`;
    }
    let cosignature: Envelope | null;
    try {
      cosignature = cosignatureOf(record, answer.cosignature ?? null);
    } catch {
      return "not recorded: the answer carries two co-signatures for the outcome record";
    }
    this.outcomeRecords.push({ record, cosignature, statement_id: decision.statementId });
    return "recorded";
  }

  /** gate._cosigned: true when an ML-DSA-87 signature over this record's bytes was checked here. */
  private cosigned(answer: Json, envelope: Envelope, md: Json): boolean {
    const primaryPq = this.keys !== null && this.keys.algorithm(envelope.key_id) === "mldsa87";
    // ONE RECORD, ONE ANSWER (src/verify.ts cosignatureOf): a value that is not a four-field envelope is none
    const cos = answerCosignature(answer, envelope);
    const cosign = isPlainObject(md.cosign) ? md.cosign : null;
    const status = cosign ? cosign.status : null;
    if (cos === null) {
      if (status === "signed") throw new RecordInvalid("the record says it is co-signed (cosign.status signed) but no co-signature came: stripped");
      if (!primaryPq && (this.requirePq || this.pqByPolicy())) {
        throw new RecordInvalid(`no ML-DSA-87 signature: cosign.status is ${status ?? "absent"} (post-quantum required${this.requirePq ? "" : " by the pinned key file: it holds an ML-DSA-87 key"})`);
      }
      return primaryPq;
    }
    if (cos.signed_payload !== envelope.signed_payload || cos.receipt_hash !== envelope.receipt_hash) throw new RecordInvalid("the co-signature does not cover the record's own bytes");
    if (status !== "signed" || cos.key_id !== cosign?.key_id) throw new RecordInvalid("the co-signature's key_id is not the signed cosign.key_id, or cosign.status is not signed");
    if (this.keys === null) return false;
    if (this.keys.algorithm(cos.key_id) !== "mldsa87" || !this.keys.verify(cos, { cosignature: true })) throw new RecordInvalid(`the ML-DSA-87 co-signature does not verify under the pinned key file (${this.keys.check(cos, { cosignature: true }) ?? "not an ML-DSA-87 key"})`);
    return true;
  }

  /** ONE DEFAULT ACCEPT SET: true unless A KMS PASS: the record's signed signer is kms and every key file entry that
   *  holds a key that signed what was checked here (the record's, and a co-signature's `cosigned` verified) says signer
   *  kms. A lab pass is never a trust root. */
  private lab(answer: Json, envelope: Envelope, pqChecked: boolean): boolean {
    if (this.keys === null) return false;
    const cos = answerCosignature(answer, envelope);
    const cosigned = pqChecked && cos !== null && this.keys.algorithm(envelope.key_id) !== "mldsa87";
    return this.keys.isLabRecord(envelope) || (cosigned && this.keys.isLabKey(cos.key_id));
  }

  /** THE POST-QUANTUM EXPECTATION of the pinned key file (src/keys.ts), unless allowClassicalOnly. */
  private pqByPolicy(): boolean {
    return this.keys !== null && !this.allowClassicalOnly && this.keys.pqExpected();
  }

  /** F1 _remember: only a record whose signature was checked; equivocation refuses. */
  private remember(envelope: Envelope): Admission {
    if (this.keys === null) throw new RecordInvalid("no pinned key file: an unverified record is never remembered (F1); refused");
    let admission: Admission;
    try {
      admission = this.store.admit(envelope);
    } catch (error) {
      if (error instanceof RequisitionError) throw error;
      if ((error as Error)?.name === "StoreError") throw error;
      throw new RecordInvalid("the signed record carries no chain position");
    }
    if (admission.code !== null) throw new FenceRefused(admission.code, FENCE_MESSAGES[admission.code] ?? "refused");
    return admission;
  }

  /** The single-use claim before acting on an allow (F1 Gate.claim), committed before it returns. */
  claim(decision: Decision, sanction: Sanction | null, info: Json): Admission {
    if (!Gate.releasedAllow(decision)) throw new ReleaseRefused("release_unreadable"); // only a released allow is ever claimed
    if (!this.runnable(decision)) throw new AllowExpired(decision.execNotAfter); // checked again at the claim itself
    const admission = this.store.admit(decision.decision, { spend: { ...info, statement_id: decision.statementId,
      approval_request_id: sanction?.approvalId ?? null } });
    if (admission.code !== null) throw new FenceRefused(admission.code, FENCE_MESSAGES[admission.code] ?? "refused");
    return admission;
  }

  /** An allow may be acted on only when it is released (see `release`) and before its signed exec_not_after. */
  runnable(decision: Decision): boolean {
    const until = parseInstant(decision.execNotAfter);
    return Gate.releasedAllow(decision) && until !== null && this.now().getTime() < until.getTime();
  }

  private static releasedAllow(decision: Decision): boolean {
    return decision.allowed === true && decision.released === true && typeof decision.releaseId === "string" && decision.releaseId !== "";
  }
}
