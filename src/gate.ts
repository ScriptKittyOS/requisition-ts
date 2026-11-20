// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The SDK flow (propose, awaitDecision, execute, reportOutcome, claim) and every check on Requisition's
// answers: a port of requisition-aws requisition_aws/gate.py, plus F1, the relying party's own memory: every
// signed record read, after its signature checks, enters the store's position memory (a different record
// at a held position: authority_equivocated), and `claim` is the one atomic claim (statement + the approval
// it names) before acting on an allow. Every failure is a RequisitionError: never act.

import { ACT_HASH_ALG, ArgsSchema, actHash, checkArguments, displayDigest, encode } from "./canonical.ts";
import { RequisitionError, RequisitionRefused, instant, parseInstant, type Client, type Json } from "./client.ts";
import { NumberLexeme, parseBounded, parseStrict } from "./json.ts";
import type { KeyRegistry, Envelope } from "./keys.ts";
import { Store, type Admission } from "./store.ts";
import { codePointCompare, isPlainObject, sha256hex, sleep } from "./util.ts";

export const DECISION_TYPE = "requisition.lab.decision.v0"; // the receipt_type Requisition signs into a decision
export const STATEMENT_TYPE = "requisition.lab.statement.v0"; // the receipt_type Requisition signs into a statement
export const OUTCOME_TYPE = "requisition.lab.outcome.v0"; // the outcome record type
export const ENVELOPE = ["signature", "key_id", "signed_payload", "receipt_hash"] as const;
export const CLOSING_DENIES = new Set(["statement_spent", "approval_revoked", "approval_expired_at_execution",
  "statement_unknown", "statement_key_unknown"]);
/** The members gate.py binds (statement: _read's `expected`; decision: _check_decision's `bound` + digest). */
export const STATEMENT_BOUND = ["request_id", "principal", "act_type", "act_hash", "act_hash_alg", "display_digest"] as const;
export const DECISION_BOUND = ["principal", "act_type", "act_hash", "act_hash_alg", "statement_id", "nonce", "not_after"] as const;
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

export type Sanction = {
  requestId: string;
  actType: string;
  actHash: string;
  status: "pending" | "sanctioned" | "refused";
  approvalUrl: string;
  statementId: string | null;
  statement: Envelope | null;
  approvalId: string | null;
  refusedCode: string | null;
  filedNow: boolean;
  cosignature: Envelope | null;
};

export type Decision = {
  verdict: "allow" | "deny";
  code: string | null;
  statementId: string;
  execNotAfter: string | null;
  decision: Envelope;
  response: Json;
  replayed: boolean;
  nonce: string;
  signatureChecked: boolean;
  metadata: Json;
  pqChecked: boolean;
  allowed: boolean;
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
};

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

/** gate._signed: the four-field envelope, receipt_hash = sha256(signed_payload), a JSON object with metadata. */
export function signedOf(envelope: unknown): Json {
  if (!isPlainObject(envelope) || !ENVELOPE.every((k) => typeof envelope[k] === "string")) throw new RecordInvalid("record is not a four-field envelope");
  if (sha256hex(Buffer.from(envelope.signed_payload, "utf8")) !== envelope.receipt_hash) throw new RecordInvalid("receipt_hash is not the SHA-256 of signed_payload");
  let signed: unknown;
  try {
    signed = parseBounded(envelope.signed_payload);
  } catch {
    throw new RecordInvalid("signed_payload is not a JSON object");
  }
  if (!isPlainObject(signed) || !isPlainObject(signed.metadata)) throw new RecordInvalid("signed_payload carries no metadata");
  return signed;
}

export class Gate {
  readonly client: Client;
  readonly store: Store;
  readonly keys: KeyRegistry | null;
  readonly requirePq: boolean;
  readonly allowClassicalOnly: boolean;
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

  // --- propose (deduplicated on act_hash) ---------------------------------------------------------

  async propose(actType: string, args: Json, o: { schema?: ArgsSchema | null } = {}): Promise<Sanction> {
    checkArguments(args, this.secrets);
    o.schema?.validate(args, this.secrets);
    const ah = actHash(actType, args);
    for (let attempt = 0; attempt < 2; attempt++) {
      let existing = this.store.openProposal(ah);
      if (existing === null || existing.state === "filing") {
        const [reserved, record] = this.store.reserveProposal(ah, actType);
        if (!reserved) {
          if (record.state === "filing") throw new RequisitionError("another invocation is filing this proposal; retry");
          existing = record;
        } else {
          let found: string | null;
          let requestId: string;
          try {
            found = await this.lookupOpen(ah);
            requestId = found ?? (await this.client.propose(actType, args, { idempotencyKey: idempotencyKeyFor(ah, record.token) })).request_id;
          } catch (error) {
            this.store.releaseReservation(ah, record);
            throw error;
          }
          const filed = this.store.recordFiled(ah, record, requestId);
          const sanction = await this.readRequest(filed.request_id, actType, ah, args);
          sanction.filedNow = found === null;
          return sanction;
        }
      }
      try {
        return await this.readRequest(existing.request_id, actType, ah, args);
      } catch (error) {
        if (!(error instanceof RequisitionRefused) || error.code !== "sanction_request_unknown") throw error;
        this.store.closeProposal(ah, existing.request_id, "sanction_request_unknown"); // a rebuilt database: file anew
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
    return this.readRequest(sanction.requestId, sanction.actType, sanction.actHash, args);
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

  private async readRequest(requestId: string, actType: string, ah: string, args: Json): Promise<Sanction> {
    const answer = await this.client.getRequest(requestId);
    const sanction: Sanction = { requestId, actType, actHash: ah, status: answer.status, approvalUrl: this.approvalUrl(null),
      statementId: null, statement: null, approvalId: null, refusedCode: null, filedNow: false, cosignature: null };
    if (answer.status === "refused") {
      sanction.refusedCode = answer.refused_code ?? null;
      this.store.closeProposal(ah, requestId, `refused:${sanction.refusedCode}`);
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
      this.cosigned(answer, envelope, md);
      this.remember(envelope);
      sanction.cosignature = answer.cosignature ?? null;
      sanction.statementId = envelope.receipt_hash;
      sanction.statement = envelope;
      sanction.approvalId = typeof md.approval_request_id === "string" ? md.approval_request_id : null;
      sanction.approvalUrl = this.approvalUrl(sanction.approvalId);
      this.store.updateProposal(ah, requestId, { statement_id: sanction.statementId });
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
      [created, stored] = this.store.claimExecute(key, sanction.requestId, body, notAfter);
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
    const decision = this.checkDecision(response, sent, args, replayed);
    this.store.recordResponse(key, response);
    if (decision.allowed || (decision.code !== null && CLOSING_DENIES.has(decision.code))) {
      this.store.closeProposal(sent.act_hash, stored.request_id, decision.allowed ? "spent" : decision.code!);
    }
    return decision;
  }

  private checkDecision(response: Json, sent: Json, args: Json, replayed: boolean): Decision {
    const envelope = response.decision;
    const signed = signedOf(envelope);
    const md = signed.metadata;
    if (response.receipt_hash !== envelope.receipt_hash) throw new RecordInvalid("response receipt_hash is not the decision's");
    if (signed.receipt_type !== DECISION_TYPE) throw new RecordInvalid("decision record has another receipt_type");
    if (md.verdict !== response.verdict || (md.code ?? null) !== (response.code ?? null)) throw new RecordInvalid("the response's verdict or code is not the signed one");
    const wrong: string[] = DECISION_BOUND.filter((k) => md[k] !== sent[k]);
    if (md.display_projection_digest !== displayDigest(args)) wrong.push("display_projection_digest");
    if (wrong.length) throw new RecordInvalid(`decision does not bind what was sent: ${wrong.join(", ")}`);
    let checked = false;
    if (this.keys !== null) {
      const decisionReason = this.keys.check(envelope);
      if (decisionReason !== null) throw new RecordInvalid(`decision signature does not verify under the pinned lab key (${decisionReason})`);
      checked = true;
    }
    const pqChecked = this.cosigned(response, envelope, md);
    if (md.verdict === "allow") {
      if (md.exec_not_after !== response.exec_not_after || parseInstant(md.exec_not_after) === null) throw new RecordInvalid("an allow without a signed exec_not_after");
    }
    this.remember(envelope);
    return { verdict: md.verdict, code: md.code ?? null, statementId: md.statement_id, execNotAfter: md.exec_not_after ?? null,
      decision: envelope, response, replayed, nonce: md.nonce, signatureChecked: checked, metadata: md, pqChecked, allowed: md.verdict === "allow" };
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
    this.outcomeRecords.push({ record, cosignature: answer.cosignature ?? null, statement_id: decision.statementId });
    return "recorded";
  }

  /** gate._cosigned: true when an ML-DSA-87 signature over this record's bytes was checked here. */
  private cosigned(answer: Json, envelope: Envelope, md: Json): boolean {
    const primaryPq = this.keys !== null && this.keys.algorithm(envelope.key_id) === "mldsa87";
    const cos = answer.cosignature;
    const cosign = isPlainObject(md.cosign) ? md.cosign : null;
    const status = cosign ? cosign.status : null;
    if (cos === undefined || cos === null) {
      if (status === "signed") throw new RecordInvalid("the record says it is co-signed (cosign.status signed) but no co-signature came: stripped");
      if (!primaryPq && (this.requirePq || this.pqByPolicy(envelope))) {
        throw new RecordInvalid(`no ML-DSA-87 signature: cosign.status is ${status ?? "absent"} (post-quantum required${this.requirePq ? "" : " by the pinned key file: it holds an ML-DSA-87 key of this signer"})`);
      }
      return primaryPq;
    }
    if (!isPlainObject(cos) || !ENVELOPE.every((k) => typeof cos[k] === "string")) throw new RecordInvalid("the co-signature is not a four-field envelope");
    if (cos.signed_payload !== envelope.signed_payload || cos.receipt_hash !== envelope.receipt_hash) throw new RecordInvalid("the co-signature does not cover the record's own bytes");
    if (status !== "signed" || cos.key_id !== cosign?.key_id) throw new RecordInvalid("the co-signature's key_id is not the signed cosign.key_id, or cosign.status is not signed");
    if (this.keys === null) return false;
    if (this.keys.algorithm(cos.key_id) !== "mldsa87" || !this.keys.verify(cos)) throw new RecordInvalid(`the ML-DSA-87 co-signature does not verify under the pinned key file (${this.keys.check(cos) ?? "not an ML-DSA-87 key"})`);
    return true;
  }

  private pqByPolicy(envelope: Envelope): boolean {
    return this.keys !== null && !this.allowClassicalOnly && this.keys.pqExpected(envelope);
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
    const admission = this.store.admit(decision.decision, { spend: { ...info, statement_id: decision.statementId,
      approval_request_id: sanction?.approvalId ?? null } });
    if (admission.code !== null) throw new FenceRefused(admission.code, FENCE_MESSAGES[admission.code] ?? "refused");
    return admission;
  }

  /** An allow may be acted on only before its signed exec_not_after. */
  runnable(decision: Decision): boolean {
    const until = parseInstant(decision.execNotAfter);
    return decision.allowed && until !== null && this.now().getTime() < until.getTime();
  }
}
