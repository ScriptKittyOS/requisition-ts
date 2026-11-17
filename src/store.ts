// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The relying party's store: requisition-aws store.py's namespaces and API, plus F1's admit as
// requisition-aws has it (requisition_aws/store.py `admit`, requisition_aws/fence.py): position memory and the approval-keyed spend in
// ONE transaction, committed before it returns.
// Engine: node:sqlite, one kv table; WAL + synchronous=FULL, READ BACK after they are set; every mutation in BEGIN
// IMMEDIATE … COMMIT; the file pre-created 0600 (SQLite gives -wal/-shm the database file's mode) and an existing
// file with a wider mode refused; a busy writer past busyTimeoutMs, or any engine error, is a StoreError and callers
// fail closed.

import { DatabaseSync } from "node:sqlite";
import { closeSync, existsSync, mkdirSync, openSync, statSync, constants as FS } from "node:fs";
import { dirname, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { createHash } from "node:crypto";
import { encode } from "./canonical.ts";
import { parseBounded } from "./json.ts";
import { deepCopy, isPlainObject, stableStringify } from "./util.ts";

export const AUTHORITY_EQUIVOCATED = "authority_equivocated";
export const APPROVAL_ALREADY_USED = "approval_already_used";
export const STATEMENT_ALREADY_USED = "statement_already_used";
export const APPROVAL_UNKNOWN = "approval_unknown";
export const FILING_STALE_SECONDS = 60;
export const NAMESPACES = ["proposals", "closed", "executes", "ran", "target_results", "positions", "evidence",
  "statement_approvals", "approvals", "catalog_marks", "catalog_marks_cleared"] as const; // catalog_marks: G2 (requisition-aws store.py); catalog_marks_cleared: the operator's clearings (TS)
export type Namespace = (typeof NAMESPACES)[number];
const STATEMENT_TYPE = "requisition.lab.statement.v0";

/** sha256 hex over the canonical bytes of the parts (a list, so 1 and "1" differ): store.py idempotency_key. */
export function idempotencyKey(...parts: unknown[]): string {
  return createHash("sha256").update(encode(parts)).digest("hex");
}

/** (chain_scope, sequence, signed) from the SIGNED payload (fence.position_of): duplicates refused. */
export function positionOf(record: unknown): { chainScope: string; sequence: number; signed: Record<string, any> } {
  if (!isPlainObject(record) || typeof record.signed_payload !== "string") throw new Error("not a signed record");
  const signed = parseBounded(record.signed_payload);
  if (!isPlainObject(signed)) throw new Error("the signed payload is not a JSON object");
  const scope = signed.chain_scope, sequence = signed.sequence;
  if (typeof scope !== "string" || !scope || typeof sequence !== "number" || !Number.isInteger(sequence)) {
    throw new Error("the signed record carries no chain position");
  }
  return { chainScope: scope, sequence, signed };
}

export function positionKey(chainScope: string, sequence: number): string {
  return JSON.stringify([chainScope, sequence]);
}

/** The settings as read back must be WAL + synchronous=FULL, or the store is refused. */
export function checkPragmas(p: { journal_mode: string; synchronous: number; busy_timeout: number }): void {
  if (p.journal_mode !== "wal") throw new StoreError(`journal_mode is ${p.journal_mode}, not wal; refused (fail closed)`);
  if (p.synchronous !== 2) throw new StoreError(`synchronous is ${p.synchronous}, not FULL (2); refused (fail closed)`);
}

export class StoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StoreError";
  }
}

export type Admission = { code: string | null; known: boolean; evidence: Array<Record<string, any>> };
export type Spend = { statement_id: string; approval_request_id?: string | null; [info: string]: unknown };

export class Store {
  readonly path: string;
  private readonly clock: () => number;
  private readonly db: DatabaseSync;

  constructor(path: string, clock: () => number = () => Date.now() / 1000, o: { busyTimeoutMs?: number } = {}) {
    this.path = resolve(path);
    this.clock = clock;
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    if (!existsSync(this.path)) {
      try {
        closeSync(openSync(this.path, FS.O_CREAT | FS.O_EXCL | FS.O_WRONLY, 0o600));
      } catch (error: any) {
        if (error?.code !== "EEXIST") throw new StoreError(`cannot create the store file: ${error?.code ?? error}`);
      }
    }
    const mode = statSync(this.path).mode & 0o777;
    if (mode & 0o077) throw new StoreError(`the store file's mode is ${mode.toString(8)}, wider than 600; refused (fail closed)`);
    try {
      this.db = new DatabaseSync(this.path, { timeout: o.busyTimeoutMs ?? 5000 });
      this.db.exec("PRAGMA journal_mode=WAL");
      this.db.exec("PRAGMA synchronous=FULL");
      this.db.exec("CREATE TABLE IF NOT EXISTS kv (ns TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (ns, key))");
    } catch (error: any) {
      throw new StoreError(`store unavailable: ${error?.message ?? error}`);
    }
    try {
      checkPragmas(this.pragmas());
    } catch (error) {
      this.close();
      throw error;
    }
  }

  pragmas(): { journal_mode: string; synchronous: number; busy_timeout: number } {
    const one = (sql: string) => Object.values(this.db.prepare(sql).get() as Record<string, unknown>)[0];
    return { journal_mode: String(one("PRAGMA journal_mode")), synchronous: Number(one("PRAGMA synchronous")),
      busy_timeout: Number(one("PRAGMA busy_timeout")) };
  }

  close(): void {
    try {
      this.db.close();
    } catch {
      /* already closed */
    }
  }

  // --- the primitive -----------------------------------------------------------------------------

  private read(ns: Namespace, key: string): any {
    const row = this.db.prepare("SELECT value FROM kv WHERE ns = ? AND key = ?").get(ns, key) as { value: string } | undefined;
    return row ? JSON.parse(row.value) : null;
  }

  private write(ns: Namespace, key: string, value: unknown): void {
    if (value === null || value === undefined) this.db.prepare("DELETE FROM kv WHERE ns = ? AND key = ?").run(ns, key);
    else this.db.prepare("INSERT INTO kv (ns, key, value) VALUES (?, ?, ?) ON CONFLICT (ns, key) DO UPDATE SET value = excluded.value")
      .run(ns, key, stableStringify(value));
  }

  /** One IMMEDIATE transaction: committed (fsync, synchronous=FULL) before it returns. */
  private transaction<T>(fn: () => T): T {
    try {
      this.db.exec("BEGIN IMMEDIATE");
    } catch (error: any) {
      throw new StoreError(`store busy or unavailable: ${error?.message ?? error}`);
    }
    let result: T;
    try {
      result = fn();
    } catch (error) {
      try { this.db.exec("ROLLBACK"); } catch { /* nothing to roll back */ }
      throw error;
    }
    try {
      this.db.exec("COMMIT");
    } catch (error: any) {
      try { this.db.exec("ROLLBACK"); } catch { /* nothing to roll back */ }
      throw new StoreError(`store commit failed: ${error?.message ?? error}`);
    }
    return result;
  }

  get(ns: Namespace, key: string): any {
    try {
      return this.read(ns, key);
    } catch (error: any) {
      throw new StoreError(`store unavailable: ${error?.message ?? error}`);
    }
  }

  createIfAbsent(ns: Namespace, key: string, value: unknown): [boolean, any] {
    return this.transaction(() => {
      const current = this.read(ns, key);
      if (current !== null) return [false, current] as [boolean, any];
      this.write(ns, key, value);
      return [true, deepCopy(value)] as [boolean, any];
    });
  }

  compareAndSet(ns: Namespace, key: string, expected: unknown, value: unknown): boolean {
    return this.transaction(() => {
      if (stableStringify(this.read(ns, key)) !== stableStringify(expected ?? null)) return false;
      this.write(ns, key, value);
      return true;
    });
  }

  // --- proposals (dedupe on act_hash) -------------------------------------------------------------

  openProposal(actHash: string): any {
    return this.get("proposals", actHash);
  }

  reserveProposal(actHash: string, actType: string): [boolean, any] {
    const now = this.clock();
    const reservation: Record<string, unknown> = { state: "filing", act_type: actType, reserved_at: now, token: randomBytes(8).toString("hex") };
    return this.transaction(() => {
      const existing = this.read("proposals", actHash);
      const stale = existing !== null && existing.state === "filing" && now - (existing.reserved_at ?? 0) > FILING_STALE_SECONDS;
      if (existing === null || stale) {
        if (stale && existing.token) reservation.token = existing.token;
        this.write("proposals", actHash, reservation);
        return [true, deepCopy(reservation)] as [boolean, any];
      }
      return [false, existing] as [boolean, any];
    });
  }

  recordFiled(actHash: string, reservation: any, requestId: string): any {
    const record = { state: "filed", act_type: reservation.act_type, request_id: requestId, filed_at: this.clock() };
    if (!this.compareAndSet("proposals", actHash, reservation, record)) throw new StoreError("the proposal reservation changed while filing");
    return record;
  }

  releaseReservation(actHash: string, reservation: unknown): void {
    this.compareAndSet("proposals", actHash, reservation, null);
  }

  updateProposal(actHash: string, requestId: string, fields: Record<string, unknown>): void {
    this.transaction(() => {
      const record = this.read("proposals", actHash);
      if (record && record.request_id === requestId) this.write("proposals", actHash, { ...record, ...fields });
    });
  }

  closeProposal(actHash: string, requestId: string, reason: string): void {
    this.transaction(() => {
      const record = this.read("proposals", actHash);
      if (record && record.request_id === requestId) {
        this.write("proposals", actHash, null);
        this.write("closed", requestId, { ...record, state: "closed", closed_reason: reason, closed_at: this.clock() });
      }
    });
  }

  // --- executes (the exact body, replayed verbatim) -----------------------------------------------

  claimExecute(key: string, requestId: string, body: Buffer, notAfter: string): [boolean, any] {
    return this.createIfAbsent("executes", key, { request_id: requestId, body_b64: body.toString("base64"), not_after: notAfter,
      stored_at: this.clock(), response: null });
  }

  static bodyOf(record: any): Buffer {
    return Buffer.from(record.body_b64, "base64");
  }

  recordResponse(key: string, response: unknown): void {
    this.transaction(() => {
      const record = this.read("executes", key);
      if (record !== null) this.write("executes", key, { ...record, response });
    });
  }

  // --- F1 ------------------------------------------------------------------------------------------

  /** ONE transaction. `record`: a four-field envelope whose signature the caller has checked. The position
   * memory first (unknown: remembered; same hash: known; different: authority_equivocated, both kept as
   * evidence, nothing else written). Then, only with `spend`: the approval (given, or the one the statement
   * named) — absent: approval_unknown; spent: approval_already_used; the statement run:
   * statement_already_used; else both written. A refusal is RETURNED inside the transaction, so the new
   * position is committed with it (as Python). */
  admit(record: any, o: { spend?: Spend } = {}): Admission {
    const { chainScope, sequence, signed } = positionOf(record);
    const key = positionKey(chainScope, sequence);
    const now = this.clock();
    return this.transaction((): Admission => {
      const held = this.read("positions", key);
      if (held !== null && held.receipt_hash !== record.receipt_hash) {
        const entry = { code: AUTHORITY_EQUIVOCATED, chain_scope: chainScope, sequence, held: held.record, presented: deepCopy(record), at: now };
        const evidence: any[] = this.read("evidence", key) ?? [];
        if (!evidence.some((e) => e.presented.receipt_hash === record.receipt_hash)) {
          evidence.push(entry);
          this.write("evidence", key, evidence);
        }
        return { code: AUTHORITY_EQUIVOCATED, known: false, evidence: [deepCopy(entry)] };
      }
      const known = held !== null;
      if (!known) this.write("positions", key, { receipt_hash: record.receipt_hash, record: deepCopy(record), read_at: now });
      const md = isPlainObject(signed.metadata) ? signed.metadata : {};
      if (signed.receipt_type === STATEMENT_TYPE && typeof md.approval_request_id === "string"
          && this.read("statement_approvals", record.receipt_hash) === null) {
        this.write("statement_approvals", record.receipt_hash, md.approval_request_id);
      }
      if (!o.spend) return { code: null, known, evidence: [] };
      const { statement_id: statementId, approval_request_id: given, ...info } = o.spend;
      const approval = given || this.read("statement_approvals", statementId);
      if (!approval) return { code: APPROVAL_UNKNOWN, known, evidence: [] };
      if (this.read("approvals", approval) !== null) return { code: APPROVAL_ALREADY_USED, known, evidence: [] };
      if (this.read("ran", statementId) !== null) return { code: STATEMENT_ALREADY_USED, known, evidence: [] };
      this.write("approvals", approval, { statement_id: statementId, receipt_hash: record.receipt_hash, ...info, spent_at: now });
      this.write("ran", statementId, { ...info, approval_request_id: approval, ran_at: now });
      return { code: null, known, evidence: [] };
    });
  }

  /** Every [key, value] of one namespace (for the operator's commands; not on any call path). */
  entries(ns: Namespace): Array<[string, any]> {
    try {
      return (this.db.prepare("SELECT key, value FROM kv WHERE ns = ? ORDER BY key").all(ns) as Array<{ key: string; value: string }>)
        .map((r) => [r.key, JSON.parse(r.value)] as [string, any]);
    } catch (error: any) {
      throw new StoreError(`store unavailable: ${error?.message ?? error}`);
    }
  }

  /** Move `key` from one namespace to the next free `<key>:<n>` (n = 00000001, 00000002, …) of another, in ONE
   * transaction (the value transformed): append-only, so earlier records are never overwritten and read back in
   * order. False if the key is gone. */
  moveAppend(from: Namespace, to: Namespace, key: string, transform: (v: any) => unknown): boolean {
    return this.transaction(() => {
      const current = this.read(from, key);
      if (current === null) return false;
      const prefix = key + ":";
      const { n } = this.db.prepare("SELECT COUNT(*) AS n FROM kv WHERE ns = ? AND substr(key, 1, ?) = ?").get(to, prefix.length, prefix) as { n: number };
      this.write(from, key, null);
      this.write(to, prefix + String(n + 1).padStart(8, "0"), transform(current));
      return true;
    });
  }

  position(chainScope: string, sequence: number): string | null {
    const held = this.get("positions", positionKey(chainScope, sequence));
    return held ? held.receipt_hash : null;
  }
}
