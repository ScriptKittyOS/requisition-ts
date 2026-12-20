// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// src/store.ts: requisition-aws store.py's conditional writes, and the position memory's admit (requisition-aws
// store.py `admit` and fence.py): position memory + approval-keyed spend in one transaction,
// committed before it returns.
import { test, beforeEach, afterEach, mock } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtempSync, rmSync, statSync, existsSync, writeFileSync, chmodSync, mkdirSync, readdirSync, symlinkSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { Store, StoreError, checkPragmas, idempotencyKey, positionOf, AUTHORITY_EQUIVOCATED, APPROVAL_ALREADY_USED, STATEMENT_ALREADY_USED, APPROVAL_UNKNOWN } from "../src/store.ts";
import { newOrOwnFile } from "../src/safefile.ts";
import * as copy from "./support/canonical-copy.ts";
import { Clock, ROOT_DIR } from "./support/store-helpers.ts";

const run = promisify(execFile);
let dir: string;
let clock: Clock;
let store: Store;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "requisition-ts-store-"));
  clock = new Clock();
  store = new Store(join(dir, "store.db"), clock.fn);
});
afterEach(() => {
  try { store.close(); } catch { /* red: close is a stub too */ }
  rmSync(dir, { recursive: true, force: true });
});

function rec(sequence: number, metadata: Record<string, unknown>, receiptType = "requisition.lab.statement.v0", scope = "account:test") {
  const payload = copy.encode({ chain_scope: scope, sequence, receipt_type: receiptType, metadata }).toString();
  return { signature: "c2ln", key_id: "k", signed_payload: payload, receipt_hash: createHash("sha256").update(payload).digest("hex") };
}

test("createIfAbsent is conditional; compareAndSet replaces only the expected value", () => {
  assert.deepEqual(store.createIfAbsent("ran", "k", { a: 1 }), [true, { a: 1 }]);
  assert.deepEqual(store.createIfAbsent("ran", "k", { a: 2 }), [false, { a: 1 }]);
  assert.equal(store.compareAndSet("ran", "k", { a: 2 }, { a: 3 }), false);
  assert.equal(store.compareAndSet("ran", "k", { a: 1 }, { a: 3 }), true);
  assert.deepEqual(store.get("ran", "k"), { a: 3 });
  assert.equal(store.compareAndSet("ran", "k", { a: 3 }, null), true);
  assert.equal(store.get("ran", "k"), null);
});

test("the store file is private (0600) and survives a reopen", () => {
  store.createIfAbsent("ran", "k", { a: 1 });
  assert.equal(statSync(join(dir, "store.db")).mode & 0o777, 0o600);
  store.close();
  store = new Store(join(dir, "store.db"), clock.fn);
  assert.deepEqual(store.get("ran", "k"), { a: 1 });
});

test("createIfAbsent across 8 processes has exactly one winner", async () => {
  store.close();
  const child = join(ROOT_DIR, "test", "support", "store-child.ts");
  const outs = await Promise.all(Array.from({ length: 8 }, () => run(process.execPath, [child, join(dir, "store.db"), "create", "k"])));
  const results = outs.map((o) => o.stdout.trim());
  assert.equal(results.filter((r) => r === "won").length, 1, results.join(","));
  store = new Store(join(dir, "store.db"), clock.fn);
});

test("idempotencyKey distinguishes 1 from \"1\" and is a valid execute nonce", () => {
  assert.notEqual(idempotencyKey("a", 1), idempotencyKey("a", "1"));
  assert.match(idempotencyKey("x"), /^[0-9a-f]{64}$/);
});

test("reserveProposal: one filer; a stale reservation is taken over keeping its token; recordFiled needs the same reservation", () => {
  const [first, reservation] = store.reserveProposal("h", "payments.refund_send");
  assert.equal(first, true);
  const [second, existing] = store.reserveProposal("h", "payments.refund_send");
  assert.equal(second, false);
  assert.equal(existing.state, "filing");
  clock.advance(61);
  const [taken, again] = store.reserveProposal("h", "payments.refund_send");
  assert.equal(taken, true);
  assert.equal(again.token, reservation.token);
  assert.throws(() => store.recordFiled("h", reservation, "r1"), /reservation changed/);
  assert.equal(store.recordFiled("h", again, "r1").request_id, "r1");
  store.closeProposal("h", "r1", "spent");
  assert.equal(store.openProposal("h"), null);
  assert.equal(store.get("closed", "r1").closed_reason, "spent");
});

test("claimExecute stores the exact body bytes first; a second claim gets the first's bytes", () => {
  const [created, record] = store.claimExecute("key", "r1", Buffer.from("{\"a\":1}"), "2026-11-09T12:02:00Z");
  assert.equal(created, true);
  const [again, same] = store.claimExecute("key", "r1", Buffer.from("{\"a\":2}"), "2026-11-09T12:03:00Z");
  assert.equal(again, false);
  assert.deepEqual(Store.bodyOf(same), Buffer.from("{\"a\":1}"));
  assert.deepEqual(Store.bodyOf(record), Buffer.from("{\"a\":1}"));
});

test("positionOf refuses a signed payload carrying an integer above 2^53-1, as the verifiers do", () => {
  assert.equal(positionOf({ signed_payload: '{"chain_scope":"account:test","sequence":4,"n":9007199254740991}' }).sequence, 4);
  assert.throws(() => positionOf({ signed_payload: '{"chain_scope":"account:test","sequence":4,"n":9007199254740993}' }), /integer_out_of_range|outside/);
});

test("positionOf reads the SIGNED payload and refuses duplicates or no position", () => {
  const r = rec(4, { a: 1 });
  assert.deepEqual([positionOf(r).chainScope, positionOf(r).sequence], ["account:test", 4]);
  assert.throws(() => positionOf({ ...r, signed_payload: '{"chain_scope":"a","chain_scope":"b","sequence":1}' }));
  assert.throws(() => positionOf({ ...r, signed_payload: '{"chain_scope":"a","sequence":true}' }));
});

test("admit: an unknown position is remembered, the same hash is known, a different hash is equivocation with both kept and nothing else written", () => {
  const statement = rec(1, { approval_request_id: "appr-1" });
  assert.deepEqual(store.admit(statement), { code: null, known: false, evidence: [] });
  assert.equal(store.position("account:test", 1), statement.receipt_hash);
  assert.equal(store.admit(statement).known, true);
  const forked = rec(1, { approval_request_id: "appr-2" });
  const a = store.admit(forked, { spend: { statement_id: forked.receipt_hash } });
  assert.equal(a.code, AUTHORITY_EQUIVOCATED);
  assert.deepEqual(a.evidence[0].held, statement);
  assert.deepEqual(a.evidence[0].presented, forked);
  assert.equal(store.position("account:test", 1), statement.receipt_hash, "the held record stays");
  assert.equal(store.get("approvals", "appr-2"), null, "no spend written on equivocation");
  assert.equal(store.get("evidence", JSON.stringify(["account:test", 1])).length, 1);
  store.admit(forked);
  assert.equal(store.get("evidence", JSON.stringify(["account:test", 1])).length, 1, "the same evidence is not appended twice");
});

test("admit with spend: the approval named by the statement is spent once; a re-minted statement for it is approval_already_used", () => {
  const statement = rec(1, { approval_request_id: "appr-1" });
  store.admit(statement);
  const decision = rec(2, { verdict: "allow" }, "requisition.lab.decision.v0");
  assert.equal(store.admit(decision, { spend: { statement_id: statement.receipt_hash, tool: "t" } }).code, null);
  assert.equal(store.get("approvals", "appr-1").statement_id, statement.receipt_hash);
  assert.equal(store.get("ran", statement.receipt_hash).approval_request_id, "appr-1");
  const reminted = rec(3, { approval_request_id: "appr-1" });
  store.admit(reminted);
  const again = rec(4, { verdict: "allow" }, "requisition.lab.decision.v0");
  assert.equal(store.admit(again, { spend: { statement_id: reminted.receipt_hash } }).code, APPROVAL_ALREADY_USED);
});

test("admit with spend: the same statement twice is statement_already_used; an unknown approval is approval_unknown (fail closed)", () => {
  const st1 = rec(1, { approval_request_id: "appr-1" });
  store.admit(st1);
  assert.equal(store.admit(rec(2, {}, "requisition.lab.decision.v0"), { spend: { statement_id: st1.receipt_hash, approval_request_id: "appr-x" } }).code, null);
  assert.equal(store.admit(rec(3, {}, "requisition.lab.decision.v0"), { spend: { statement_id: st1.receipt_hash, approval_request_id: "appr-y" } }).code, STATEMENT_ALREADY_USED);
  assert.equal(store.admit(rec(4, {}, "requisition.lab.decision.v0"), { spend: { statement_id: "f".repeat(64) } }).code, APPROVAL_UNKNOWN);
});

test("admit is committed before it returns: a second process sees the spend and is refused", async () => {
  const st = rec(1, { approval_request_id: "appr-1" });
  store.admit(st);
  assert.equal(store.admit(rec(2, {}, "requisition.lab.decision.v0"), { spend: { statement_id: st.receipt_hash } }).code, null);
  const child = join(ROOT_DIR, "test", "support", "store-child.ts");
  const out = await run(process.execPath, [child, join(dir, "store.db"), "admit", "other-statement", JSON.stringify(rec(3, {}, "requisition.lab.decision.v0"))]);
  assert.equal(out.stdout.trim(), APPROVAL_ALREADY_USED);
});

test("admit across 8 processes racing one approval: exactly one admitted", async () => {
  store.close();
  const child = join(ROOT_DIR, "test", "support", "store-child.ts");
  const outs = await Promise.all(Array.from({ length: 8 }, (_, i) => run(process.execPath,
    [child, join(dir, "store.db"), "admit", "statement-" + i, JSON.stringify(rec(10 + i, {}, "requisition.lab.decision.v0"))])));
  const results = outs.map((o) => o.stdout.trim());
  assert.equal(results.filter((r) => r === "admitted").length, 1, results.join(","));
  assert.equal(results.filter((r) => r === APPROVAL_ALREADY_USED).length, 7, results.join(","));
  store = new Store(join(dir, "store.db"), clock.fn);
});

// --- the spend, the engine settings, busy and file modes ------------------------------------------------------------------------------------------

test("a refused spend still commits the new position and the statement's approval (Python's admit returns inside the transaction)", () => {
  const st1 = rec(1, { approval_request_id: "appr-1" });
  store.admit(st1);
  store.admit(rec(2, {}, "requisition.lab.decision.v0"), { spend: { statement_id: st1.receipt_hash } });
  const reminted = rec(3, { approval_request_id: "appr-1" });
  const d1 = rec(4, {}, "requisition.lab.decision.v0");
  assert.equal(store.admit(reminted).code, null);
  assert.equal(store.admit(d1, { spend: { statement_id: reminted.receipt_hash } }).code, APPROVAL_ALREADY_USED);
  assert.equal(store.position("account:test", 4), d1.receipt_hash, "kept after approval_already_used");
  const d2 = rec(5, {}, "requisition.lab.decision.v0");
  assert.equal(store.admit(d2, { spend: { statement_id: st1.receipt_hash, approval_request_id: "appr-z" } }).code, STATEMENT_ALREADY_USED);
  assert.equal(store.position("account:test", 5), d2.receipt_hash, "kept after statement_already_used");
  const st9 = rec(6, { approval_request_id: "appr-9" });
  const d3 = rec(7, {}, "requisition.lab.decision.v0");
  assert.equal(store.admit(d3, { spend: { statement_id: "e".repeat(64) } }).code, APPROVAL_UNKNOWN);
  assert.equal(store.position("account:test", 7), d3.receipt_hash, "kept after approval_unknown");
  const unknownStatement = store.admit(st9, { spend: { statement_id: st9.receipt_hash } });
  assert.equal(unknownStatement.code, null, "the statement's own approval is remembered before the spend in the same call");
  assert.equal(store.get("statement_approvals", st9.receipt_hash), "appr-9");
});

test("WAL and synchronous=FULL, with a busy timeout, as the open connection reports them", () => {
  const p = store.pragmas();
  assert.equal(p.journal_mode, "wal");
  assert.equal(p.synchronous, 2);
  assert.equal(p.busy_timeout, 5000);
});

test("the database file and its -wal/-shm files are 0600", () => {
  store.createIfAbsent("ran", "k", { a: 1 });
  for (const suffix of ["", "-wal", "-shm"]) {
    const f = join(dir, "store.db" + suffix);
    assert.ok(existsSync(f), f);
    assert.equal(statSync(f).mode & 0o777, 0o600, f);
  }
});

test("a store held by another writer past the busy timeout is a StoreError (callers fail closed), nothing written", () => {
  store.close();
  store = new Store(join(dir, "store.db"), clock.fn, { busyTimeoutMs: 50 });
  const holder = new DatabaseSync(join(dir, "store.db"));
  holder.exec("BEGIN IMMEDIATE");
  try {
    const st = rec(1, { approval_request_id: "appr-1" });
    assert.throws(() => store.admit(st), StoreError);
    assert.throws(() => store.createIfAbsent("ran", "k", 1), StoreError);
  } finally {
    holder.exec("ROLLBACK");
    holder.close();
  }
  assert.equal(store.position("account:test", 1), null);
});

test("a transaction that fails midway is rolled back, never half-committed (closeProposal is atomic)", () => {
  const [, reservation] = store.reserveProposal("h", "payments.refund_send");
  store.recordFiled("h", reservation, "r1");
  assert.throws(() => store.closeProposal("h", "r1", 1n as unknown as string)); // the second write cannot be encoded
  assert.equal(store.openProposal("h").request_id, "r1", "the first write (the delete) was rolled back");
  assert.equal(store.get("closed", "r1"), null);
  store.closeProposal("h", "r1", "spent");
  assert.equal(store.openProposal("h"), null, "the store is usable after the rollback");
});

// --- an existing store file's mode and settings -------------------------------------------------------------

test("an existing store file with a mode wider than 0600 is refused (fail closed)", () => {
  const path = join(dir, "loose.db");
  writeFileSync(path, "");
  chmodSync(path, 0o644);
  assert.throws(() => new Store(path, clock.fn), StoreError);
  chmodSync(path, 0o600);
  new Store(path, clock.fn).close();
});

// --- the store's folder and file are this account's alone ------------------------------------------------------
// Another account of a shared host could make the folder first and plant the store file, or a link at its name; it is
// played here by the folder's mode, by a link, and by the account the owner is compared with (process.getuid).

test("a folder every account may write (no sticky bit) is refused, and nothing is made in it", () => {
  const open = join(dir, "open");
  mkdirSync(open);
  chmodSync(open, 0o777);
  assert.throws(() => new Store(join(open, "store.db"), clock.fn), /every account may write/);
  assert.deepEqual(readdirSync(open), []);
});

test("a folder another account owns is refused", () => {
  const theirs = join(dir, "theirs");
  mkdirSync(theirs, { mode: 0o700 });
  const owner = statSync(theirs).uid;
  const getuid = mock.method(process as unknown as { getuid: () => number }, "getuid", () => owner + 1);
  try {
    // the folder itself is refused (its own path named), before anything is made in it
    assert.throws(() => new Store(join(theirs, "store.db"), clock.fn), (e: Error) => e.message.includes(`${theirs}: owned by another account`));
  } finally {
    getuid.mock.restore();
  }
  assert.deepEqual(readdirSync(theirs), []);
});

test("a link at the store's name is refused, never followed", () => {
  const victim = join(dir, "victim.db");
  writeFileSync(victim, "");
  chmodSync(victim, 0o600);
  const path = join(dir, "linked.db");
  symlinkSync(victim, path);
  assert.throws(() => new Store(path, clock.fn), /a link/);
  assert.equal(statSync(victim).size, 0);
});

test("a link at the store's folder is refused, and nothing is made where it points", () => {
  const target = join(dir, "private");
  mkdirSync(target, { mode: 0o700 });
  symlinkSync(target, join(dir, "linked"));
  assert.throws(() => new Store(join(dir, "linked", "store.db"), clock.fn), /a link, not a folder/);
  assert.deepEqual(readdirSync(target), []);
});

test("the store's folder, when the store makes it, is mode 0700 whatever the process's default", () => {
  const folder = join(dir, "made-here");
  const previous = process.umask(0o022);
  try {
    new Store(join(folder, "store.db"), clock.fn).close();
  } finally {
    process.umask(previous);
  }
  assert.equal(statSync(folder).mode & 0o7777, 0o700);
});

test("a folder every account may write WITH the sticky bit is accepted (no account can swap another's names)", () => {
  const sticky = join(dir, "sticky");
  mkdirSync(sticky);
  chmodSync(sticky, 0o1777);
  new Store(join(sticky, "store.db"), clock.fn).close();
  assert.equal(statSync(join(sticky, "store.db")).mode & 0o777, 0o600);
});

test("a folder another group may write is refused, and nothing is made in it", () => {
  const shared = join(dir, "shared");
  mkdirSync(shared);
  chmodSync(shared, 0o770);
  const group = statSync(shared).gid;
  const getgid = mock.method(process as unknown as { getgid: () => number }, "getgid", () => group + 1);
  try {
    assert.throws(() => new Store(join(shared, "store.db"), clock.fn), (e: Error) => e.message.includes(`${shared}: the group ${group}`));
  } finally {
    getgid.mock.restore();
  }
  assert.deepEqual(readdirSync(shared), []);
});

test("a folder at the store's name is refused as not a regular file", () => {
  const path = join(dir, "folder.db");
  mkdirSync(path, { mode: 0o700 });
  assert.throws(() => new Store(path, clock.fn), /not a regular file/);
});

test("a store file another account owns is refused (the file's own owner check, in a folder of this account)", () => {
  const path = join(dir, "theirs.db");
  writeFileSync(path, "");
  chmodSync(path, 0o600);
  const owner = statSync(path).uid;
  const getuid = mock.method(process as unknown as { getuid: () => number }, "getuid", () => owner + 1);
  try {
    assert.throws(() => newOrOwnFile(path), (e: Error) => e.message.includes(`${path}: owned by another account (uid ${owner})`));
  } finally {
    getuid.mock.restore();
  }
});

test("the engine settings are read back; anything but WAL + synchronous=FULL is refused", () => {
  checkPragmas({ journal_mode: "wal", synchronous: 2, busy_timeout: 5000 });
  assert.throws(() => checkPragmas({ journal_mode: "delete", synchronous: 2, busy_timeout: 5000 }), StoreError);
  assert.throws(() => checkPragmas({ journal_mode: "wal", synchronous: 1, busy_timeout: 5000 }), StoreError);
});

test("the constructor reads the settings back and refuses a store whose journal is not WAL (as on a filesystem without WAL)", () => {
  // node:sqlite answers PRAGMA journal_mode = "delete" here, as SQLite does where WAL cannot be enabled
  const original = DatabaseSync.prototype.prepare;
  const spy = mock.method(DatabaseSync.prototype, "prepare", function (this: DatabaseSync, sql: string) {
    if (sql === "PRAGMA journal_mode") return { get: () => ({ journal_mode: "delete" }) } as any;
    return original.call(this, sql);
  });
  try {
    assert.throws(() => new Store(join(dir, "nowal.db"), clock.fn), StoreError);
  } finally {
    spy.mock.restore();
  }
  new Store(join(dir, "nowal.db"), clock.fn).close();
});
