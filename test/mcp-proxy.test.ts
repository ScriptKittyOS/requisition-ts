// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// src/mcp/proxy.ts: the gated tools/call flow, transport-independent.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { KeyRegistry } from "../src/keys.ts";
import { parseStrict } from "../src/json.ts";
import { resultDigest } from "../src/gate.ts";
import { idempotencyKey } from "../src/store.ts";
import * as copy from "./support/canonical-copy.ts";
import { harness, call, MODERN_META } from "./support/proxy-harness.ts";
import { ACT_TYPE, refundArgs, argumentsObject } from "./support/clock.ts";

const pendingId = (r: any) => r.body.result._meta.requisition.request_id as string;

test("modern tools/list is filtered to registered tools and keeps ttlMs/cacheScope and resultType", async () => {
  const h = await harness();
  try {
    const r = await h.proxy.handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: MODERN_META } }, h.ctx);
    assert.equal(r.status, 200);
    assert.deepEqual(r.body!.result.tools.map((t: any) => t.name), ["payments_refund_send"]);
    assert.equal(r.body!.result.resultType, "complete");
    assert.equal(typeof r.body!.result.ttlMs, "number");
    assert.ok(["public", "private"].includes(r.body!.result.cacheScope));
  } finally { await h.done(); }
});

test("a request the proxy sends upstream carries the proxy's own id, upstream-<pid>-<n>", async () => {
  const h = await harness();
  try {
    await h.proxy.handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: MODERN_META } }, h.ctx);
    const ids = h.up.received.map((m: any) => m.id).filter((id: unknown) => id !== undefined);
    assert.ok(ids.length > 0, "nothing reached the upstream");
    for (const id of ids) assert.match(String(id), new RegExp("^upstream-" + process.pid + "-[0-9]+$"));
  } finally { await h.done(); }
});

test("a modern tools/list from an upstream that omits ttlMs/cacheScope gets 0/private (required by 2026-07-28)", async () => {
  const h = await harness();
  try {
    h.up.ttl = false;
    const r = await h.proxy.handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: MODERN_META } }, h.ctx);
    assert.equal(r.body!.result.ttlMs, 0);
    assert.equal(r.body!.result.cacheScope, "private");
  } finally { await h.done(); }
});

test("an unapproved call is held: isError 'awaiting approval', the request id and approval url in _meta, nothing forwarded", async () => {
  const h = await harness();
  try {
    const r = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true);
    assert.match(r.body!.result.content[0].text, /awaiting approval/);
    assert.equal(r.body!.result._meta.requisition.status, "pending");
    assert.match(pendingId(r), /^[0-9a-f-]{36}$/);
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

test("after approval the call is forwarded ONCE with exactly the approved arguments, the claim already committed when it runs", async () => {
  const h = await harness();
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    h.fake.approve(pendingId(first));
    h.up.observe = () => h.store.get("ran", [...h.fake.statements.keys()][0]);
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, false, JSON.stringify(r.body));
    assert.equal(h.up.executions.length, 1);
    assert.deepEqual(h.up.executions[0].arguments, refundArgs());
    assert.ok(h.up.executions[0].observed, "the single-use claim was committed before the upstream ran");
    assert.match(r.body!.result._meta.requisition.statement_id, /^[0-9a-f]{64}$/);
  } finally { await h.done(); }
});

test("a retry of the same call (same caller, same JSON-RPC id) answers the stored result; the tool is not run again", async () => {
  const h = await harness();
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    const a = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    const b = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(h.up.executions.length, 1);
    assert.equal(b.body!.result._meta.requisition.replayed, true);
    assert.deepEqual(b.body!.result.content, a.body!.result.content);
  } finally { await h.done(); }
});

test("a new call after the approval was used needs a new approval (pending), never a second run", async () => {
  const h = await harness();
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    const again = await h.proxy.handleMessage(call(3, refundArgs()), h.ctx);
    assert.equal(again.body!.result.isError, true);
    assert.equal(again.body!.result._meta.requisition.status, "pending");
    assert.equal(h.up.executions.length, 1);
  } finally { await h.done(); }
});

test("two callers with the same JSON-RPC id never share a call key or a result", async () => {
  const h = await harness();
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(7, refundArgs()), h.ctx)));
    await h.proxy.handleMessage(call(8, refundArgs()), h.ctx);
    const other = await h.proxy.handleMessage(call(8, refundArgs()), { callerId: "caller-b", transport: "http" });
    assert.notEqual(other.body!.result._meta.requisition.replayed, true);
    assert.equal(other.body!.result._meta.requisition.status, "pending");
    assert.equal(h.up.executions.length, 1);
    const ah = copy.actHash(ACT_TYPE, argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs()));
    assert.ok(h.store.get("executes", idempotencyKey("requisition-ts/mcp-proxy", "proxy-1", "caller-a", 8, ah)));
  } finally { await h.done(); }
});

test("a signed deny is refused with the SIGNED decision in _meta, verifiable under the key file; nothing forwarded", async () => {
  const h = await harness();
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    h.fake.forceDeny = "authority_freeze";
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true);
    const signed = r.body!.result._meta.requisition.decision;
    assert.equal(KeyRegistry.fromBytes(h.fake.keyFileBytes(), { acceptSigners: null }).verify(signed), true);
    assert.equal(JSON.parse(signed.signed_payload).metadata.code, "authority_freeze");
    assert.equal(createHash("sha256").update(signed.signed_payload).digest("hex"), signed.receipt_hash);
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

test("an allow whose signature does not verify is never forwarded", async () => {
  const h = await harness({ keys: "other" });
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    if (first.body!.result._meta?.requisition?.request_id) h.fake.approve(pendingId(first));
    else h.fake.approve([...h.fake.requests.keys()][0]);
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true);
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

test("require-PQ: an Ed25519-only allow is refused; a co-signed allow is forwarded", async () => {
  const h = await harness({ requirePq: true });
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    h.fake.approve([...h.fake.requests.keys()][0]);
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true, JSON.stringify(first.body));
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
  const h2 = await harness({ requirePq: true, fake: { cosign: "signed" } });
  try {
    h2.fake.approve(pendingId(await h2.proxy.handleMessage(call(1, refundArgs()), h2.ctx)));
    const r = await h2.proxy.handleMessage(call(2, refundArgs()), h2.ctx);
    assert.equal(r.body!.result.isError, false);
    assert.equal(h2.up.executions.length, 1);
  } finally { await h2.done(); }
});

test("an approval already spent at this relying party is refused approval_already_used; nothing forwarded", async () => {
  const h = await harness();
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    const row = [...h.fake.requests.values()][0];
    h.store.createIfAbsent("approvals", row.approval_id, { statement_id: "elsewhere" });
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true);
    assert.equal(r.body!.result._meta.requisition.code, "approval_already_used");
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

test("Requisition unreachable: isError, fail closed, nothing forwarded", async () => {
  const h = await harness();
  try {
    h.fake.down = true;
    const r = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true);
    assert.match(r.body!.result.content[0].text, /unavailable/);
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});

test("an unregistered tool is denied and never forwarded", async () => {
  const h = await harness();
  try {
    const r = await h.proxy.handleMessage(call(1, {}, "other_tool"), h.ctx);
    assert.ok(r.body!.error || r.body!.result?.isError);
    assert.equal(h.up.executions.length, 0);
    assert.equal(h.fake.calls.length, 0);
  } finally { await h.done(); }
});

test("a float argument (1.0, as the client wrote it) is refused before anything is proposed", async () => {
  const h = await harness();
  try {
    const msg = parseStrict(JSON.stringify(call(1, refundArgs())).replace('"amount_minor":1250', '"amount_minor":1250.0'));
    const r = await h.proxy.handleMessage(msg, h.ctx);
    assert.equal(r.body!.result.isError, true);
    assert.match(r.body!.result.content[0].text, /\(float_refused at args\.amount_minor\)/);
    assert.equal(h.fake.calls.length, 0);
  } finally { await h.done(); }
});

test("methods outside the allow-list are refused -32601 (resources, prompts, subscriptions); server/discover passes", async () => {
  const h = await harness();
  try {
    for (const method of ["resources/read", "prompts/get", "subscriptions/listen", "tasks/get"]) {
      const r = await h.proxy.handleMessage({ jsonrpc: "2.0", id: 1, method, params: { _meta: MODERN_META, name: "x", uri: "x" } }, h.ctx);
      assert.equal(r.body!.error.code, -32601, method);
    }
    const d = await h.proxy.handleMessage({ jsonrpc: "2.0", id: 2, method: "server/discover", params: { _meta: MODERN_META } }, h.ctx);
    assert.ok(Array.isArray(d.body!.result.supportedVersions));
  } finally { await h.done(); }
});

test("an upstream input_required (MRTR) for a gated call is refused and reported failed", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    h.up.respondWith = () => ({ resultType: "input_required", inputRequests: { a: { method: "elicitation/create", params: {} } } });
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true);
    assert.match(r.body!.result.content[0].text, /input/);
    assert.equal(h.fake.outcomes[0].outcome, "failed");
    assert.equal(h.fake.outcomes[0].detail_code, "input_required");
  } finally { await h.done(); }
});

test("an upstream timeout after forwarding never says 'did not run'; a retry is not forwarded again", async () => {
  const h = await harness({ upstreamTimeoutMs: 50 });
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    h.up.failNext = "hang";
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true);
    assert.match(r.body!.result.content[0].text, /forwarded/);
    assert.doesNotMatch(r.body!.result.content[0].text, /did not run/);
    await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(h.up.executions.length, 1);
  } finally { await h.done(); }
});

test("the outcome is reported with Python's result digest of the upstream result", async () => {
  const h = await harness({ fake: { newerRoutes: true } });
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(h.fake.outcomes.length, 1);
    assert.equal(h.fake.outcomes[0].outcome, "succeeded");
    const { _meta: _m, ...upstreamResult } = r.body!.result;
    assert.equal(h.fake.outcomes[0].result_digest, resultDigest(upstreamResult));
    assert.equal(r.body!.result._meta.requisition.outcome_report, "recorded");
  } finally { await h.done(); }
});

test("a malformed message is a JSON-RPC error with the id echoed; a notification has no reply", async () => {
  const h = await harness();
  try {
    const bad = await h.proxy.handleMessage({ jsonrpc: "1.0", id: 9, method: "tools/call" }, h.ctx);
    assert.equal(bad.body!.error.code, -32600);
    assert.equal(bad.body!.id, 9);
    const note = await h.proxy.handleMessage({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 1 } }, h.ctx);
    assert.equal(note.body, null);
  } finally { await h.done(); }
});

// --- the store, replay, x-mcp-header and cancellation ------------------------------------------------------------------------------------------
import { DatabaseSync } from "node:sqlite";
import { join as pjoin } from "node:path";

test("a busy store is fail-closed: isError, nothing forwarded", async () => {
  const h = await harness({ busyTimeoutMs: 50 });
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    const holder = new DatabaseSync(pjoin(h.dir, "store.db"));
    holder.exec("BEGIN IMMEDIATE");
    try {
      const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
      assert.equal(r.body!.result.isError, true);
      assert.equal(h.up.executions.length, 0);
    } finally { holder.exec("ROLLBACK"); holder.close(); }
  } finally { await h.done(); }
});

test("after the stored execute's not_after, the same call key never replays the old result as if new", async () => {
  const h = await harness();
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    h.clock.advance(121);
    const before = h.fake.calls.length;
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true);
    assert.match(r.body!.result.content[0].text, /already ran/);
    assert.notEqual(r.body!.result._meta.requisition.replayed, true);
    assert.equal(h.up.executions.length, 1);
    assert.equal(h.fake.calls.length, before, "nothing proposed or executed");
  } finally { await h.done(); }
});

test("a tool whose x-mcp-header annotation is invalid is dropped from tools/list and its calls are refused", async () => {
  const h = await harness();
  try {
    h.up.invalidAnnotation = true;
    const list = await h.proxy.handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: MODERN_META } }, h.ctx);
    assert.deepEqual(list.body!.result.tools, []);
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.ok(r.body!.error || r.body!.result?.isError);
    assert.equal(h.fake.calls.length, 0);
  } finally { await h.done(); }
});

test("notifications/cancelled for a forwarded call: the cancel is forwarded, the claim kept, no reply, never forwarded again", async () => {
  const h = await harness();
  try {
    h.fake.approve(pendingId(await h.proxy.handleMessage(call(1, refundArgs()), h.ctx)));
    h.upstream.slowMs = 150;
    const inflight = h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    await new Promise((r) => setTimeout(r, 40));
    const note = await h.proxy.handleMessage({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 2 } }, h.ctx);
    assert.equal(note.body, null);
    const answered = await inflight;
    assert.equal(answered.body, null, "no response for a cancelled request");
    assert.equal(h.upstream.cancels.length, 1);
    const upstreamCallId = (h.up.received.find((m: any) => m.method === "tools/call") as any).id;
    assert.equal((h.upstream.cancels[0] as any).params.requestId, upstreamCallId);
    assert.ok(h.store.get("ran", [...h.fake.statements.keys()][0]), "the claim is never released");
    h.upstream.slowMs = 0;
    const retry = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(retry.body!.result.isError, true);
    assert.match(retry.body!.result.content[0].text, /forwarded/);
    assert.equal(h.up.executions.length, 1);
  } finally { await h.done(); }
});

test("an allow whose signed exec_not_after has passed is never forwarded (the replayed allow is checked again)", async () => {
  const h = await harness();
  try {
    const first = await h.proxy.handleMessage(call(1, refundArgs()), h.ctx);
    h.fake.approve(pendingId(first));
    const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());
    const sanction = await h.gate.awaitDecision(await h.gate.propose(ACT_TYPE, args, { caller: h.proxy.proposalCaller("caller-a"), tool: "payments_refund_send" }), args, { deadlineMs: 500, pollMs: 5 });
    const key = idempotencyKey("requisition-ts/mcp-proxy", "proxy-1", "caller-a", 2, copy.actHash(ACT_TYPE, args));
    assert.equal((await h.gate.execute(sanction, args, key)).allowed, true);
    h.clock.advance(61); // past exec_not_after (now + 60 s), before the body's not_after (now + 120 s)
    const r = await h.proxy.handleMessage(call(2, refundArgs()), h.ctx);
    assert.equal(r.body!.result.isError, true);
    assert.match(r.body!.result.content[0].text, /exec_not_after/);
    assert.equal(h.up.executions.length, 0);
  } finally { await h.done(); }
});
