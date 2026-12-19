// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// src/client.ts against the fake (requisition-aws tests/test_client_store_gate.py, test_newer_routes.py).
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { inspect } from "node:util";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client, RequisitionRefused, RequisitionUnavailable, plaintextAllowed, instant, parseInstant } from "../src/client.ts";
import * as copy from "./support/canonical-copy.ts";
import { FakeRequisition, TEST_CREDENTIAL } from "./support/fake-requisition.ts";
import { ACT_TYPE, Clock, argumentsObject, refundArgs } from "./support/clock.ts";

let fake: FakeRequisition;
let client: Client;
const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, refundArgs());

beforeEach(async () => {
  fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null }, now: new Clock().now });
  await fake.start();
  client = new Client({ baseUrl: fake.baseUrl, credential: fake.credential, principal: fake.principal, timeoutMs: 5000 });
});
afterEach(async () => fake.stop());

test("propose files a request and answers its id; the body carries no unknown member", async () => {
  const answer = await client.propose(ACT_TYPE, args);
  assert.equal(answer.status, "pending");
  assert.match(answer.request_id, /^[0-9a-f-]{36}$/);
  assert.deepEqual(Object.keys(JSON.parse(fake.calls[0].body.toString())).sort(), ["act_hash", "act_hash_alg", "act_type", "display", "principal"]);
});

test("the bearer credential is sent only in Authorization and never shown by toString, JSON or inspect", async () => {
  await client.propose(ACT_TYPE, args);
  assert.equal(fake.calls[0].headers["authorization"], "Bearer " + fake.credential);
  for (const shown of [String(client), JSON.stringify(client), inspect(client, { depth: 5 })]) {
    assert.equal(shown.includes(fake.credential), false, shown);
  }
});

test("GET /v1/keys is sent without a credential", async () => {
  const raw = await client.keys();
  assert.deepEqual(raw, fake.keyFileBytes());
  const call = fake.calls.find((x) => x.path === "/v1/keys")!;
  assert.equal(call.headers["authorization"], undefined);
});

test("a 4xx {error} is RequisitionRefused with the code; a 5xx and a dropped connection are RequisitionUnavailable", async () => {
  await assert.rejects(client.getRequest("00000000-0000-4000-8000-000000000000"), (e: any) => e instanceof RequisitionRefused && e.code === "sanction_request_unknown" && e.status === 404);
  fake.statusOverride = 503;
  await assert.rejects(client.propose(ACT_TYPE, args), RequisitionUnavailable);
  fake.statusOverride = null;
  fake.down = true;
  await assert.rejects(client.propose(ACT_TYPE, args), RequisitionUnavailable);
});

test("an unreachable server is RequisitionUnavailable", async () => {
  const dead = new Client({ baseUrl: "http://127.0.0.1:9", credential: TEST_CREDENTIAL, principal: "p", timeoutMs: 500 });
  await assert.rejects(dead.propose(ACT_TYPE, args), RequisitionUnavailable);
});

test("an answer with duplicate members, or no JSON object, is RequisitionUnavailable (never trusted)", async () => {
  const { request_id } = await client.propose(ACT_TYPE, args);
  fake.rawResponse = { path: "/v1/sanction-requests/" + request_id, status: 200, body: '{"status":"pending","status":"sanctioned"}' };
  await assert.rejects(client.getRequest(request_id), RequisitionUnavailable);
  fake.rawResponse = { path: "/v1/sanction-requests/" + request_id, status: 200, body: "[]" };
  await assert.rejects(client.getRequest(request_id), RequisitionUnavailable);
});

test("an answer carrying an integer above 2^53-1 is RequisitionUnavailable, as Python's loads_strict refuses it", async () => {
  const { request_id } = await client.propose(ACT_TYPE, args);
  const path = "/v1/sanction-requests/" + request_id;
  fake.rawResponse = { path, status: 200, body: '{"status":"pending","count":9007199254740993}' };
  await assert.rejects(client.getRequest(request_id), RequisitionUnavailable);
  // the bound is exactly +-(2^53-1): the largest safe integer, and a fraction, are still read
  fake.rawResponse = { path, status: 200, body: '{"status":"pending","count":9007199254740991,"ratio":1.5}' };
  assert.equal((await client.getRequest(request_id)).status, "pending");
});

test("getRequest refuses a non-UUID before sending; execute refuses a bad nonce or instant before sending", async () => {
  await assert.rejects(client.getRequest("../keys"), /UUID/);
  assert.throws(() => client.executeBody(ACT_TYPE, args, "s", "bad nonce!", "2026-11-09T12:02:00Z"), /nonce/);
  assert.throws(() => client.executeBody(ACT_TYPE, args, "s", "ok", "2026-11-09 12:02"), /not_after/);
  assert.equal(fake.calls.length, 0);
});

test("plain http only to loopback, or a private IP literal when allowed; names never", () => {
  assert.throws(() => new Client({ baseUrl: "http://requisition.example", credential: TEST_CREDENTIAL, principal: "p" }), /https/);
  assert.throws(() => new Client({ baseUrl: "http://10.0.0.5", credential: TEST_CREDENTIAL, principal: "p" }), /https/);
  new Client({ baseUrl: "http://10.0.0.5", credential: TEST_CREDENTIAL, principal: "p", allowPlaintextPrivate: true });
  new Client({ baseUrl: "https://requisition.example", credential: TEST_CREDENTIAL, principal: "p" });
  // a name is never loopback, localhost included: it resolves where a resolver or a hosts file says
  assert.equal(plaintextAllowed("localhost", false), false);
  assert.equal(plaintextAllowed("localhost", true), false);
  assert.throws(() => new Client({ baseUrl: "http://localhost:4000", credential: TEST_CREDENTIAL, principal: "p" }), /https/);
  new Client({ baseUrl: "http://127.0.0.1:4000", credential: TEST_CREDENTIAL, principal: "p" });
  assert.equal(plaintextAllowed("127.0.0.2", false), true);
  assert.equal(plaintextAllowed("::1", false), true);
  assert.equal(plaintextAllowed("8.8.8.8", true), false);
  assert.equal(plaintextAllowed("internal.corp", true), false);
  assert.throws(() => new Client({ baseUrl: "ftp://x", credential: TEST_CREDENTIAL, principal: "p" }), /http/);
  assert.throws(() => new Client({ baseUrl: "https://x", credential: "", principal: "p" }), /credential/);
});

test("instants are the spec's spelling", () => {
  assert.equal(instant(new Date(Date.UTC(2026, 10, 9, 12, 0, 0, 999))), "2026-11-09T12:00:00Z");
  assert.equal(parseInstant("2026-11-09T12:00:00Z")?.getTime(), Date.UTC(2026, 10, 9, 12));
  assert.equal(parseInstant("2026-11-09T12:00:00.000Z"), null);
  assert.equal(parseInstant(7), null);
});

test("lookup and outcome routes absent: lookup 405 and outcomes 404 mean unsupported (null), remembered; idempotency_key is not sent", async () => {
  const ah = copy.actHash(ACT_TYPE, args);
  assert.equal(await client.findByActHash(ah), null);
  assert.equal(client.features.lookup, false);
  const before = fake.calls.length;
  assert.equal(await client.findByActHash(ah), null);
  assert.equal(fake.calls.length, before, "remembered: not asked again");
  await client.propose(ACT_TYPE, args, { idempotencyKey: "a".repeat(64) });
  const body = JSON.parse(fake.calls.at(-1)!.body.toString());
  assert.equal("idempotency_key" in body, false);
  assert.equal(await client.reportOutcome("s".repeat(64), "6".repeat(64), "succeeded", "7".repeat(64)), null);
  assert.equal(client.features.outcomes, false);
});

test("lookup and outcome routes present: lookup answers the caller's rows and idempotency_key is then sent", async () => {
  fake.newerRoutes = true;
  const ah = copy.actHash(ACT_TYPE, args);
  assert.deepEqual(await client.findByActHash(ah), []);
  assert.equal(client.features.lookup, true);
  await client.propose(ACT_TYPE, args, { idempotencyKey: "a".repeat(64) });
  assert.equal(JSON.parse(fake.calls.at(-1)!.body.toString()).idempotency_key, "a".repeat(64));
  const rows = await client.findByActHash(ah);
  assert.equal(rows!.length, 1);
  assert.equal(rows![0].status, "pending");
  await assert.rejects(client.findByActHash("A".repeat(96)), /sha384/);
});

test("a unix socket carries the same API", async () => {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-sock-"));
  const sockFake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null } });
  const base = await sockFake.start(join(dir, "r.sock"));
  try {
    const uc = new Client({ baseUrl: base, credential: sockFake.credential, principal: sockFake.principal, unixSocket: join(dir, "r.sock") });
    assert.equal((await uc.propose(ACT_TYPE, args)).status, "pending");
  } finally {
    await sockFake.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- no answer is read past 1 MiB (an answer nobody has authenticated yet must not size what is kept) ------------------

const LIMIT = 1024 * 1024;
const refusedUnread = (e: any) => e instanceof RequisitionUnavailable && /more than 1048576 bytes; refused unread/.test(e.message);

test("an answer over 1 MiB is refused unread on every route: the key file, a statement read, an execute, an error body", async () => {
  const rid = "11111111-2222-4333-8444-555555555555";
  const routes: Array<[string, number, () => Promise<unknown>]> = [
    ["/v1/keys", 200, () => client.keys()],
    ["/v1/sanction-requests/" + rid, 200, () => client.getRequest(rid)],
    ["/v1/execute", 200, () => client.execute(Buffer.from("{}"))],
    ["/v1/sanction-requests", 409, () => client.propose(ACT_TYPE, args)],
  ];
  for (const [path, status, run] of routes) {
    fake.rawResponse = { path, status, body: "x".repeat(LIMIT + 1) };
    await assert.rejects(run(), refusedUnread, path);
  }
  fake.rawResponse = { path: "/v1/keys", status: 200, body: "k".repeat(LIMIT) }; // exactly the bound: read
  assert.equal((await client.keys()).length, LIMIT);
});

test("an answer over 1 MiB with no content-length (chunked) is refused once the bound is passed, not read to its end", async () => {
  let written = 0;
  const server = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" }); // no content-length: chunked
    const chunk = "y".repeat(64 * 1024);
    const pump = () => {
      while (written < 64 * LIMIT && !res.destroyed) {
        written += chunk.length;
        if (!res.write(chunk)) return void res.once("drain", pump);
      }
      res.end();
    };
    pump();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    const port = (server.address() as { port: number }).port;
    const c = new Client({ baseUrl: `http://127.0.0.1:${port}`, credential: TEST_CREDENTIAL, principal: "p", timeoutMs: 5000 });
    await assert.rejects(c.keys(), refusedUnread);
    assert.ok(written < 64 * LIMIT, `the server was not read to its end (${written} bytes written)`);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test("over a unix socket too, an answer over 1 MiB is refused unread", async () => {
  const dir = mkdtempSync(join(tmpdir(), "rq-"));
  const sockFake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null } });
  const base = await sockFake.start(join(dir, "r.sock"));
  try {
    const uc = new Client({ baseUrl: base, credential: sockFake.credential, principal: sockFake.principal, unixSocket: join(dir, "r.sock") });
    sockFake.rawResponse = { path: "/v1/keys", status: 200, body: "x".repeat(LIMIT + 1) };
    await assert.rejects(uc.keys(), refusedUnread);
  } finally {
    await sockFake.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});
