// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// One approval, at most one effect, across two operating-system processes with separate store files. Process 1 is the
// proxy (the command, --http). Process 2 is the SDK without a caller built with adoptOpenRequests: true
// (test/support/sdk-racer.ts), the one path left on which a second store reaches the proxy's request: it adopts it
// through the act-hash lookup and executes under the proxy's own execute key, so in one second both processes send
// byte-identical execute bodies. Requisition answers one of them `replayed: false` and the other `replayed: true`;
// the release rule decides, and the tool runs once per approval.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { FakeRequisition } from "./support/fake-requisition.ts";
import { FakeUpstream } from "./support/fake-upstream.ts";
import { call } from "./support/proxy-harness.ts";
import { ACT_TYPE, SEED_SCHEMA, TOOL, refundArgs } from "./support/clock.ts";
import { ROOT } from "./support/vectors.ts";

test("the proxy process and an SDK process (adoptOpenRequests) race identical bodies on ONE approval: the tool runs once per approval, and the release rule decides", async () => {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-race-"));
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null }, newerRoutes: true });
  await fake.start();
  const up = new FakeUpstream();
  const upstreamUrl = await up.startHttp();
  const children: ChildProcess[] = [];
  const token = "tok_caller_a_0123456789";
  try {
    writeFileSync(join(dir, "credential"), fake.credential, { mode: 0o600 });
    writeFileSync(join(dir, "keys.json"), fake.keyFileBytes());
    writeFileSync(join(dir, "tokens.json"), JSON.stringify({ [createHash("sha256").update(token).digest("hex")]: "caller-a" }));
    writeFileSync(join(dir, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
    writeFileSync(join(dir, "proxy.json"), JSON.stringify({
      requisition: { url: fake.baseUrl, credential_file: join(dir, "credential"), principal: fake.principal, keys_file: join(dir, "keys.json"),
        accept_signers: ["dev"], require_pq: false, approval_base_url: "http://127.0.0.1:4000" },
      store: join(dir, "proxy.db"), allow_single_instance_store: true, seed: join(dir, "seed.json"), tools: { [TOOL]: ACT_TYPE },
      agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", upstream: { url: upstreamUrl }, http: { tokens_file: join(dir, "tokens.json") },
    }));
    const proxy = spawn(process.execPath, [join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", join(dir, "proxy.json"), "--http", "--port", "0"], { stdio: ["ignore", "ignore", "pipe"] });
    children.push(proxy);
    const url = await new Promise<string>((resolve, reject) => {
      let err = "";
      proxy.stderr!.on("data", (d: Buffer) => { err += d; const m = /listening on (\S+)/.exec(err); if (m) resolve(m[1]); });
      proxy.on("close", (exit) => reject(new Error(`the proxy exited ${exit}: ${err}`)));
    });
    const sdk = spawn(process.execPath, [join(ROOT, "test", "support", "sdk-racer.ts"), JSON.stringify({ baseUrl: fake.baseUrl, credential: fake.credential,
      principal: fake.principal, keysFile: join(dir, "keys.json"), store: join(dir, "sdk.db"), upstreamUrl, proxyId: "proxy-1", callerId: "caller-a" })],
    { stdio: ["pipe", "pipe", "inherit"] });
    children.push(sdk);
    const lines = createInterface({ input: sdk.stdout! })[Symbol.asyncIterator]();
    const ask = async (cmd: Record<string, unknown>): Promise<any> => { sdk.stdin!.write(JSON.stringify(cmd) + "\n"); return JSON.parse((await lines.next()).value); };
    const headers = { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: "Bearer " + token,
      "mcp-protocol-version": "2026-07-28", "mcp-method": "tools/call", "mcp-name": TOOL };
    const post = async (id: number, args: Record<string, unknown>): Promise<any> =>
      (await fetch(url, { method: "POST", headers, body: JSON.stringify(call(id, args)) })).json();

    let decidedByRelease = 0;
    const ROUNDS = 4;
    for (let round = 1; round <= ROUNDS; round++) {
      const amount = 2000 + round;
      const before = up.executions.length;
      const asked = await post(round, refundArgs({ amount_minor: amount }));
      assert.match(asked.result.content[0].text, /awaiting approval/);
      const requestId = asked.result._meta.requisition.request_id;
      fake.approve(requestId); // ONE approval for this round
      const prepared = await ask({ op: "prepare", rpcId: round, amount });
      assert.deepEqual(prepared, { status: "sanctioned", requestId }, "the SDK process adopted the proxy's one request");
      await new Promise((r) => setTimeout(r, 1000 - (Date.now() % 1000) + 20)); // just after a second starts: one not_after for both bodies
      const [byProxy, bySdk] = await Promise.all([post(round, refundArgs({ amount_minor: amount })), ask({ op: "go", rpcId: round, amount })]);
      const say = JSON.stringify({ proxy: byProxy.result?.content?.[0]?.text, proxyCode: byProxy.result?._meta?.requisition?.code, sdk: bySdk });
      assert.equal(up.executions.length - before, 1, `round ${round}: upstream executions for ONE approval: ${up.executions.length - before} ${say}`);
      assert.equal([byProxy.result.isError === false, bySdk.ran === true].filter(Boolean).length, 1, say);
      if (byProxy.result._meta?.requisition?.code === "release_replayed" || bySdk.code === "release_replayed") decidedByRelease++;
    }
    console.log(`rounds decided by the release rule (one side answered release_replayed): ${decidedByRelease} of ${ROUNDS}`);
    assert.equal(fake.requests.size, ROUNDS, "one request, one approval, per round");
    assert.equal(fake.spent.size, ROUNDS);
    assert.ok(decidedByRelease >= 1, `at least one round raced two identical bodies and the release rule decided (${decidedByRelease} of ${ROUNDS})`);
  } finally {
    const closed = children.map((c) => new Promise((r) => (c.exitCode !== null || c.signalCode !== null ? r(null) : c.on("close", r))));
    for (const c of children) { c.stdin?.end(); c.kill("SIGTERM"); }
    await Promise.all(closed);
    await fake.stop();
    await up.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});
