// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// A caller is who the configuration names, so the configuration says it plainly. Over HTTP each bearer token names
// its own caller: two tokens written to one caller name would be one caller sharing its approvals, and the tokens file
// refuses that. Over stdio every process started with one configuration acts as the one caller_id it names: the
// command says which, on standard error, when it starts.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ConfigError, configTokens } from "../src/config.ts";
import { FakeRequisition } from "./support/fake-requisition.ts";
import { ACT_TYPE, SEED_SCHEMA, TOOL } from "./support/clock.ts";
import { ROOT } from "./support/vectors.ts";

const d = (t: string) => createHash("sha256").update(t).digest("hex");
let fake: FakeRequisition;
let dir: string;
let serial = 0;

before(async () => {
  fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null } });
  await fake.start();
  dir = mkdtempSync(join(tmpdir(), "requisition-ts-shared-"));
  writeFileSync(join(dir, "credential"), fake.credential, { mode: 0o600 });
  writeFileSync(join(dir, "keys.json"), fake.keyFileBytes());
  writeFileSync(join(dir, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
});

after(async () => {
  await fake.stop();
  rmSync(dir, { recursive: true, force: true });
});

function config(top: Record<string, unknown> = {}): Record<string, unknown> {
  const n = serial++;
  return {
    requisition: { url: fake.baseUrl, credential_file: join(dir, "credential"), principal: fake.principal, keys_file: join(dir, "keys.json"),
      accept_signers: ["dev"], require_pq: false, approval_base_url: "http://127.0.0.1:4000" },
    store: join(dir, `store-${n}.db`), allow_single_instance_store: true, seed: join(dir, "seed.json"), tools: { [TOOL]: ACT_TYPE },
    agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", upstream: { url: "http://127.0.0.1:9/mcp" }, ...top,
  };
}

function run(cfg: Record<string, unknown>, mode: "--stdio" | "--http"): Promise<{ code: number | null; stderr: string; started: boolean }> {
  const file = join(dir, `config-${serial++}.json`);
  writeFileSync(file, JSON.stringify(cfg));
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", file, mode, ...(mode === "--http" ? ["--port", "0"] : [])],
      { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    let listening = false;
    child.stderr.on("data", (x) => { stderr += x; if (!listening && stderr.includes("listening on")) { listening = true; child.kill("SIGTERM"); } });
    child.on("close", (code) => resolve({ code, stderr, started: listening || code === 0 }));
  });
}

test("the tokens file refuses two tokens written to one caller name (they would be one caller sharing its approvals)", async () => {
  assert.throws(() => configTokens({ [d("tok-1")]: "agents", [d("tok-2")]: "agents" }, "http.tokens_file"),
    (e: any) => e instanceof ConfigError && /http\.tokens_file/.test(e.message));
  writeFileSync(join(dir, "tokens-shared.json"), JSON.stringify({ [d("tok-1")]: "agents", [d("tok-2")]: "agents" }));
  const r = await run(config({ http: { tokens_file: join(dir, "tokens-shared.json") } }), "--http");
  assert.ok(!r.started && r.code === 78 && r.stderr.includes("http.tokens_file"), JSON.stringify(r));
});

test("control: one token per caller name starts", async () => {
  assert.equal(configTokens({ [d("tok-1")]: "agent-1", [d("tok-2")]: "agent-2" }, "http.tokens_file").size, 2);
  writeFileSync(join(dir, "tokens-two.json"), JSON.stringify({ [d("tok-1")]: "agent-1", [d("tok-2")]: "agent-2" }));
  const r = await run(config({ http: { tokens_file: join(dir, "tokens-two.json") } }), "--http");
  assert.ok(r.started, r.stderr);
});

test("stdio: the command says on standard error which caller every client of this configuration acts as", async () => {
  const absent = await run(config(), "--stdio");
  assert.equal(absent.code, 0, absent.stderr);
  assert.match(absent.stderr, /every stdio client of this configuration acts as caller "local"/);
  const named = await run(config({ caller_id: "agent-7" }), "--stdio");
  assert.match(named.stderr, /every stdio client of this configuration acts as caller "agent-7"/);
});
