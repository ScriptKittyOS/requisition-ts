// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The configuration is a closed set of members: a member the command does not read (a misspelt switch such as
// "requre_pq", or anything else) refuses to start (78) naming it, at the top level and in every section (requisition,
// http, upstream, a tools entry). Every member the README documents is accepted.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FakeRequisition } from "./support/fake-requisition.ts";
import { ACT_TYPE, SEED_SCHEMA, TOOL } from "./support/clock.ts";
import { ROOT } from "./support/vectors.ts";

let fake: FakeRequisition;
let dir: string;
let serial = 0;

before(async () => {
  fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null } });
  await fake.start();
  dir = mkdtempSync(join(tmpdir(), "requisition-ts-unknown-"));
  writeFileSync(join(dir, "credential"), fake.credential, { mode: 0o600 });
  writeFileSync(join(dir, "keys.json"), fake.keyFileBytes());
  writeFileSync(join(dir, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
  writeFileSync(join(dir, "tokens.json"), JSON.stringify({ [createHash("sha256").update("tok_a").digest("hex")]: "caller-a" }));
});

after(async () => {
  await fake.stop();
  rmSync(dir, { recursive: true, force: true });
});

/** Every member the README documents, each set to an accepted value. */
function full(top: Record<string, unknown> = {}, requisition: Record<string, unknown> = {}, http: Record<string, unknown> = {}): Record<string, unknown> {
  const n = serial++;
  return {
    requisition: { url: fake.baseUrl, credential_file: join(dir, "credential"), principal: fake.principal, keys_file: join(dir, "keys.json"),
      approval_base_url: "http://127.0.0.1:4000", require_pq: false, allow_classical_only: false, accept_signers: ["dev"], keys_max_age_seconds: 300,
      allow_plaintext_private: false, ...requisition },
    store: join(dir, `store-${n}.db`), allow_single_instance_store: true, seed: join(dir, "seed.json"), tools: { [TOOL]: ACT_TYPE },
    agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", caller_id: "local", upstream: { url: "http://127.0.0.1:9/mcp" },
    http: { tokens_file: join(dir, "tokens.json"), allowed_origins: ["http://localhost:3000"], path: "/mcp", ...http }, ...top,
  };
}

function run(cfg: Record<string, unknown>, mode: "--stdio" | "--http" = "--stdio"): Promise<{ code: number | null; stderr: string; started: boolean }> {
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

test("a member the command does not read refuses to start, naming it, at the top level and in every section", async () => {
  const cases: Array<[string, Record<string, unknown>, "--stdio" | "--http"]> = [
    ["surprise", full({ surprise: true }), "--stdio"],
    ["requisition.requre_pq", full({}, { requre_pq: true }), "--stdio"],
    ["http.allowed_origin", full({}, {}, { allowed_origin: ["http://evil.example"] }), "--http"],
  ];
  const wrong: unknown[] = [];
  for (const [name, cfg, mode] of cases) {
    const r = await run(cfg, mode);
    if (r.started || r.code !== 78 || !r.stderr.includes(name)) wrong.push([name, r.code, r.stderr.replace(/\n/g, " ").slice(0, 200)]);
  }
  assert.deepEqual(wrong, []);
});

test("the reader refuses unknown members in every section, upstream and tools entries included (no process started)", async () => {
  const { ConfigError, knownMembers } = await import("../src/config.ts");
  const base = () => full();
  const wrong: unknown[] = [];
  const refuses = (name: string, cfg: Record<string, any>) => {
    try { knownMembers(cfg); wrong.push([name, "accepted"]); } catch (e: any) { if (!(e instanceof ConfigError) || !e.message.includes(name)) wrong.push([name, String(e?.message)]); }
  };
  for (const key of ["surprise", "Store", "store ", "__proto__x", "$schema", "comment"]) refuses(key, { ...base(), [key]: 1 });
  for (const key of ["requre_pq", "requirePq", "REQUIRE_PQ", "credential", "allow_plaintext"]) { const c: any = base(); c.requisition[key] = true; refuses(`requisition.${key}`, c); }
  for (const key of ["allowed_origin", "token_file", "host"]) { const c: any = base(); c.http[key] = 1; refuses(`http.${key}`, c); }
  for (const key of ["extra", "headers"]) { const c: any = base(); c.upstream[key] = 1; refuses(`upstream`, c); }
  { const c: any = base(); c.tools = { [TOOL]: { act_type: ACT_TYPE, extra: 1 } }; refuses("tools", c); }
  assert.deepEqual(wrong, []);
});

test("control: a configuration with every documented member starts (stdio and http)", async () => {
  const s = await run(full());
  assert.ok(s.started, s.stderr);
  const h = await run(full(), "--http");
  assert.ok(h.started, h.stderr);
});
