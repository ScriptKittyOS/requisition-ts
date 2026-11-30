// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The upstream MCP child gets an allow-listed environment: PATH, HOME, LANG, LC_ALL, TZ and TMPDIR from the proxy's
// own environment, the names the operator lists in upstream.pass_env, and the values written in upstream.env. Nothing
// else of the proxy's environment, and never the proxy's own credential: a configuration that would hand it to the
// child refuses to start.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { StdioUpstream } from "../src/mcp/upstream.ts";
import { ConfigError, upstreamSettings } from "../src/config.ts";
import { FakeRequisition } from "./support/fake-requisition.ts";
import { ACT_TYPE, SEED_SCHEMA, TOOL } from "./support/clock.ts";
import { ROOT } from "./support/vectors.ts";

const ALLOWED = ["PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR"];
const PRINT_ENV = 'process.stdin.on("data",(d)=>{const m=JSON.parse(String(d).split("\\n")[0]);process.stdout.write(JSON.stringify({jsonrpc:"2.0",id:m.id,result:{env:process.env}})+"\\n")})';

async function childEnv(o: ConstructorParameters<typeof StdioUpstream>[2]): Promise<Record<string, string>> {
  const up = new StdioUpstream(process.execPath, ["-e", PRINT_ENV], o);
  try {
    return ((await up.request({ jsonrpc: "2.0", id: 1, method: "ping" }, { timeoutMs: 10000 })) as any).result.env;
  } finally { await up.close(); }
}

test("the child gets only the allow-listed names, the names listed to pass, and the values written; not the rest of the proxy's environment", async () => {
  process.env.GATEWAY_ONLY_SECRET = "rqc_gateway-credential-example";
  process.env.REQUISITION_OPERATOR_TOKEN = "op-token";
  process.env.UPSTREAM_API_KEY = "upstream-key";
  try {
    const env = await childEnv({ env: { UPSTREAM_REGION: "eu-west-1" }, passEnv: ["UPSTREAM_API_KEY"] } as any);
    assert.equal(env.GATEWAY_ONLY_SECRET, undefined, "the proxy's secret is not handed to the child");
    assert.equal(env.REQUISITION_OPERATOR_TOKEN, undefined);
    assert.equal(env.UPSTREAM_API_KEY, "upstream-key", "a name the operator listed is passed");
    assert.equal(env.UPSTREAM_REGION, "eu-west-1", "a value written in the configuration is passed");
    assert.equal(env.PATH, process.env.PATH);
    const unexpected = Object.keys(env).filter((k) => !ALLOWED.includes(k) && !["UPSTREAM_API_KEY", "UPSTREAM_REGION"].includes(k));
    assert.deepEqual(unexpected, [], `names the child got that nobody listed: ${unexpected.join(", ")}`);
  } finally {
    delete process.env.GATEWAY_ONLY_SECRET;
    delete process.env.REQUISITION_OPERATOR_TOKEN;
    delete process.env.UPSTREAM_API_KEY;
  }
});

test("a value that holds the proxy's credential is never handed to the child: StdioUpstream refuses to start it", () => {
  const credential = "rqc_live_credential_0123456789";
  process.env.PASSED_ON = `Bearer ${credential}`;
  try {
    for (const o of [{ env: { X: credential } }, { env: { X: `prefix-${credential}-suffix` } }, { passEnv: ["PASSED_ON"] }]) {
      assert.throws(() => new StdioUpstream(process.execPath, ["-e", "setTimeout(()=>{},10)"], { ...o, withhold: [credential] } as any),
        /credential/, JSON.stringify(o));
    }
  } finally { delete process.env.PASSED_ON; }
});

test("control: an explicit env value and a listed name reach the child", async () => {
  process.env.UPSTREAM_API_KEY = "upstream-key";
  try {
    const env = await childEnv({ env: { UPSTREAM_REGION: "eu-west-1" }, passEnv: ["UPSTREAM_API_KEY"] } as any);
    assert.equal(env.UPSTREAM_REGION, "eu-west-1");
    assert.equal(env.UPSTREAM_API_KEY, "upstream-key");
  } finally { delete process.env.UPSTREAM_API_KEY; }
});

// --- the command ------------------------------------------------------------------------------------------------

let fake: FakeRequisition;
let dir: string;
let serial = 0;

before(async () => {
  fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null } });
  await fake.start();
  dir = mkdtempSync(join(tmpdir(), "requisition-ts-upenv-"));
  writeFileSync(join(dir, "credential"), fake.credential, { mode: 0o600 });
  writeFileSync(join(dir, "keys.json"), fake.keyFileBytes());
  writeFileSync(join(dir, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
});

after(async () => {
  await fake.stop();
  rmSync(dir, { recursive: true, force: true });
});

function config(upstream: Record<string, unknown>): Record<string, unknown> {
  const n = serial++;
  return {
    requisition: { url: fake.baseUrl, credential_file: join(dir, "credential"), principal: fake.principal, keys_file: join(dir, "keys.json"),
      accept_signers: ["dev"], require_pq: false, approval_base_url: "http://127.0.0.1:4000" },
    store: join(dir, `store-${n}.db`), allow_single_instance_store: true, seed: join(dir, "seed.json"), tools: { [TOOL]: ACT_TYPE },
    agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", caller_id: "local", upstream,
  };
}

function run(cfg: Record<string, unknown>, env: Record<string, string> = {}): Promise<{ code: number | null; stderr: string }> {
  const file = join(dir, `config-${serial++}.json`);
  writeFileSync(file, JSON.stringify(cfg));
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", file, "--stdio"],
      { stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, ...env } });
    let stderr = "";
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (code) => resolve({ code, stderr }));
  });
}

test("the command: the upstream child does not see the proxy's environment beyond the allow-list and pass_env", async () => {
  const out = join(dir, "child-env.json");
  const script = `require("node:fs").writeFileSync(${JSON.stringify(out)}, JSON.stringify(process.env)); process.stdin.resume(); process.stdin.on("end", () => process.exit(0));`;
  const r = await run(config({ command: process.execPath, args: ["-e", script], env: { UPSTREAM_REGION: "eu-west-1" }, pass_env: ["UPSTREAM_API_KEY"] }),
    { GATEWAY_ONLY_SECRET: "rqc_gateway-credential-example", UPSTREAM_API_KEY: "upstream-key" });
  assert.equal(r.code, 0, r.stderr);
  for (let i = 0; i < 400 && !existsSync(out); i++) await new Promise((res) => setTimeout(res, 10));
  const env = JSON.parse(readFileSync(out, "utf8"));
  assert.equal(env.GATEWAY_ONLY_SECRET, undefined);
  assert.equal(env.UPSTREAM_API_KEY, "upstream-key");
  assert.equal(env.UPSTREAM_REGION, "eu-west-1");
});

test("the command refuses to start (78) when upstream.env or a pass_env name would hand the proxy's credential to the child", async () => {
  const cmd = { command: process.execPath, args: ["-e", "process.stdin.resume()"] };
  const a = await run(config({ ...cmd, env: { TOKEN: fake.credential } }));
  assert.ok(a.code === 78 && /credential/.test(a.stderr), JSON.stringify(a));
  const b = await run(config({ ...cmd, pass_env: ["REQUISITION_CREDENTIAL"] }), { REQUISITION_CREDENTIAL: fake.credential });
  assert.ok(b.code === 78 && /credential/.test(b.stderr), JSON.stringify(b));
});

test("upstream.pass_env must be a list of environment variable names, and upstream.env an object of names to strings (else 78, named)", async () => {
  const wrong: unknown[] = [];
  const refuses = (name: string, upstream: unknown) => {
    try {
      upstreamSettings({ upstream });
      wrong.push([name, upstream, "accepted"]);
    } catch (error: any) {
      if (!(error instanceof ConfigError) || !String(error.message).includes(name)) wrong.push([name, upstream, String(error?.message)]);
    }
  };
  for (const v of [null, "", "PATH", 1, true, {}, [""], [1], ["A B"], ["A=B"], ["1A"], [null], [["PATH"]]]) refuses("upstream.pass_env", { command: "node", pass_env: v });
  for (const v of [null, "", "A=B", 1, [], ["A"], { A: 1 }, { A: null }, { A: true }, { A: ["x"] }, { "A B": "x" }, { "": "x" }, { "A=B": "x" }]) refuses("upstream.env", { command: "node", env: v });
  assert.deepEqual(wrong, []);
  assert.deepEqual(upstreamSettings({ upstream: { command: "node", env: { A: "x" }, pass_env: ["LANG"] } }),
    { kind: "stdio", command: "node", args: [], passEnv: ["LANG"], env: { A: "x" } });
  assert.deepEqual(upstreamSettings({ upstream: { command: "node" } }), { kind: "stdio", command: "node", args: [], passEnv: [], env: {} });
  // the command refuses (the wiring: the command calls this reader before anything is built; a child with env and
  // pass_env starting is config-members.test.ts's control)
  const cmd = { command: process.execPath, args: ["-e", "process.stdin.resume()"] };
  const b = await run(config({ ...cmd, env: { A: 1 } }));
  assert.ok(b.code === 78 && b.stderr.includes("upstream.env"), JSON.stringify(b));
});
