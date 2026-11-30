// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Every member of the configuration the command reads goes through the one reader (src/config.ts), with a closed type:
// names and paths are strings that are not empty or only blanks; upstream is exactly {command, args?, env?, pass_env?}
// (args a list of strings) or {url} (an absolute http(s) URL with no user name or password, https unless loopback, or
// a private IP literal with requisition.allow_plaintext_private: the rule the requisition url is judged by), no other
// member; requisition.url and approval_base_url absolute http(s) URLs; tools an object of tool names to an act type or
// {act_type, tool_digest}. Anything else refuses to start (78) with "<member> must be ...".
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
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
  dir = mkdtempSync(join(tmpdir(), "requisition-ts-members-"));
  writeFileSync(join(dir, "credential"), fake.credential, { mode: 0o600 });
  writeFileSync(join(dir, "keys.json"), fake.keyFileBytes());
  writeFileSync(join(dir, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
});

after(async () => {
  await fake.stop();
  rmSync(dir, { recursive: true, force: true });
});

const CHILD = { command: process.execPath, args: ["-e", "process.stdin.resume()"] };

function config(top: Record<string, unknown> = {}, requisition: Record<string, unknown> = {}): Record<string, unknown> {
  const n = serial++;
  return {
    requisition: { url: fake.baseUrl, credential_file: join(dir, "credential"), principal: fake.principal, keys_file: join(dir, "keys.json"),
      accept_signers: ["dev"], require_pq: false, approval_base_url: "http://127.0.0.1:4000", ...requisition },
    store: join(dir, `store-${n}.db`), allow_single_instance_store: true, seed: join(dir, "seed.json"), tools: { [TOOL]: ACT_TYPE },
    agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", upstream: { url: "http://127.0.0.1:9/mcp" }, ...top,
  };
}

function run(cfg: Record<string, unknown>): Promise<{ code: number | null; stderr: string }> {
  const file = join(dir, `config-${serial++}.json`);
  writeFileSync(file, JSON.stringify(cfg));
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", file, "--stdio"], { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    const hung = setTimeout(() => { stderr += " (killed: still running after 15 s)"; child.kill("SIGKILL"); }, 15000);
    child.stderr.on("data", (x) => { stderr += x; });
    child.on("close", (code) => { clearTimeout(hung); resolve({ code, stderr }); });
  });
}

async function pool<T, R>(items: T[], width: number, f: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: width }, async () => { while (i < items.length) { const k = i++; out[k] = await f(items[k]); } }));
  return out;
}

const without = (key: string) => { const c = config(); delete c[key]; return c; };

// [the member the refusal must name, a configuration with one bad value of it]
// One bad value per reader the command calls (the wiring); the full value tables run through the readers below,
// without starting a process (the suite's config-values file already starts the command a few hundred times).
const bad = (): Array<[string, Record<string, unknown>]> => [
  ["upstream", config({ upstream: { ...CHILD, url: "http://127.0.0.1:9/mcp" } })],
  ["upstream.command", config({ upstream: { command: " " } })],
  ["upstream.args", config({ upstream: { command: process.execPath, args: [1] } })],
  ["upstream.url", config({ upstream: { url: "http://tools.example/mcp" } })],
  ["agent", config({ agent: " " })],
  ["store", config({ store: 5 })], // (a blank path would create a store file named " " in the working directory before the fix)
  ["tools", config({ tools: null })],
  ["requisition.principal", config({}, { principal: " " })],
  ["requisition.approval_base_url", config({}, { approval_base_url: "not a url" })],
];

test("every member read outside the one reader refuses a value outside its closed type, naming the member (78)", async () => {
  const BAD = bad();
  const runs = await pool(BAD, 3, ([, cfg]) => run(cfg));
  const wrong = BAD.map(([name], i) => [name, JSON.stringify(BAD[i][1][name.split(".")[0]] ?? "(absent)").slice(0, 80), runs[i]] as const)
    .filter(([name, , r]) => !(r.code === 78 && r.stderr.includes(`${name} must be`)))
    .map(([name, v, r]) => [name, v, r.code, r.stderr.replace(/\n/g, " ").slice(0, 160)]);
  assert.deepEqual(wrong, [], `${wrong.length} of ${BAD.length} did not refuse naming the member`);
});

test("control: a child upstream with args, env and pass_env, and a private IP literal with the switch start", async () => {
  const good = [
    config({ upstream: { ...CHILD, env: { A: "x" }, pass_env: ["LANG"] } }),
    config({ upstream: { url: "http://10.1.2.3:9/mcp" } }, { allow_plaintext_private: true }),
  ];
  const runs = await pool(good, 2, run);
  runs.forEach((r, i) => assert.equal(r.code, 0, `${i}: ${r.stderr}`));
});

test("the readers' value tables: names and paths, upstream, the URLs and tools (no process started)", async () => {
  const { ConfigError, deploymentSettings, storePath, upstreamSettings } = await import("../src/config.ts");
  const wrong: unknown[] = [];
  const refuses = (name: string, f: () => unknown, v: unknown) => {
    try { f(); wrong.push([name, v, "accepted"]); } catch (e: any) { if (!(e instanceof ConfigError) || !e.message.includes(`${name} must be`)) wrong.push([name, v, String(e?.message)]); }
  };
  const base = () => ({ requisition: { url: "https://requisition.example", credential_file: "c", principal: "p", keys_file: "k", approval_base_url: "https://a.example" },
    store: "s.db", seed: "seed.json", agent: "a", session: "s", tools: { t: "x.y" } });
  const BLANKS = [undefined, null, "", " ", "\t", " ", 0, 5, true, [], ["x"], {}];
  for (const key of ["store", "seed", "agent", "session"]) for (const v of BLANKS) refuses(key, () => deploymentSettings({ ...base(), [key]: v }), v);
  for (const key of ["credential_file", "principal", "keys_file"]) for (const v of BLANKS) {
    refuses(`requisition.${key}`, () => { const c: any = base(); c.requisition[key] = v; return deploymentSettings(c); }, v);
  }
  for (const v of BLANKS) refuses("store", () => storePath({ store: v }), v);
  const URLS = ["x", "/mcp", "ftp://h/x", "http://", "https://u:p@h.example/", "https://u@h.example/", "file:///etc/passwd", "http://h.example/x"];
  for (const v of [...BLANKS, ...URLS]) refuses("upstream.url", () => upstreamSettings({ upstream: { url: v } }), v);
  for (const v of [...BLANKS, ...URLS]) refuses("requisition.url", () => { const c: any = base(); c.requisition.url = v; return deploymentSettings(c); }, v);
  for (const v of [...BLANKS, "x", "/a", "ftp://h/x", "https://u:p@h.example/"]) {
    refuses("requisition.approval_base_url", () => { const c: any = base(); c.requisition.approval_base_url = v; return deploymentSettings(c); }, v);
  }
  for (const v of [undefined, null, "", "x", 5, [], {}, { url: "https://h.example/", command: "node" }, { command: "node", extra: 1 }, { url: "https://h.example/", env: {} },
    { args: [] }]) refuses("upstream", () => upstreamSettings({ upstream: v }), v);
  for (const v of BLANKS) if (v !== undefined) refuses("upstream.command", () => upstreamSettings({ upstream: { command: v } }), v);
  for (const v of [null, "", "-e x", 5, {}, [1], [null], [["x"]]]) refuses("upstream.args", () => upstreamSettings({ upstream: { command: "node", args: v } }), v);
  for (const v of [undefined, null, [], "x", 5, { t: "" }, { t: " " }, { t: 5 }, { t: null }, { " ": "x.y" }, { t: {} }, { t: { act_type: " " } },
    { t: { act_type: "x.y", tool_digest: "" } }, { t: { act_type: "x.y", extra: 1 } }]) refuses("tools", () => deploymentSettings({ ...base(), tools: v }), v);
  assert.deepEqual(wrong, []);
  // controls
  assert.equal(deploymentSettings(base()).agent, "a");
  assert.deepEqual(upstreamSettings({ upstream: { url: "http://127.0.0.1:9/mcp" } }), { kind: "http", url: "http://127.0.0.1:9/mcp" });
  assert.deepEqual(upstreamSettings({ upstream: { url: "http://[::1]:9/mcp" } }), { kind: "http", url: "http://[::1]:9/mcp" });
  assert.deepEqual(upstreamSettings({ upstream: { url: "https://tools.example/mcp" } }), { kind: "http", url: "https://tools.example/mcp" });
  assert.equal(upstreamSettings({ upstream: { url: "http://10.0.0.5/mcp" } }, { allowPlaintextPrivate: true }).kind, "http");
  refuses("upstream.url", () => upstreamSettings({ upstream: { url: "http://10.0.0.5/mcp" } }), "private without the switch");
  const c: any = base(); c.requisition.url = "http://requisition.internal:4000";
  assert.equal(deploymentSettings(c, { unixSocket: "/run/r.sock" }).requisition.url, "http://requisition.internal:4000"); // over a unix socket, as the client
  assert.deepEqual(deploymentSettings({ ...base(), tools: { t: { act_type: "x.y", tool_digest: "ab" } } }).tools, { t: { act_type: "x.y", tool_digest: "ab" } });
  assert.deepEqual(wrong, []);
});
