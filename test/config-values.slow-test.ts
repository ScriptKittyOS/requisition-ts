// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The proxy command's settings that switch or loosen a control take a closed set of values. Any other value refuses
// to start (exit 78, the setting named); it never falls back to the weaker setting, and an absent setting keeps the
// safe default. The bad values are GENERATED (strings for booleans, case variants, padding, numbers, containers,
// random text), and each goes through the real command, bin/requisition-mcp-proxy.ts.
// It starts the command a few hundred times, so it runs on its own after the other files, with a 120 s limit
// (package.json "test": the *.slow-test.ts files), instead of sharing the 30 s limit with the files running beside it.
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
import { keysFromConfig } from "../src/keys.ts";
import { proxySettings } from "../src/config.ts";

const BIN = join(ROOT, "bin", "requisition-mcp-proxy.ts");
const RNG_SEED = 20261120;

// --- the generators ---------------------------------------------------------------------------------------------

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const PUNCT = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ ";

function randomText(next: () => number, alphabet: string, count: number, low = 1, high = 12): string[] {
  const out = new Set<string>();
  for (let i = 0; i < count; i++) {
    const n = low + Math.floor(next() * (high - low + 1));
    let s = "";
    for (let j = 0; j < n; j++) s += alphabet[Math.floor(next() * alphabet.length)];
    out.add(s);
  }
  return [...out];
}

function caseVariants(word: string): string[] {
  const alternating = [...word].map((c, i) => (i % 2 ? c.toUpperCase() : c)).join("");
  const swapped = [...alternating].map((c) => (c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase())).join("");
  return [word, word.toUpperCase(), word[0].toUpperCase() + word.slice(1), alternating, swapped];
}

const SPACES = [" ", "\t", "\n", "\u00a0", "\u3000"];
const padded = (v: string) => SPACES.flatMap((s) => [s + v, v + s, s + v + s]);

function unique(values: unknown[]): unknown[] {
  const seen = new Map<string, unknown>();
  for (const v of values) seen.set(JSON.stringify(v), v);
  return [...seen.values()];
}

/** Values a JSON-boolean switch must refuse: everything here but true and false. */
function badSwitches(): unknown[] {
  const next = rng(RNG_SEED);
  const out: unknown[] = [null, 0, 1, -1, 2, 0.5, 1e300, "", [], [true], [false], {}, { value: true }, { value: false }];
  for (const w of ["true", "false", "yes", "no", "on", "off", "enabled", "disabled", "null", "required", "1", "0"]) out.push(...caseVariants(w));
  out.push(...padded("true"), ...padded("false"), ...padded("1"), ...padded("0"));
  out.push(...randomText(next, LETTERS + PUNCT, 24));
  const values = unique(out);
  assert.ok(!values.some((v) => v === true || v === false));
  return values;
}

/** Values a number of seconds must refuse: anything but a JSON number above zero and at most one day (86400). */
function badSeconds(): unknown[] {
  const next = rng(RNG_SEED + 1);
  const out: unknown[] = [0, -1, -0.5, -300, null, true, false, "", "300", "5", " 300", "300 ", "1e3", "Infinity", "NaN",
    "-1", [], [300], {}, { seconds: 300 }];
  for (let i = 0; i < 8; i++) out.push(-Math.ceil(next() * 1e6));
  out.push(86400.5, 86401, 604800, 1e12, 1e300, 1.7976931348623157e308);
  for (let i = 0; i < 8; i++) out.push(86401 + Math.ceil(next() * 1e9));
  return unique(out);
}

/** Values an optional path must refuse when present: anything but a non-empty string. */
function badPaths(): unknown[] {
  return [null, "", true, false, 0, 1, [], ["/run/requisition.sock"], {}, { path: "/run/requisition.sock" }];
}

/** Values a list of origins must refuse when present: anything but a list of non-empty strings. */
function badOrigins(): unknown[] {
  return [null, "", "http://localhost:3000", true, 0, {}, { "http://localhost:3000": true }, [""], [1], [null], [true],
    [[]], [["http://localhost:3000"]], [{}], ["http://localhost:3000", ""], ["http://localhost:3000", 1]];
}

const HEX = "0123456789abcdef";
const goodKey = (s: string) => createHash("sha256").update(s).digest("hex");

/** Tokens files the command must refuse: anything but an object from 64 hex digits to a non-empty caller name. */
function badTokenFiles(): unknown[] {
  const next = rng(RNG_SEED + 2);
  const key = goodKey("tok_a");
  const out: unknown[] = [null, [], "x", 1, true, [[key, "caller-a"]]];
  for (const n of [0, 1, 32, 63, 65, 128]) out.push({ [randomText(next, HEX, 1, n, n)[0] ?? ""]: "caller-a" });
  for (const bad of ["g", "z", " ", "-", "\u00e9"]) out.push({ [key.slice(0, 63) + bad]: "caller-a" }, { [" " + key]: "caller-a" });
  for (const value of ["", null, 1, 0, true, [], ["caller-a"], {}, { caller: "a" }]) out.push({ [key]: value });
  out.push({ [key]: "caller-a", [goodKey("tok_b")]: "" });
  // one digest in two spellings: one token, two callers (the last match won)
  out.push({ [key]: "caller-a", [key.toUpperCase()]: "caller-b" }, { [key.toUpperCase()]: "caller-a", [key]: "caller-a" });
  for (let i = 0; i < 6; i++) {
    const mixed = [...key].map((c) => (next() < 0.5 ? c.toUpperCase() : c)).join("");
    if (mixed !== key) out.push({ [key]: "caller-a", [mixed]: "caller-b" });
  }
  return unique(out);
}

// --- the command ------------------------------------------------------------------------------------------------

let fake: FakeRequisition;
let dir: string;
let serial = 0;

before(async () => {
  fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null } });
  await fake.start();
  dir = mkdtempSync(join(tmpdir(), "requisition-ts-config-"));
  writeFileSync(join(dir, "credential"), fake.credential, { mode: 0o600 });
  writeFileSync(join(dir, "keys.json"), fake.keyFileBytes());
  writeFileSync(join(dir, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
  writeFileSync(join(dir, "tokens.json"), JSON.stringify({ [goodKey("tok_a")]: "caller-a" }));
});

after(async () => {
  await fake.stop();
  rmSync(dir, { recursive: true, force: true });
});

function config(requisition: Record<string, unknown> = {}, http: Record<string, unknown> = {}): Record<string, unknown> {
  const n = serial++;
  return {
    requisition: { url: fake.baseUrl, credential_file: join(dir, "credential"), principal: fake.principal, keys_file: join(dir, "keys.json"),
      accept_signers: ["dev"], require_pq: false, approval_base_url: "http://127.0.0.1:4000", ...requisition },
    store: join(dir, `store-${n}.db`), allow_single_instance_store: true, seed: join(dir, "seed.json"), tools: { [TOOL]: ACT_TYPE },
    agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", caller_id: "local", upstream: { url: "http://127.0.0.1:9/mcp" },
    http: { tokens_file: join(dir, "tokens.json"), ...http },
  };
}

type Run = { code: number | null; stderr: string; started: boolean };

/** Values the command's --host must refuse: empty, padded, a URL, a port, a wildcard, characters outside a host name
 * or an IP literal. */
function badHosts(): string[] {
  const next = rng(RNG_SEED + 3);
  const out = ["", "*", "localhost:8808", "127.0.0.1:8808", "http://127.0.0.1", "[::1]", "a b", "-host", "host-", "a..b",
    ".host", "host.", "h\u00f6st", "host_name", "0.0.0.0/0", "localhost,0.0.0.0", "a".repeat(64), "::1::"];
  for (const h of ["127.0.0.1", "0.0.0.0", "localhost", "::1"]) out.push(...padded(h));
  const bad = "!\"#$%&'()*+,/;<=>?@[\\]^`{|}~ ";
  for (let i = 0; i < 16; i++) out.push("x" + bad[Math.floor(next() * bad.length)] + "y");
  return [...new Set(out)];
}

/** Runs the command on a configuration: stdio with no input (a started command exits 0), or http (a started command
 * prints "listening on" and is stopped). */
function run(cfg: Record<string, unknown>, mode: "--stdio" | "--http", host?: string): Promise<Run> {
  const file = join(dir, `config-${serial++}.json`);
  writeFileSync(file, JSON.stringify(cfg));
  const args = [BIN, "--config", file, mode, ...(mode === "--http" ? ["--port", "0"] : []), ...(host === undefined ? [] : [`--host=${host}`])]; // one argument: a value starting with "-" stays a value
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args, { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    let listening = false;
    child.stderr.on("data", (d) => {
      stderr += d;
      if (!listening && stderr.includes("listening on")) {
        listening = true;
        child.kill("SIGTERM");
      }
    });
    // "close", not "exit": the exit event can come before the last stderr data has been read, and the refusal's reason is there
    child.on("close", (code) => resolve({ code, stderr, started: listening || code === 0 }));
  });
}

async function pool<T, R>(items: T[], width: number, f: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: width }, async () => {
    while (i < items.length) {
      const k = i++;
      out[k] = await f(items[k]);
    }
  }));
  return out;
}

async function assertEveryValueRefused(name: string, values: unknown[], make: (v: unknown) => Record<string, unknown>,
  mode: "--stdio" | "--http" = "--stdio"): Promise<void> {
  const runs = await pool(values, 8, (v) => run(make(v), mode));
  const started = values.filter((_, i) => runs[i].started);
  const wrong = values.map((v, i) => [v, runs[i]] as const)
    .filter(([, r]) => !r.started && !(r.code === 78 && r.stderr.includes(name)))
    .map(([v, r]) => [v, r.code, r.stderr.slice(0, 160)]);
  assert.deepEqual(started, [], `the command STARTED with ${name} set to ${started.length} unaccepted values: ${JSON.stringify(started.slice(0, 12))}`);
  assert.deepEqual(wrong, [], `the command refused for another reason than ${name}`);
}

for (const key of ["require_pq", "allow_classical_only", "allow_plaintext_private"]) {
  test(`requisition.${key} refuses to start on any value but true or false`, async () => {
    await assertEveryValueRefused(`requisition.${key}`, badSwitches(), (v) => config({ [key]: v }));
  });
}

test("allow_single_instance_store refuses to start on any value but true (a per-instance store is never run unseen)", async () => {
  await assertEveryValueRefused("allow_single_instance_store", [...badSwitches(), false], (v) => ({ ...config(), allow_single_instance_store: v }));
  const absent = config();
  delete absent.allow_single_instance_store;
  const r = await run(absent, "--stdio");
  assert.ok(!r.started && r.code === 78 && r.stderr.includes("allow_single_instance_store"), JSON.stringify(r));
});

test("requisition.require_pq that is \"\", 0, \"false\" or null never turns post-quantum off unseen; absent it is on", async () => {
  for (const v of ["", 0, "false", null, "no"]) {
    const r = await run(config({ require_pq: v }), "--stdio");
    assert.ok(!r.started && r.code === 78 && r.stderr.includes("requisition.require_pq"), JSON.stringify([v, r]));
  }
  const cfg = config();
  delete (cfg.requisition as Record<string, unknown>).require_pq;
  const r = await run(cfg, "--stdio");
  assert.ok(r.started, r.stderr); // absent: on (the fake signs with a dev key only, so a call would be refused)
});

test("absent, the switches keep the safe defaults: post-quantum on, classical-only and plaintext off, no CA file (Node's bundled roots)", async () => {
  const minimal = { requisition: { url: "https://requisition.example", keys_file: "k.json" } };
  assert.deepEqual(proxySettings(minimal), { requirePq: true, allowClassicalOnly: false, allowPlaintextPrivate: false, unixSocket: undefined, caFile: undefined });
  const cfg = config({ url: "http://10.1.2.3:4000" });
  delete (cfg.requisition as Record<string, unknown>).allow_plaintext_private;
  const r = await run(cfg, "--stdio");
  assert.ok(!r.started && r.code === 78 && /https/.test(r.stderr), JSON.stringify(r)); // plain http to a private address: refused
});

test("the switches take true and false", async () => {
  for (const over of [{ require_pq: true }, { require_pq: false }, { allow_classical_only: true }, { allow_classical_only: false },
    { allow_plaintext_private: true }, { allow_plaintext_private: false }]) {
    const r = await run(config(over), "--stdio");
    assert.ok(r.started && r.code === 0, JSON.stringify([over, r]));
  }
});

test("requisition.allow_plaintext_private set to a string does not allow http to a private address", async () => {
  for (const v of ["false", "no", "0", 1]) {
    const r = await run(config({ url: "http://10.1.2.3:4000", allow_plaintext_private: v }), "--stdio");
    assert.ok(!r.started && r.code === 78, JSON.stringify([v, r]));
  }
});

test("requisition.keys_max_age_seconds refuses to start unless it is a finite number above zero", async () => {
  await assertEveryValueRefused("requisition.keys_max_age_seconds", badSeconds(), (v) => config({ keys_max_age_seconds: v }));
});

test("keysFromConfig refuses a non-finite or non-number keys_max_age_seconds (the library entry)", () => {
  const keys_file = join(dir, "keys.json");
  const accepted: unknown[] = [];
  for (const v of [...badSeconds(), Infinity, -Infinity, NaN]) {
    if (v === null) continue; // the library takes undefined as absent; null is covered through the command above
    try {
      keysFromConfig({ keys_file, accept_signers: ["dev"], keys_max_age_seconds: v as number });
      accepted.push(v);
    } catch (error: any) {
      assert.match(String(error?.message), /keys_max_age_seconds/, String(v));
    }
  }
  assert.deepEqual(accepted, []);
  assert.equal(keysFromConfig({ keys_file, accept_signers: ["dev"] }).constructor.name, "KeyRegistry");
  // absent: 300 seconds, the bound on a stale key file; one day is the largest accepted
  assert.equal((keysFromConfig({ keys_file, accept_signers: ["dev"] }) as any).source.maxAge, 300);
  assert.equal((keysFromConfig({ keys_file, accept_signers: ["dev"], keys_max_age_seconds: 86400 }) as any).source.maxAge, 86400);
  assert.equal(keysFromConfig({ keys_file, accept_signers: ["dev"], keys_max_age_seconds: 0.5 }).constructor.name, "KeyRegistry");
});

test("requisition.unix_socket, when present, must be a non-empty path", async () => {
  await assertEveryValueRefused("requisition.unix_socket", badPaths(), (v) => config({ unix_socket: v }));
});

test("http.allowed_origins, when present, must be a list of non-empty strings (a string is not a list)", async () => {
  await assertEveryValueRefused("http.allowed_origins", badOrigins(), (v) => config({}, { allowed_origins: v }), "--http");
});

test("the tokens file must map 64 hex digits to a non-empty caller name", async () => {
  const values = badTokenFiles();
  const files = values.map((v, i) => {
    const f = join(dir, `tokens-bad-${i}.json`);
    writeFileSync(f, JSON.stringify(v));
    return f;
  });
  await assertEveryValueRefused("http.tokens_file", files, (f) => config({}, { tokens_file: f }), "--http");
});

test("the http settings take a list of origins and a tokens file", async () => {
  const r = await run(config({}, { allowed_origins: ["http://localhost:3000"] }), "--http");
  assert.ok(r.started, r.stderr);
  const r2 = await run(config({}, {}), "--http");
  assert.ok(r2.started, r2.stderr);
});

test("--host refuses to start unless it is a host name or an IP literal (absent: loopback)", async () => {
  const hosts = badHosts();
  const runs = await pool(hosts, 8, (h) => run(config(), "--http", h));
  const started = hosts.filter((_, i) => runs[i].started);
  const wrong = hosts.map((h, i) => [h, runs[i]] as const).filter(([, r]) => !r.started && !(r.code === 78 && r.stderr.includes("--host")))
    .map(([h, r]) => [h, r.code, r.stderr.slice(0, 160)]);
  assert.deepEqual(started, [], `the command STARTED with --host set to ${started.length} unaccepted values: ${JSON.stringify(started.slice(0, 12))}`);
  assert.deepEqual(wrong, [], "the command refused for another reason than --host");
  for (const h of ["127.0.0.1", "::1", "localhost"]) {
    const r = await run(config(), "--http", h);
    assert.ok(r.started, JSON.stringify([h, r]));
  }
  const r = await run(config(), "--http");
  assert.ok(r.started && /listening on http:\/\/127\.0\.0\.1:/.test(r.stderr), r.stderr);
});
