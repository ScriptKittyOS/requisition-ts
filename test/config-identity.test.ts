// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Every setting the command reads that switches a control, names who is calling, or loosens a check goes through the
// one reader (src/config.ts) with a closed set of values; anything else refuses to start (exit 78) naming the setting.
// The switches and seconds are tested in config-values.slow-test.ts; here: the caller's name over stdio (caller_id), the
// proxy id that scopes every caller and key (proxy_id), the signer labels (accept_signers) and --port.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FakeRequisition } from "./support/fake-requisition.ts";
import { ACT_TYPE, SEED_SCHEMA, TOOL } from "./support/clock.ts";
import { ROOT } from "./support/vectors.ts";
import { createHash } from "node:crypto";
import { ConfigError, cliPort, configSigners, identitySettings } from "../src/config.ts";
import { keysFromConfig } from "../src/keys.ts";

let fake: FakeRequisition;
let dir: string;
let serial = 0;

before(async () => {
  fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null } });
  await fake.start();
  dir = mkdtempSync(join(tmpdir(), "requisition-ts-identity-"));
  writeFileSync(join(dir, "credential"), fake.credential, { mode: 0o600 });
  writeFileSync(join(dir, "keys.json"), fake.keyFileBytes());
  writeFileSync(join(dir, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
  writeFileSync(join(dir, "tokens.json"), JSON.stringify({ [createHash("sha256").update("tok_a").digest("hex")]: "caller-a" }));
});

after(async () => {
  await fake.stop();
  rmSync(dir, { recursive: true, force: true });
});

function config(top: Record<string, unknown> = {}, requisition: Record<string, unknown> = {}): Record<string, unknown> {
  const n = serial++;
  return {
    requisition: { url: fake.baseUrl, credential_file: join(dir, "credential"), principal: fake.principal, keys_file: join(dir, "keys.json"),
      accept_signers: ["dev"], require_pq: false, approval_base_url: "http://127.0.0.1:4000", ...requisition },
    store: join(dir, `store-${n}.db`), allow_single_instance_store: true, seed: join(dir, "seed.json"), tools: { [TOOL]: ACT_TYPE },
    agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", caller_id: "local", upstream: { url: "http://127.0.0.1:9/mcp" },
    http: { tokens_file: join(dir, "tokens.json") }, ...top,
  };
}

type Run = { code: number | null; stderr: string; started: boolean };

function run(cfg: Record<string, unknown>, mode: "--stdio" | "--http" = "--stdio", extra: string[] = []): Promise<Run> {
  const file = join(dir, `config-${serial++}.json`);
  writeFileSync(file, JSON.stringify(cfg));
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", file, mode, ...extra], { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    let listening = false;
    child.stderr.on("data", (d) => {
      stderr += d;
      if (!listening && stderr.includes("listening on")) { listening = true; child.kill("SIGTERM"); }
    });
    child.on("close", (code) => resolve({ code, stderr, started: listening || code === 0 }));
  });
}

/** The command refuses one value of a setting with 78, naming it: the wiring (the full value tables go through the
 * reader itself, below, so the suite does not start a process per value). */
async function assertRefused(name: string, values: unknown[], make: (v: unknown) => Record<string, unknown>): Promise<void> {
  const wrong: unknown[] = [];
  for (const v of values) {
    const r = await run(make(v));
    if (r.started || r.code !== 78 || !r.stderr.includes(name)) wrong.push([v, r.code, r.stderr.slice(0, 200)]);
  }
  assert.deepEqual(wrong, [], `${name}: values that did not refuse to start naming the setting`);
}

/** The reader refuses every value, naming the setting. */
function assertReaderRefuses(name: string, values: unknown[], read: (v: unknown) => unknown): void {
  const wrong: unknown[] = [];
  for (const v of values) {
    try {
      wrong.push([v, "accepted", read(v)]);
    } catch (error: any) {
      if (!(error instanceof ConfigError || error?.name === "KeyFileError") || !String(error.message).includes(name)) wrong.push([v, String(error?.message)]);
    }
  }
  assert.deepEqual(wrong, [], `${name}: values the reader did not refuse naming the setting`);
}

const NOT_A_NAME = [null, "", 0, 1, true, false, [], ["caller"], {}, { name: "caller" }];
const top = (over: Record<string, unknown>) => ({ proxy_id: "proxy-1", caller_id: "local", ...over });

test("caller_id, when present, must be a non-empty string (absent: local); anything else refuses to start", async () => {
  assertReaderRefuses("caller_id", NOT_A_NAME, (v) => identitySettings(top({ caller_id: v })));
  assert.equal(identitySettings({ proxy_id: "p" }).callerId, "local");
  await assertRefused("caller_id", ["", { name: "caller" }], (v) => config({ caller_id: v }));
});

test("proxy_id must be a non-empty string; anything else, or none, refuses to start", async () => {
  assertReaderRefuses("proxy_id", [...NOT_A_NAME, undefined], (v) => {
    const cfg = top({ proxy_id: v });
    if (v === undefined) delete (cfg as Record<string, unknown>).proxy_id;
    return identitySettings(cfg);
  });
  await assertRefused("proxy_id", [1, undefined], (v) => {
    const cfg = config({ proxy_id: v });
    if (v === undefined) delete cfg.proxy_id;
    return cfg;
  });
});

test("requisition.accept_signers must be \"any\" exactly or a non-empty list of non-empty labels", async () => {
  const bad = [null, "", "ANY", "Any", " any", "any ", "kms", 1, true, [], [""], ["kms", ""], [1], {}, { any: true }];
  assertReaderRefuses("requisition.accept_signers", bad, (v) => configSigners({ accept_signers: v }, "requisition", "accept_signers"));
  assertReaderRefuses("requisition.accept_signers", bad, (v) => keysFromConfig({ keys_file: join(dir, "keys.json"), accept_signers: v }));
  await assertRefused("requisition.accept_signers", ["ANY"], (v) => config({}, { accept_signers: v }));
});

test("--port must be a decimal port number (0 to 65535); anything else refuses to start", async () => {
  assertReaderRefuses("--port", ["", "abc", "-1", "65536", "1e3", "0x50", " 80", "80 ", "8.5", "NaN", "Infinity", "080000"], (v) => cliPort(v as string));
  assert.deepEqual(["0", "80", "65535", undefined].map((v) => cliPort(v)), [0, 80, 65535, 0]);
  const r = await run(config(), "--http", ["--port=abc"]);
  assert.ok(!r.started && r.code === 78 && r.stderr.includes("--port"), JSON.stringify(r));
});

test("control: the accepted values start (caller_id absent or a name, accept_signers \"any\" or a list, --port 0)", async () => {
  const absent = config();
  delete absent.caller_id;
  for (const cfg of [absent, config({ caller_id: "agent-7" }, { accept_signers: "any" })]) {
    const r = await run(cfg);
    assert.ok(r.started, r.stderr);
  }
  assert.deepEqual(configSigners({ accept_signers: ["dev", "kms"] }, "requisition", "accept_signers"), ["dev", "kms"]); // the reader, no process
  const h = await run(config(), "--http", ["--port=0"]);
  assert.ok(h.started, h.stderr);
});
