// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The last settings outside a closed set: a name that is only blanks names nobody (proxy_id, caller_id); --port that
// the argument parser cannot read is a configuration error (78), not a crash; http.path is a path ("/..."); and a
// progressToken forwarded with an approved call is bounded (a string of at most 256 bytes, or a safe integer).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ConfigError, httpSettings, identitySettings } from "../src/config.ts";
import { forwardedMeta } from "../src/mcp/proxy.ts";
import { ROOT } from "./support/vectors.ts";

const refuses = (name: string, f: () => unknown) =>
  assert.throws(f, (e: any) => e instanceof ConfigError && e.message.includes(name), name);

test("proxy_id and caller_id that are empty or only blanks refuse", () => {
  for (const v of [" ", "\t", "  \n ", " ", "　"]) {
    refuses("proxy_id", () => identitySettings({ proxy_id: v }));
    refuses("caller_id", () => identitySettings({ proxy_id: "p", caller_id: v }));
  }
  assert.deepEqual(identitySettings({ proxy_id: "proxy-1", caller_id: "agent 7" }), { proxyId: "proxy-1", callerId: "agent 7" }); // control
});

test("http.path must be a string starting with \"/\" (absent: /mcp)", () => {
  for (const v of [5, "", "mcp", " /mcp", null, [], {}, true]) refuses("http.path", () => httpSettings({ http: { path: v } }));
  assert.equal(httpSettings({ http: { path: "/rpc" } }).path, "/rpc"); // control
  assert.equal(httpSettings({}).path, undefined);
});

test("--port that the argument parser cannot take (-1) exits 78 naming --port, not 1", async () => {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-port-"));
  try {
    const file = join(dir, "c.json");
    writeFileSync(file, "{}");
    const r = await new Promise<{ code: number | null; stderr: string }>((resolve) => {
      const child = spawn(process.execPath, [join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", file, "--http", "--port", "-1"], { stdio: ["ignore", "ignore", "pipe"] });
      let stderr = "";
      child.stderr.on("data", (x) => { stderr += x; });
      child.on("close", (code) => resolve({ code, stderr }));
    });
    assert.ok(r.code === 78 && r.stderr.includes("--port"), JSON.stringify(r));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("a progressToken is forwarded only as a string of at most 256 bytes or a safe integer", () => {
  assert.equal(forwardedMeta({ progressToken: "p".repeat(256) })?.progressToken, "p".repeat(256)); // control
  assert.equal(forwardedMeta({ progressToken: 2 ** 53 - 1 })?.progressToken, 2 ** 53 - 1); // control
  for (const v of ["p".repeat(257), "é".repeat(129), "p".repeat(200_000), 2 ** 53, 1.5, true, null, { a: 1 }]) {
    assert.equal(forwardedMeta({ progressToken: v }), null, JSON.stringify(v).slice(0, 40));
  }
});

test("control: a name with inner blanks, a path starting with \"/\", a 256-byte token and a safe integer token are accepted", () => {
  assert.deepEqual(identitySettings({ proxy_id: "proxy-1", caller_id: "agent 7" }), { proxyId: "proxy-1", callerId: "agent 7" });
  assert.equal(httpSettings({ http: { path: "/rpc" } }).section.path, "/rpc");
  assert.equal(forwardedMeta({ progressToken: "p".repeat(256) })?.progressToken, "p".repeat(256));
  assert.equal(forwardedMeta({ progressToken: 7 })?.progressToken, 7);
});
