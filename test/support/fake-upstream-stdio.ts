// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The fake upstream as a stdio MCP server (one JSON-RPC message per line on stdin/stdout).
// Executions are appended to the file named by FAKE_UPSTREAM_LOG, so the parent test can count them.
import { createInterface } from "node:readline";
import { FakeUpstream } from "./fake-upstream.ts";

const upstream = new FakeUpstream();
upstream.logFile = process.env.FAKE_UPSTREAM_LOG ?? null;
const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const reply = upstream.handle(JSON.parse(line));
  if (reply !== null) process.stdout.write(JSON.stringify(reply) + "\n");
});
rl.on("close", () => process.exit(0));
