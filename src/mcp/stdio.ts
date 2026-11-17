// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The downstream stdio server (MCP 2026-07-28 basic/transports/stdio, fetched 2026-11-10): one JSON-RPC
// message per line in and out; stdout carries only MCP messages (JSON.stringify never emits a raw newline);
// logs go to stderr; ends on input EOF. Messages are handled concurrently (so a notifications/cancelled can
// reach a call in flight) and each answer is written as soon as it is ready (JSON-RPC correlates by id
// and the spec imposes no order; a slow forwarded call must not hold later answers).

import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { JsonRefusal, parseStrict } from "../json.ts";
import { PARSE_ERROR, rpcError, type McpProxy } from "./proxy.ts";

export async function serveStdio(proxy: McpProxy, input: Readable, output: Writable, o: { callerId: string }): Promise<void> {
  const rl = createInterface({ input, crlfDelay: Infinity });
  const pending = new Set<Promise<void>>();
  for await (const line of rl) {
    if (!line.trim()) continue;
    let answer: Promise<unknown>;
    try {
      const msg = parseStrict(line);
      answer = proxy.handleMessage(msg, { callerId: o.callerId, transport: "stdio" }).then((r) => r.body)
        .catch(() => rpcError(null, -32000, "internal error (fail closed)"));
    } catch (error) {
      if (!(error instanceof JsonRefusal)) throw error;
      answer = Promise.resolve(rpcError(null, PARSE_ERROR, "Parse error"));
    }
    const written: Promise<void> = answer.then((body) => {
      if (body !== null && body !== undefined) output.write(JSON.stringify(body) + "\n");
    }).finally(() => pending.delete(written));
    pending.add(written);
  }
  await Promise.all([...pending]);
}
