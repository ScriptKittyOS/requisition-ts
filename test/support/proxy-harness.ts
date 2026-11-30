// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Builds a proxy over the fake Requisition and the in-process fake upstream, for the proxy tests.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "../../src/client.ts";
import { Gate } from "../../src/gate.ts";
import { Store } from "../../src/store.ts";
import { KeyRegistry } from "../../src/keys.ts";
import { ToolRegistry } from "../../src/registry.ts";
import { McpProxy, type Upstream, type CallContext } from "../../src/mcp/proxy.ts";
import { FakeRequisition, type FakeOptions } from "./fake-requisition.ts";
import { FakeUpstream } from "./fake-upstream.ts";
import { ACT_TYPE, Clock, SEED_SCHEMA, TOOL } from "./clock.ts";

export const MODERN_META = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientInfo": { name: "test-client", version: "0" },
  "io.modelcontextprotocol/clientCapabilities": {},
};

export function call(id: unknown, args: Record<string, unknown>, name = TOOL, meta: Record<string, unknown> = MODERN_META) {
  return { jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args, _meta: meta } };
}

export function inProcess(up: FakeUpstream, delayMs = 0): Upstream & { timeouts: number; slowMs: number; cancels: unknown[] } {
  const u = {
    timeouts: 0,
    slowMs: 0, // a tools/call runs at once but answers only after slowMs (or never, if cancelled)
    cancels: [] as unknown[],
    async request(msg: any, o?: { timeoutMs?: number }) {
      if (msg.method === "notifications/cancelled") { u.cancels.push(msg); up.received.push(msg); return null; }
      if (u.slowMs && msg.method === "tools/call") {
        const reply = up.handle(msg);
        await new Promise((r) => setTimeout(r, u.slowMs));
        if (u.cancels.some((c: any) => c.params?.requestId === msg.id)) throw new Error("cancelled");
        return reply;
      }
      if (up.failNext === "hang") {
        up.failNext = null;
        up.handle(msg); // the tool RAN, the answer never comes back
        u.timeouts++;
        await new Promise((r) => setTimeout(r, Math.min(o?.timeoutMs ?? 50, 50)));
        throw new Error("upstream timeout");
      }
      if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
      return up.handle(msg);
    },
    async close() {},
  };
  return u;
}

export type Harness = {
  dir: string; clock: Clock; fake: FakeRequisition; up: FakeUpstream; gate: Gate; proxy: McpProxy; store: Store;
  upstream: ReturnType<typeof inProcess>;
  ctx: CallContext; done: () => Promise<void>;
};

export const V2 = "payments.refund_send_v2";
/** The v2 display schema (requisition-aws tests/test_catalog_binding.py schema_v2): tool = V2, plus the digest enum. */
export function schemaV2(...digests: string[]) {
  const rows: any[] = SEED_SCHEMA.map((r) => (r.path === "tool" ? { ...r, values: [V2] } : { ...r }));
  return [...rows, { path: "tool_digest", type: "enum", required: true, values: digests }];
}

type HarnessOptions = { fake?: FakeOptions; requirePq?: boolean; keys?: "fake" | "other"; upstreamTimeoutMs?: number; busyTimeoutMs?: number;
  v2?: { digests: string[]; pin?: string }; proxyId?: string };

export async function harness(o: HarnessOptions = {}): Promise<Harness> {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-proxy-"));
  const clock = new Clock();
  const v2check = (display: any) => (o.v2 && o.v2.digests.includes(display?.tool_digest) ? null : "malformed_member");
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null, [V2]: v2check }, now: clock.now, ...(o.fake ?? {}) });
  await fake.start();
  const up = new FakeUpstream();
  try {
    return await build(o, dir, clock, fake, up);
  } catch (error) {
    await fake.stop(); // never leak a listening fake when the SDK under test throws (red phase)
    rmSync(dir, { recursive: true, force: true });
    throw error;
  }
}

async function build(o: HarnessOptions, dir: string, clock: Clock,
  fake: FakeRequisition, up: FakeUpstream): Promise<Harness> {
  const client = new Client({ baseUrl: fake.baseUrl, credential: fake.credential, principal: fake.principal, timeoutMs: 5000 });
  const keyFile = o.keys === "other" ? new FakeRequisition().keyFileBytes() : fake.keyFileBytes();
  const store = new Store(join(dir, "store.db"), clock.fn, { busyTimeoutMs: o.busyTimeoutMs ?? 5000 });
  const gate = new Gate(client, store, { approvalBaseUrl: "http://127.0.0.1:4000", keys: KeyRegistry.fromBytes(keyFile, { acceptSigners: null }), clock: clock.fn,
    requirePq: o.requirePq ?? false });
  const registry = new ToolRegistry();
  if (o.v2) registry.register(TOOL, V2, schemaV2(...o.v2.digests), o.v2.pin);
  else registry.register(TOOL, ACT_TYPE, SEED_SCHEMA);
  const upstream = inProcess(up);
  const proxy = new McpProxy({ gate, registry, upstream, proxyId: o.proxyId ?? "proxy-1", agentName: "refund-agent", session: "s-1",
    upstreamTimeoutMs: o.upstreamTimeoutMs ?? 2000 });
  return { dir, clock, fake, up, gate, proxy, store, upstream, ctx: { callerId: "caller-a", transport: "stdio" },
    done: async () => { await fake.stop(); rmSync(dir, { recursive: true, force: true }); } };
}
