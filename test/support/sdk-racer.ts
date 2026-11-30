// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// A second OS process for the cross-process release test: the SDK without a caller, built with
// adoptOpenRequests: true, on its OWN store file, reaching the same request as the proxy process through the act-hash
// lookup. It reads one JSON command per line on stdin and answers one JSON line on stdout:
//   {"op":"prepare","rpcId":N,"amount":A}  propose (adopting the proxy's open request) -> {"status","requestId"}
//   {"op":"go","rpcId":N,"amount":A}       execute the prepared sanction under the proxy's own execute key (so both
//                                           processes send byte-identical bodies in one second), and act as the proxy
//                                           would: a released, runnable allow is claimed and forwarded once
//                                           -> {"ran":true} | {"ran":false,"code","message"}
// argv[2]: JSON {baseUrl, credential, principal, keysFile, store, upstreamUrl, proxyId, callerId}.
import { createInterface } from "node:readline";
import { actHash } from "../../src/canonical.ts";
import { Client } from "../../src/client.ts";
import { Gate, argumentsObject, type Sanction } from "../../src/gate.ts";
import { KeyRegistry } from "../../src/keys.ts";
import { Store, idempotencyKey } from "../../src/store.ts";
import { HttpUpstream } from "../../src/mcp/upstream.ts";
import { ACT_TYPE, TOOL, refundArgs } from "./clock.ts";

const o = JSON.parse(process.argv[2]);
const client = new Client({ baseUrl: o.baseUrl, credential: o.credential, principal: o.principal, timeoutMs: 5000 });
const gate = new Gate(client, new Store(o.store), { approvalBaseUrl: "http://127.0.0.1:4000", keys: KeyRegistry.fromFile(o.keysFile, { acceptSigners: ["dev"] }),
  adoptOpenRequests: true, warn: () => {} });
const upstream = new HttpUpstream(o.upstreamUrl, { timeoutMs: 5000 });
const prepared = new Map<number, Sanction>();
const say = (x: unknown) => process.stdout.write(JSON.stringify(x) + "\n");

for await (const line of createInterface({ input: process.stdin })) {
  const cmd = JSON.parse(line);
  const toolArgs = refundArgs({ amount_minor: cmd.amount });
  const args = argumentsObject("refund-agent", "s-1", ACT_TYPE, toolArgs);
  try {
    if (cmd.op === "prepare") {
      const s = await gate.propose(ACT_TYPE, args);
      prepared.set(cmd.rpcId, s);
      say({ status: s.status, requestId: s.requestId });
      continue;
    }
    const key = idempotencyKey("requisition-ts/mcp-proxy", o.proxyId, o.callerId, cmd.rpcId, actHash(ACT_TYPE, args));
    const d = await gate.execute(prepared.get(cmd.rpcId)!, args, key);
    if (!d.allowed || !d.signatureChecked || !gate.runnable(d)) { say({ ran: false, code: d.code, message: "not a runnable allow" }); continue; }
    gate.claim(d, prepared.get(cmd.rpcId)!, { tool: TOOL, key, form: "sdk" });
    await upstream.request({ jsonrpc: "2.0", id: `sdk-${cmd.rpcId}`, method: "tools/call", params: { name: TOOL, arguments: toolArgs } });
    say({ ran: true });
  } catch (error: any) {
    say({ ran: false, code: error?.code ?? error?.name, message: String(error?.message).slice(0, 200) });
  }
}
