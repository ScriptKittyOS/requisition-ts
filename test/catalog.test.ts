// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Tool digests (requisition-aws catalog.py): the digest, the pinned digests, the v2 argument row and the
// registry's pins, against vectors generated from Python (test/vectors/python/catalog.json).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CatalogRefusal, MEMBERS, definitionView, pinnedDigests, toolDigest } from "../src/catalog.ts";
import { actHash, displayDigest, encode } from "../src/canonical.ts";
import { Client } from "../src/client.ts";
import { argumentsObject } from "../src/gate.ts";
import { parseStrict } from "../src/json.ts";
import { ToolRegistry } from "../src/registry.ts";
import { TOOLS } from "./support/fake-upstream.ts";
import { throwsCode } from "./support/assert-code.ts";
import { load, b64 } from "./support/vectors.ts";
import { TEST_CREDENTIAL } from "./support/fake-requisition.ts";

const cat = load("python/catalog.json");

test("tool digest: the digested members are Python's", () => {
  assert.deepEqual([...MEMBERS], cat.members);
});

test("tool digest: toolDigest and its canonical view equal Python's on every vector; refusals carry Python's codes", () => {
  assert.equal(cat.digests.length, 11);
  for (const d of cat.digests) {
    const definition = parseStrict(d.definition_json);
    if (d.refusal) {
      throwsCode(() => toolDigest(definition), CatalogRefusal, d.refusal, d.definition_json);
    } else {
      assert.equal(toolDigest(definition), d.digest, d.definition_json);
      assert.deepEqual(encode(definitionView(definition)), b64(d.view_b64), d.definition_json);
    }
  }
});

test("tool digest: a definition carrying a JS float (not only a parsed lexeme) has no digest: catalog_unencodable", () => {
  throwsCode(() => toolDigest({ name: "t", inputSchema: { minimum: 0.5 } }), CatalogRefusal, "catalog_unencodable");
});

test("tool digest: the fake upstream's refund tool is the vector's first definition (so the proxy tests use Python's digest)", () => {
  assert.equal(JSON.stringify(parseStrict(JSON.stringify(TOOLS[0]))), JSON.stringify(parseStrict(cat.digests[0].definition_json)));
});

test("tool digest: pinnedDigests reads the tool_digest enum; any other shape is refused", () => {
  assert.deepEqual(pinnedDigests(cat.schema_v2), cat.pinned_digests);
  assert.deepEqual(pinnedDigests([{ path: "agent", type: "s", required: true }]), []);
  assert.throws(() => pinnedDigests([{ path: "tool_digest", type: "s", required: true }]), new RegExp(cat.pinned_refusal));
});

test("tool digest: the v2 refund row (with tool_digest) gives Python's act hash, display digest and propose bytes", () => {
  const v = cat.v2_scenario;
  const args = argumentsObject("refund-agent", "s-1", v.act_type, v.tool_args, v.tool_digest);
  assert.deepEqual(args, v.arguments_object);
  assert.equal("tool_digest" in argumentsObject("refund-agent", "s-1", v.act_type, v.tool_args), false);
  assert.equal(actHash(v.act_type, args), v.act_hash);
  assert.equal(displayDigest(args), v.display_digest);
  const client = new Client({ baseUrl: "http://127.0.0.1:1", credential: TEST_CREDENTIAL, principal: "rqp_" + "0".repeat(32) });
  assert.deepEqual(client.proposeBody(v.act_type, args), b64(v.propose_body_b64));
});

test("tool digest: the registry pins a v2 binding (one digest: its own pin; a pin outside the enum refused; several: none)", () => {
  const r = new ToolRegistry();
  const one = r.register("a", "payments.refund_send_v2", cat.schema_v2.map((e: any) => (e.path === "tool_digest" ? { ...e, values: [cat.pinned_digests[0]] } : e)));
  assert.deepEqual(one.pinnedDigests, [cat.pinned_digests[0]]);
  assert.equal(one.pin, cat.pinned_digests[0]);
  // one act type is reached through one tool: each binding below is the act type's only one, in its own registry
  assert.equal(new ToolRegistry().register("b", "payments.refund_send_v2", cat.schema_v2).pin, null);
  assert.equal(new ToolRegistry().register("c", "payments.refund_send_v2", cat.schema_v2, cat.pinned_digests[1]).pin, cat.pinned_digests[1]);
  assert.throws(() => new ToolRegistry().register("d", "payments.refund_send_v2", cat.schema_v2, "cd".repeat(48)), /not one of its act type's registered tool digests/);
  assert.throws(() => r.register("b", "payments.refund_send_v2", cat.schema_v2), /already bound to tool "a"/);
  assert.deepEqual(r.register("e", "payments.refund_send", cat.schema_v2.filter((e: any) => e.path !== "tool_digest" && e.path !== "tool")
    .concat([{ path: "tool", type: "enum", required: true, values: ["payments.refund_send"] }])).pinnedDigests, []);
});

test("tool digest: fromSeed takes {act_type, tool_digest} for a v2 row", () => {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-seed-"));
  try {
    writeFileSync(join(dir, "seed.json"), JSON.stringify({ act_types: [{ registration: { name: "payments.refund_send_v2", act_hash_derivation: "args_sha384", display_schema: cat.schema_v2 } }] }));
    const r = ToolRegistry.fromSeed(join(dir, "seed.json"), { t: { act_type: "payments.refund_send_v2", tool_digest: cat.pinned_digests[0] } });
    assert.equal(r.get("t")!.pin, cat.pinned_digests[0]);
    assert.throws(() => ToolRegistry.fromSeed(join(dir, "seed.json"), { t: { act_type: "payments.refund_send_v2", extra: 1 } as any }), /binding must be/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("fromSeed refuses a seed file carrying an integer above 2^53-1, as the verifiers do", () => {
  const dir = mkdtempSync(join(tmpdir(), "requisition-ts-seed-"));
  try {
    const act = { name: "payments.refund_send_v2", act_hash_derivation: "args_sha384", display_schema: cat.schema_v2 };
    writeFileSync(join(dir, "ok.json"), `{"act_types":[{"registration":${JSON.stringify(act)}}],"n":9007199254740991}`);
    writeFileSync(join(dir, "big.json"), `{"act_types":[{"registration":${JSON.stringify(act)}}],"n":9007199254740993}`);
    const tools = { t: { act_type: "payments.refund_send_v2", tool_digest: cat.pinned_digests[0] } };
    assert.ok(ToolRegistry.fromSeed(join(dir, "ok.json"), tools));
    assert.throws(() => ToolRegistry.fromSeed(join(dir, "big.json"), tools), /integer_out_of_range|outside/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
