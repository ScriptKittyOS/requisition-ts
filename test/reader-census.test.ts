// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Which read uses which reader, as an exact count per file over every .ts file of src/ and bin/ (found by walking them),
// so a read cannot lose the integer bound unseen.
// parseStrict keeps an integer outside +-(2^53-1) (a NumberLexeme): a caller's MCP message (so intake answers
// malformed_member for one in the arguments, as Requisition and requisition-aws do), the upstream's answers (passed
// through), canonicalizeV4 (which names it itself), the execute body this package encoded (read by the gate to check
// the answer, and by the proxy to forward exactly the approved arguments), and the proxy command's
// configuration and tokens files (bin/requisition-mcp-proxy.ts). parseBounded refuses it:
// every key, record, response and seed read (a record file read by readRecordFile included).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { ROOT } from "./support/vectors.ts";
import { parseBounded, parseStrict, JsonRefusal, NumberLexeme } from "../src/json.ts";
import { throwsCode } from "./support/assert-code.ts";

const STRICT = { "bin/requisition-mcp-proxy.ts": 3, "src/canonical.ts": 1, "src/gate.ts": 1, "src/mcp/http.ts": 1, "src/mcp/proxy.ts": 1, "src/mcp/stdio.ts": 1,
  "src/mcp/upstream.ts": 3 };
const BOUNDED = { "src/client.ts": 1, "src/gate.ts": 1, "src/keys.ts": 2, "src/registry.ts": 1, "src/store.ts": 1, "src/v1.ts": 1, "src/verify.ts": 3 };

function calls(name: string): Record<string, number> {
  const out: Record<string, number> = {};
  const walk = (dir: string): void => {
    for (const entry of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
      const rel = dir + "/" + entry.name;
      if (entry.isDirectory()) walk(rel);
      else if (rel.endsWith(".ts") && rel !== "src/json.ts") {
        const n = (readFileSync(join(ROOT, rel), "utf8").match(new RegExp(`\\b${name}\\(`, "g")) ?? []).length;
        if (n) out[rel] = n;
      }
    }
  };
  walk("bin");
  walk("src");
  return out;
}

test("every key, record, response and seed read keeps the integer bound (parseBounded), by file", () => {
  assert.deepEqual(calls("parseBounded"), BOUNDED);
});

test("the census walks every folder that holds TypeScript source (bin/ and src/)", () => {
  const roots = new Set(Object.keys({ ...calls("parseStrict"), ...calls("parseBounded") }).map((f) => f.split("/")[0]));
  assert.deepEqual([...roots].sort(), ["bin", "src"]);
});

test("the reads without the bound are the MCP messages, canonicalizeV4, the stored execute body and the proxy's files, by file", () => {
  assert.deepEqual(calls("parseStrict"), STRICT);
});

test("an integer outside +-(2^53-1): parseStrict keeps it, parseBounded refuses it", () => {
  assert.ok((parseStrict('{"a":9007199254740992}') as any).a instanceof NumberLexeme);
  throwsCode(() => parseBounded('{"a":9007199254740992}'), JsonRefusal, "integer_out_of_range");
  throwsCode(() => parseBounded('[1,{"b":-100000000000000000000000}]'), JsonRefusal, "integer_out_of_range");
});
