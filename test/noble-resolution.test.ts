// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// src/pq.ts pinnedResolution: every import a noble module makes is answered from the hashed tree alone. A relative path
// stays inside its package; @noble/<name>/<path> goes through that package's hashed exports map; the answer is always a
// regular .js file the tree holds. Everything else is refused. The trees here are small and made up, so each rule is
// tested on its own (the pinned tree itself is tested end to end in test/noble-layouts.test.ts).
import { test } from "node:test";
import assert from "node:assert/strict";
import { pinnedResolution, PinnedTreeChanged, nobleDirectories, NOBLE_PACKAGES, type PinnedTree, type PinnedModule } from "../src/pq.ts";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { ROOT } from "./support/vectors.ts";

const js = (s: string) => Buffer.from(s);
const manifest = (d: unknown) => Buffer.from(JSON.stringify(d));

function tree(over: { pq?: unknown; hashes?: unknown } = {}): PinnedTree {
  return new Map([
    ["@noble/post-quantum", new Map([
      ["package.json", manifest("pq" in over ? over.pq : { type: "module", exports: { ".": "./index.js", "./ml-dsa.js": "./ml-dsa.js", "./out.js": "./x/../../y.js", "./up.js": "../up.js", "./bare.js": "xxml-dsa.js", "./cond.js": { import: "./ml-dsa.js" }, "./list.js": ["./ml-dsa.js"], "./pkg.json": "./package.json" } })],
      ["index.js", js("")], ["ml-dsa.js", js("")], ["utils.js", js("")], ["sub/a.js", js("")], ["data.json", js("{}")],
    ])],
    ["@noble/hashes", new Map([
      ["package.json", manifest("hashes" in over ? over.hashes : { type: "module", exports: { ".": "./index.js", "./sha3.js": "./sha3.js", "./moved.js": "./x/moved.js", ".x/sha3.js": "./sha3.js" } })],
      ["index.js", js("")], ["sha3.js", js("")], ["hidden.js", js("")], ["x/moved.js", js("")],
    ])],
    ["@noble/curves", new Map([["package.json", manifest({ type: "module", exports: {} })]])],
    ["@noble/ciphers", new Map([["package.json", manifest({ type: "module", exports: {} })]])],
  ]) as PinnedTree;
}

const ML: PinnedModule = { pkg: "@noble/post-quantum", rel: "ml-dsa.js" };
const SUB: PinnedModule = { pkg: "@noble/post-quantum", rel: "sub/a.js" };
const refused = (t: PinnedTree, from: PinnedModule, spec: string) =>
  assert.throws(() => pinnedResolution(t, from, spec), PinnedTreeChanged, spec);

test("a relative import stays in its package and leads to a file of the tree", () => {
  assert.deepEqual(pinnedResolution(tree(), ML, "./utils.js"), { pkg: "@noble/post-quantum", rel: "utils.js" });
  assert.deepEqual(pinnedResolution(tree(), SUB, "../utils.js"), { pkg: "@noble/post-quantum", rel: "utils.js" });
  assert.deepEqual(pinnedResolution(tree(), ML, "./sub/a.js"), { pkg: "@noble/post-quantum", rel: "sub/a.js" });
  refused(tree(), ML, "../hashes/sha3.js"); // out of the package
  refused(tree(), SUB, "../../hashes/sha3.js");
  refused(tree(), ML, "./missing.js"); // not in the tree
  refused(tree(), ML, "./data.json"); // not a .js module
  refused(tree(), ML, "./sub"); // a folder
});

test("a package import goes through that package's hashed exports map", () => {
  assert.deepEqual(pinnedResolution(tree(), ML, "@noble/hashes/sha3.js"), { pkg: "@noble/hashes", rel: "sha3.js" });
  assert.deepEqual(pinnedResolution(tree(), ML, "@noble/hashes"), { pkg: "@noble/hashes", rel: "index.js" });
  assert.deepEqual(pinnedResolution(tree(), ML, "@noble/hashes/moved.js"), { pkg: "@noble/hashes", rel: "x/moved.js" });
  assert.deepEqual(pinnedResolution(tree(), SUB, "@noble/post-quantum/ml-dsa.js"), ML);
  refused(tree(), ML, "@noble/hashes/hidden.js"); // a file of the tree the exports map does not name
  refused(tree(), ML, "@noble/post-quantum/out.js"); // an exports target out of the package
  refused(tree(), ML, "@noble/post-quantum/up.js"); // an exports target not starting with ./
  refused(tree(), ML, "@noble/post-quantum/bare.js"); // nor this one (its text past two characters names a file)
  refused(tree(), ML, "@noble/post-quantum/cond.js"); // a conditional target: not in any pinned package
  refused(tree(), ML, "@noble/post-quantum/list.js"); // a list of targets: not in any pinned package
  refused(tree(), ML, "@noble/post-quantum/pkg.json"); // not a .js module
  refused(tree(), ML, "@noble/curves/ed25519.js"); // exported nowhere
});

test("every other specifier is refused", () => {
  // @noble/hashesx/sha3.js names no noble package, though the made-up @noble/hashes maps the key ".x/sha3.js"
  for (const spec of ["#sha3", "node:crypto", "crypto", "fs", "@noble/hashesx/sha3.js", "@noble/other/x.js", "@other/x",
    "/abs/x.js", "file:///abs/x.js", ".", "..", "./", "./sub/../../hashes/sha3.js", "./%2e%2e/x.js", "./utils.js?x", "./utils.js#x",
    ".\\utils.js", "", "data:text/javascript,1"]) {
    refused(tree(), ML, spec);
  }
});

test("a package that is not an ES module package with an exports map is refused", () => {
  for (const pq of [{ type: "commonjs", exports: { "./ml-dsa.js": "./ml-dsa.js" } }, { exports: { "./ml-dsa.js": "./ml-dsa.js" } },
    { type: "module" }, { type: "module", exports: null }, { type: "module", exports: ["./ml-dsa.js"] }, { type: "module", exports: "./ml-dsa.js" }, null, 7]) {
    refused(tree({ pq }), SUB, "@noble/post-quantum/ml-dsa.js");
  }
  const broken = tree();
  broken.get("@noble/post-quantum")!.set("package.json", Buffer.from("{not json"));
  refused(broken, SUB, "@noble/post-quantum/ml-dsa.js");
  const none = tree();
  none.get("@noble/post-quantum")!.delete("package.json");
  refused(none, SUB, "@noble/post-quantum/ml-dsa.js");
});

test("every import of the two modules this package loads resolves in the installed tree", () => {
  // the real tree, read the way src/pq.ts reads it: each noble module's static imports, followed from the two entries
  const dirs = nobleDirectories();
  const files = new Map(NOBLE_PACKAGES.map((p, i) => [p, dirs[i]!] as const));
  const real: PinnedTree = new Map();
  const read = (m: PinnedModule) => readFileSync(join(files.get(m.pkg)!, m.rel));
  for (const p of NOBLE_PACKAGES) real.set(p, new Map([["package.json", readFileSync(join(files.get(p)!, "package.json"))]]));
  const seen = new Set<string>();
  const visit = (m: PinnedModule) => {
    const key = `${m.pkg}/${m.rel}`;
    if (seen.has(key)) return;
    seen.add(key);
    const source = read(m).toString("utf8");
    for (const [, spec] of source.matchAll(/^(?:import|export)[^;'"]*?from\s*['"]([^'"]+)['"]/gm)) {
      const target = spec!.startsWith(".") ? { pkg: m.pkg, rel: join(m.rel, "..", spec!).split("\\").join("/") }
        : (() => { const p = NOBLE_PACKAGES.find((n) => spec!.startsWith(`${n}/`))!; return { pkg: p, rel: spec!.slice(p.length + 1) }; })();
      real.get(target.pkg)!.set(target.rel, read(target));
      assert.deepEqual(pinnedResolution(real, m, spec!), target, `${key} imports ${spec}`);
      visit(target);
    }
  };
  const entry = (pkg: (typeof NOBLE_PACKAGES)[number], rel: string) => {
    real.get(pkg)!.set(rel, read({ pkg, rel }));
    visit({ pkg, rel });
  };
  entry("@noble/post-quantum", "ml-dsa.js");
  entry("@noble/curves", "ed25519.js");
  assert.ok(seen.size >= 8, `${seen.size} modules`);
});

test("without module.registerHooks nothing of the tree is loaded: PinnedTreeChanged", () => {
  // the pinned modules load only through this package's own resolve and load hooks; a Node without them refuses
  const done = spawnSync(process.execPath, ["--no-warnings", "--input-type=module", "-e", `
    const m = (await import("node:module")).createRequire(import.meta.url)("node:module");
    m.registerHooks = undefined;
    m.syncBuiltinESMExports();
    const pq = await import(process.argv[1]);
    try { console.log(String(pq.verifyMldsa87(new Uint8Array(2592), new Uint8Array(4627), new Uint8Array([1])))); }
    catch (e) { console.log(e.name, e.message.includes("registerHooks")); }`, pathToFileURL(join(ROOT, "src", "pq.ts")).href],
  { encoding: "utf8" });
  assert.equal(done.status, 0, done.stderr);
  assert.equal(done.stdout.trim(), "PinnedTreeChanged true");
});

test("the hooks are registered once for the load and removed after it", () => {
  // module.registerHooks is wrapped before src/pq.ts is imported: one registration, one deregistration, and the load works
  const done = spawnSync(process.execPath, ["--no-warnings", "--input-type=module", "-e", `
    const m = (await import("node:module")).createRequire(import.meta.url)("node:module");
    const real = m.registerHooks;
    let registered = 0, removed = 0;
    m.registerHooks = (hooks) => { registered++; const h = real(hooks); return { deregister() { removed++; h.deregister(); } }; };
    m.syncBuiltinESMExports();
    const pq = await import(process.argv[1]);
    const before = String(pq.verifyMldsa87(new Uint8Array(2592), new Uint8Array(4627), new Uint8Array([1])));
    pq.verifyMldsa87(new Uint8Array(2592), new Uint8Array(4627), new Uint8Array([2]));
    console.log(before, registered, removed);`, pathToFileURL(join(ROOT, "src", "pq.ts")).href],
  { encoding: "utf8" });
  assert.equal(done.status, 0, done.stderr);
  assert.equal(done.stdout.trim(), "false 1 1");
});

test("src/pq.ts reads the tree from disk in one place: the bytes that are hashed are the bytes that run", () => {
  // the load hook hands Node the bytes readTree read and hashed; no other read of a file (a second read could see a file
  // changed after it was hashed)
  const source = readFileSync(join(ROOT, "src", "pq.ts"), "utf8").split("\n").filter((l) => !/^\s*(\/\/|\*|\/\*\*)/.test(l));
  const reads = source.filter((l) => /\breadFileSync\b|\bopenSync\b|\breadSync\b|\bcreateReadStream\b|\bfs\.promises\b|\breadFile\b/.test(l));
  assert.deepEqual(reads.map((l) => l.trim()), ["const readFileSync = fs.readFileSync;", "const bytes = readFileSync(e.path);"]);
  const served = source.filter((l) => /source:/.test(l)).map((l) => l.trim());
  assert.deepEqual(served, ['if (m !== undefined) return { format: "module", source: tree.get(m.pkg)!.get(m.rel)!, shortCircuit: true };']);
});
