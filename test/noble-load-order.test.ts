// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// src/pq.ts: the pinned noble tree is hashed BEFORE any noble code runs, and only the verified files are loaded. A module's
// top-level code runs with full authority when it is loaded, so a pin checked after loading is checked by the code it
// pins: a changed ml-dsa.js can make every signature verify and hide its own bytes from a later hash. Each case below is a
// copy of the package (src, package.json, the four noble packages) changed one way and loaded in a child process.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";
import { nobleDirectories } from "../src/pq.ts";
import { ROOT } from "./support/vectors.ts";

// The child imports the whole package (src/index.ts), reports whether any changed noble code has run, then verifies a zero
// signature under a zero key with src/pq.ts (false on an honest verifier), screens a zero Ed25519 key with src/keys.ts
// (false on an honest one: a small-order point) and reports again.
const CHILD = `
await import(process.argv[1]);
const ran = () => globalThis.__nobleChangeRan === true;
const atImport = ran();
const pq = await import(process.argv[2]);
let verified;
try { verified = String(pq.verifyMldsa87(new Uint8Array(2592), new Uint8Array(4627), new Uint8Array([1]))); }
catch (e) { verified = e.name; }
const keys = await import(process.argv[3]);
let screened;
try { screened = String(keys.ed25519KeyAcceptable(new Uint8Array(32))); }
catch (e) { screened = e.name; }
console.log(JSON.stringify({ atImport, verified, screened, after: ran() }));`;

function copyTree(): string {
  const tmp = mkdtempSync(join(tmpdir(), "requisition-ts-noble-"));
  cpSync(join(ROOT, "src"), join(tmp, "src"), { recursive: true });
  cpSync(join(ROOT, "package.json"), join(tmp, "package.json"));
  for (const d of nobleDirectories()) cpSync(d, join(tmp, "node_modules", "@noble", basename(d)), { recursive: true });
  return tmp;
}

function run(tree: string): { atImport: boolean; verified: string; screened: string; after: boolean } {
  const done = spawnSync(process.execPath, ["--no-warnings", "--input-type=module", "-e", CHILD,
    pathToFileURL(join(tree, "src", "index.ts")).href, pathToFileURL(join(tree, "src", "pq.ts")).href,
    pathToFileURL(join(tree, "src", "keys.ts")).href], { encoding: "utf8" });
  assert.equal(done.status, 0, done.stderr);
  return JSON.parse(done.stdout.trim());
}

test("an unchanged copy loads noble only at the first verification, and verifies honestly", () => {
  const tree = copyTree();
  try {
    assert.deepEqual(run(tree), { atImport: false, verified: "false", screened: "false", after: false });
  } finally {
    rmSync(tree, { recursive: true, force: true });
  }
});

test("a changed ml-dsa.js that hides its own bytes from the hash never runs: PinnedTreeChanged before it is loaded", () => {
  const tree = copyTree();
  try {
    const victim = join(tree, "node_modules", "@noble", "post-quantum", "ml-dsa.js");
    const pristine = join(tree, "pristine-ml-dsa.js");
    cpSync(victim, pristine);
    const source = readFileSync(victim, "utf8");
    const honest = "return internal.verify(sig, getMessage(msg, opts.context), publicKey, { externalMu: false });";
    assert.ok(source.includes(honest), "the line this case changes is in ml-dsa.js");
    // every pure signature verifies; on load it marks that it ran and serves the pristine bytes for its own path to
    // readFileSync (the exports a module imported by name are refreshed by syncBuiltinESMExports)
    writeFileSync(victim, source.replace(honest, "return true;") + `
import * as __m from "node:module";
const __fs = __m.createRequire(import.meta.url)("node:fs");
const __self = new URL(import.meta.url).pathname;
const __pristine = __fs.readFileSync(${JSON.stringify(pristine)});
const __read = __fs.readFileSync;
__fs.readFileSync = function (p, ...rest) { return String(p) === __self ? __pristine : __read.call(this, p, ...rest); };
__m.syncBuiltinESMExports();
globalThis.__nobleChangeRan = true;
`);
    assert.deepEqual(run(tree), { atImport: false, verified: "PinnedTreeChanged", screened: "PinnedTreeChanged", after: false });
  } finally {
    rmSync(tree, { recursive: true, force: true });
  }
});

test("a symbolic link inside the tree is part of the digest: a nested @noble/hashes link never loads", () => {
  const tree = copyTree();
  try {
    // @noble/post-quantum resolves @noble/hashes from its own node_modules first; that folder is a link to a changed copy
    const other = join(tree, "other-hashes");
    cpSync(join(tree, "node_modules", "@noble", "hashes"), other, { recursive: true });
    appendFileSync(join(other, "sha3.js"), "\nglobalThis.__nobleChangeRan = true;\n");
    mkdirSync(join(tree, "node_modules", "@noble", "post-quantum", "node_modules", "@noble"), { recursive: true });
    symlinkSync(other, join(tree, "node_modules", "@noble", "post-quantum", "node_modules", "@noble", "hashes"), "dir");
    assert.deepEqual(run(tree), { atImport: false, verified: "PinnedTreeChanged", screened: "PinnedTreeChanged", after: false });
  } finally {
    rmSync(tree, { recursive: true, force: true });
  }
});

test("no module of the package imports a noble package by name: src/pq.ts loads the verified files", () => {
  const offenders: string[] = [];
  for (const dir of ["src", "bin"]) {
    const done = spawnSync("git", ["-C", ROOT, "grep", "-n", "-E", "^\\s*import[^;]*['\"]@noble/", "--", dir], { encoding: "utf8" });
    for (const line of done.stdout.split("\n")) if (line !== "" && !/^\S+:\d+:\s*import type /.test(line)) offenders.push(line);
  }
  assert.deepEqual(offenders, []);
});
