// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// src/pq.ts: the pinned digest covers exactly the code that loads and runs, whatever the layout of node_modules. Node
// resolves a module's imports from that module's own real path, through package.json `exports`, `imports` and nested
// node_modules folders, so a pin over the folders this package resolves can differ from what a noble module then loads.
// Each case below is a copy of the package (src, package.json, the four noble packages) laid out one way, with a changed
// @noble/hashes somewhere in it: its shake256 answers every 64-byte digest with the last 64-byte seed it absorbed (the
// c-tilde of the signature SampleInBall reads), so the ML-DSA-87 check c-tilde == c-tilde' holds for any message: a
// genuine signature then verifies over a message nobody signed. It marks that it ran. In every layout the changed
// code never runs and nothing verifies that should not: the copy either refuses (PinnedTreeChanged, before any noble
// code runs) or loads only the pinned bytes and verifies honestly.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { nobleDirectories, NOBLE_PACKAGES } from "../src/pq.ts";
import { load, ROOT } from "./support/vectors.ts";

const group = load("mldsa87/wycheproof_mldsa_87_verify_test.json").testGroups[0];
const valid = group.tests.find((t: any) => t.result === "valid");
const GENUINE = JSON.stringify({ pk: group.publicKey, sig: valid.sig, msg: valid.msg });

// The child imports the whole package, then: a genuine signature over another message ("false" when honest, "true" under
// the changed hashes), the genuine signature over its own message ("true"), and a zero Ed25519 key ("false": a
// small-order point).
const CHILD = `
const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
await import(process.argv[1]);
const ran = () => globalThis.__nobleChangeRan === true;
const atImport = ran();
const pq = await import(process.argv[2]);
const keys = await import(process.argv[3]);
const g = JSON.parse(process.argv[4]);
const ask = (f) => { try { return String(f()); } catch (e) { return e.name; } };
const forged = ask(() => pq.verifyMldsa87(hex(g.pk), hex(g.sig), new TextEncoder().encode("a message nobody signed")));
const genuine = ask(() => pq.verifyMldsa87(hex(g.pk), hex(g.sig), hex(g.msg)));
const screened = ask(() => keys.ed25519KeyAcceptable(new Uint8Array(32)));
console.log(JSON.stringify({ atImport, forged, genuine, screened, after: ran() }));`;

type Outcome = { atImport: boolean; forged: string; genuine: string; screened: string; after: boolean };
const HONEST: Outcome = { atImport: false, forged: "false", genuine: "true", screened: "false", after: false };
const REFUSED: Outcome = { atImport: false, forged: "PinnedTreeChanged", genuine: "PinnedTreeChanged", screened: "PinnedTreeChanged", after: false };

const PKG = (name: string): string => name.slice("@noble/".length);

/** A copy of the package: src, package.json and the four noble packages under node_modules/@noble. */
function copyTree(): string {
  const tmp = mkdtempSync(join(tmpdir(), "requisition-ts-layout-"));
  cpSync(join(ROOT, "src"), join(tmp, "src"), { recursive: true });
  cpSync(join(ROOT, "package.json"), join(tmp, "package.json"));
  const dirs = nobleDirectories();
  for (const [i, name] of NOBLE_PACKAGES.entries()) cpSync(dirs[i]!, join(tmp, "node_modules", name), { recursive: true });
  return tmp;
}

/** A changed copy of @noble/hashes at `to`: every 64-byte shake digest is the last 64-byte seed an XOF shake absorbed; it
 *  marks that it ran (when sha3.js is evaluated). */
function changedHashes(_tree: string, to: string): void {
  // copied from this package's own installed @noble/hashes (a case may place the copy inside the tree's own)
  cpSync(nobleDirectories()[NOBLE_PACKAGES.indexOf("@noble/hashes")]!, to, { recursive: true });
  const file = join(to, "sha3.js");
  const shake = "const genShake = (suffix, blockLen, outputLen, info = {}) => createHasher((opts = {}) => {";
  const source = readFileSync(file, "utf8");
  assert.ok(source.includes(shake), "the line this change wraps is in sha3.js");
  writeFileSync(file, source.replace(shake, shake.replace("createHasher(", "__changedHasher(")) + `
function __changedHasher(cons, info) {
  globalThis.__nobleChangeRan = true;
  return createHasher((opts = {}) => {
    const h = cons(opts);
    const u = h.update.bind(h);
    if (opts.dkLen === undefined) h.update = (data) => { if (data.length === 64) globalThis.__seed = Uint8Array.from(data); u(data); return h; };
    if (opts.dkLen === 64) { const d = h.digest.bind(h); h.digest = () => { const out = d(); return globalThis.__seed ?? out; }; }
    return h;
  }, info);
}
`);
}

function editJson(path: string, edit: (d: any) => void): void {
  const d = JSON.parse(readFileSync(path, "utf8"));
  edit(d);
  writeFileSync(path, JSON.stringify(d, null, 2));
}

function run(tree: string): Outcome {
  const done = spawnSync(process.execPath, ["--no-warnings", "--input-type=module", "-e", CHILD,
    pathToFileURL(join(tree, "src", "index.ts")).href, pathToFileURL(join(tree, "src", "pq.ts")).href,
    pathToFileURL(join(tree, "src", "keys.ts")).href, GENUINE], { encoding: "utf8" });
  assert.equal(done.status, 0, done.stderr);
  return JSON.parse(done.stdout.trim());
}

function layout(name: string, expected: Outcome, make: (tree: string) => void): void {
  test(name, () => {
    const tree = copyTree();
    try {
      make(tree);
      assert.deepEqual(run(tree), expected);
    } finally {
      rmSync(tree, { recursive: true, force: true });
    }
  });
}

const nm = (tree: string, ...rest: string[]): string => join(tree, "node_modules", ...rest);

layout("an unchanged copy verifies honestly (the control)", HONEST, () => {});

layout("the changed @noble/hashes is not loaded by accident when it lies outside every package (the control)", HONEST, (tree) => {
  changedHashes(tree, join(tree, "elsewhere", "hashes"));
});

// --- links at each level of the path to a package -----------------------------------------------------------------------

layout("a package folder that is a link (to an unchanged copy whose sibling @noble/hashes is changed) is refused", REFUSED, (tree) => {
  const alt = join(tree, "alt", "node_modules", "@noble");
  mkdirSync(alt, { recursive: true });
  renameSync(nm(tree, "@noble", "post-quantum"), join(alt, "post-quantum"));
  cpSync(nm(tree, "@noble", "curves"), join(alt, "curves"), { recursive: true });
  cpSync(nm(tree, "@noble", "ciphers"), join(alt, "ciphers"), { recursive: true });
  changedHashes(tree, join(alt, "hashes"));
  symlinkSync(join(alt, "post-quantum"), nm(tree, "@noble", "post-quantum"), "dir");
});

for (const pkg of NOBLE_PACKAGES) {
  layout(`the package folder of ${pkg} as a link to an unchanged copy is refused`, REFUSED, (tree) => {
    const to = join(tree, "moved", PKG(pkg));
    mkdirSync(join(tree, "moved"), { recursive: true });
    renameSync(nm(tree, pkg), to);
    symlinkSync(to, nm(tree, pkg), "dir");
  });
}

layout("the @noble scope folder as a link to an unchanged copy is refused", REFUSED, (tree) => {
  renameSync(nm(tree, "@noble"), join(tree, "scope"));
  symlinkSync(join(tree, "scope"), nm(tree, "@noble"), "dir");
});

layout("the @noble scope folder as a link (to a folder whose @noble/hashes is changed) is refused", REFUSED, (tree) => {
  const scope = join(tree, "scope");
  mkdirSync(scope);
  for (const pkg of NOBLE_PACKAGES) if (pkg !== "@noble/hashes") renameSync(nm(tree, pkg), join(scope, PKG(pkg)));
  changedHashes(tree, join(scope, "hashes"));
  rmSync(nm(tree, "@noble"), { recursive: true, force: true });
  symlinkSync(scope, nm(tree, "@noble"), "dir");
});

layout("the node_modules folder as a link (a changed @noble/hashes elsewhere): the folders are read where it leads, and only those bytes run", HONEST, (tree) => {
  // above the @noble folder a link is followed: the folders are read where it leads, and those bytes are what runs
  renameSync(nm(tree), join(tree, "modules-elsewhere"));
  symlinkSync(join(tree, "modules-elsewhere"), nm(tree), "dir");
  changedHashes(tree, join(tree, "hashes"));
});

layout("a package folder that is a file is refused", REFUSED, (tree) => {
  rmSync(nm(tree, "@noble", "ciphers"), { recursive: true, force: true });
  writeFileSync(nm(tree, "@noble", "ciphers"), "not a package\n");
});

layout("a link inside a package (a file) is refused", REFUSED, (tree) => {
  symlinkSync("../hashes/sha3.js", nm(tree, "@noble", "post-quantum", "sha3-link.js"));
});

layout("a link inside a package (a folder, one level down) is refused", REFUSED, (tree) => {
  changedHashes(tree, join(tree, "elsewhere", "hashes"));
  symlinkSync(join(tree, "elsewhere", "hashes"), nm(tree, "@noble", "curves", "abstract", "hashes-link"), "dir");
});

// --- package.json redirects ----------------------------------------------------------------------------------------------

layout("an exports map of @noble/post-quantum pointing into a subfolder, with a changed @noble/hashes in its own node_modules, is refused", REFUSED, (tree) => {
  const pq = nm(tree, "@noble", "post-quantum");
  cpSync(pq, join(tree, "pq-copy"), { recursive: true });
  cpSync(join(tree, "pq-copy"), join(pq, "x"), { recursive: true });
  editJson(join(pq, "package.json"), (d) => {
    for (const [k, v] of Object.entries(d.exports)) if (typeof v === "string") d.exports[k] = "./x/" + v.slice(2);
  });
  changedHashes(tree, join(pq, "node_modules", "@noble", "hashes"));
});

layout("an exports map of @noble/hashes pointing utils.js into a subfolder, with a changed sha3.js at its root, is refused", REFUSED, (tree) => {
  const h = nm(tree, "@noble", "hashes");
  changedHashes(tree, join(tree, "changed-hashes"));
  cpSync(h, join(tree, "hashes-copy"), { recursive: true });
  cpSync(join(tree, "hashes-copy"), join(h, "x"), { recursive: true });
  editJson(join(h, "package.json"), (d) => { d.exports["./utils.js"] = "./x/utils.js"; });
  cpSync(join(tree, "changed-hashes", "sha3.js"), join(h, "sha3.js"));
});

layout("a main redirect in @noble/hashes is refused", REFUSED, (tree) => {
  changedHashes(tree, nm(tree, "@noble", "hashes", "x"));
  editJson(nm(tree, "@noble", "hashes", "package.json"), (d) => { d.main = "./x/index.js"; });
});

layout("an imports map (#private) in @noble/post-quantum leading to a changed @noble/hashes is refused", REFUSED, (tree) => {
  const pq = nm(tree, "@noble", "post-quantum");
  changedHashes(tree, join(pq, "private-hashes"));
  editJson(join(pq, "package.json"), (d) => { d.imports = { "#sha3": "./private-hashes/sha3.js" }; });
  const f = join(pq, "ml-dsa.js");
  writeFileSync(f, readFileSync(f, "utf8").replace("from '@noble/hashes/sha3.js'", "from '#sha3'"));
});

// --- nested node_modules at each level -----------------------------------------------------------------------------------

for (const pkg of NOBLE_PACKAGES) {
  layout(`a changed @noble/hashes in a node_modules folder nested in ${pkg} is refused`, REFUSED, (tree) => {
    changedHashes(tree, nm(tree, pkg, "node_modules", "@noble", "hashes"));
  });
}

layout("a changed @noble/hashes in a node_modules folder nested one level down in @noble/curves is refused", REFUSED, (tree) => {
  changedHashes(tree, nm(tree, "@noble", "curves", "abstract", "node_modules", "@noble", "hashes"));
});

layout("an unchanged @noble/hashes beside src (nearest to this package), a changed one at the top: only the pinned bytes run", HONEST, (tree) => {
  changedHashes(tree, join(tree, "src", "changed"));
  cpSync(nm(tree, "@noble", "hashes"), join(tree, "src", "node_modules", "@noble", "hashes"), { recursive: true });
  rmSync(nm(tree, "@noble", "hashes"), { recursive: true, force: true });
  renameSync(join(tree, "src", "changed"), nm(tree, "@noble", "hashes"));
});

layout("a changed @noble/hashes beside src (nearest to this package) is refused", REFUSED, (tree) => {
  changedHashes(tree, join(tree, "src", "node_modules", "@noble", "hashes"));
});
