// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// ML-DSA-87 verification (FIPS 204, pure, empty context by default) through @noble/post-quantum 0.7.1, pinned
// exactly, and the one loader of every noble module this package uses (@noble/curves' Ed25519 for src/keys.ts too).
// No module of this package imports a noble package by name: a module's top-level code runs with full authority when it
// is loaded, so a pin checked after loading would be checked by the code it pins. Instead the pin covers exactly the code
// that loads and runs. Before the first noble module is loaded, the four noble package folders are found by Node's
// folder lookup from this module's folder (node_modules/@noble/<name>, nearest first; a package folder, or the
// @noble folder holding it, that is a symbolic link is refused), and every entry under each folder is read once, with the
// file-system and hash functions this module captured when it was itself evaluated (before any noble code). The tree
// must hash to the pinned digest. Every entry is part of the digest: a symbolic link (or any entry that is neither a
// regular file nor a folder) by its name and its target, so package.json (its exports, imports and main) and any nested
// node_modules folder are covered. Only then are the noble modules loaded, and Node's own resolution is not used for
// them: while they load, a resolve hook answers every import a noble module makes from the hashed tree alone (a relative
// path within its package, or @noble/<name>/<path> through that package's hashed exports map, to a regular file of the
// tree; anything else is refused), and a load hook hands Node the very bytes that were hashed, at an address no file
// system holds. So nothing outside the hashed tree can be reached, and nothing read later from disk runs. Otherwise every
// verification and every key load throws PinnedTreeChanged (fail closed: nothing of the tree ran). What the pin does not
// cover: code that ran in this process before this module was evaluated (another package that loaded a changed noble,
// changed node:fs, or registered its own module hooks first). Any throw from noble (an over-long context, a wrong key or
// signature length) is a `false`. Verification only.

import * as fs from "node:fs";
import * as crypto from "node:crypto";
import * as nodeModule from "node:module";
import { dirname, join, posix, relative } from "node:path";
import { fileURLToPath } from "node:url";
import type { ml_dsa87 as MlDsa87 } from "@noble/post-quantum/ml-dsa.js";
import type { ed25519 as Ed25519 } from "@noble/curves/ed25519.js";

// captured now, as values (a named import of a built-in is a live binding that module.syncBuiltinESMExports() refreshes)
const readFileSync = fs.readFileSync;
const readdirSync = fs.readdirSync;
const readlinkSync = fs.readlinkSync;
const lstatSync = fs.lstatSync;
const createHash = crypto.createHash;
const registerHooks = nodeModule.registerHooks;
const load = nodeModule.createRequire(import.meta.url);
// the folder of this module, where the folder lookup starts (as Node's own lookup does from the module's URL)
const HERE = dirname(fileURLToPath(import.meta.url));
// the address the pinned modules are loaded at in this process: a folder name with a fresh random part, which no file
// system holds and nothing earlier in the process can have loaded
const PINNED_BASE = new URL(`./.requisition-pinned-noble-${crypto.randomBytes(16).toString("hex")}/`, import.meta.url).href;

export const MLDSA87_PUBLIC_BYTES = 2592;
export const MLDSA87_SIGNATURE_BYTES = 4627;
export const NOBLE_PACKAGES = ["@noble/post-quantum", "@noble/hashes", "@noble/curves", "@noble/ciphers"] as const;
// sha256 tree digest of the four installed packages (post-quantum 0.7.1; hashes, curves, ciphers 2.4.0), as
// installed from the lockfile's integrity-checked tarballs on 2026-11-10. Updating it is a reviewed change.
const PINNED_TREE_SHA256 = "538ecde4354669ff937ef9d0c1c637ecbbeaf7d05f820b7bfc910d44b7cc3aba";

export class PinnedTreeChanged extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PinnedTreeChanged";
  }
}

type NoblePackage = (typeof NOBLE_PACKAGES)[number];
/** One noble module of the pinned tree: its package and its path inside the package folder ("/"-separated). */
export type PinnedModule = { pkg: NoblePackage; rel: string };
/** The hashed tree: for each package, the bytes of every regular file by its path inside the package folder. */
export type PinnedTree = Map<NoblePackage, Map<string, Buffer>>;

/** Every entry under `dir` that is not a folder, with its kind: a regular file, or anything else (a symbolic link, a
 *  socket, ...), never followed. */
function entries(dir: string): { path: string; file: boolean }[] {
  const out: { path: string; file: boolean }[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...entries(p));
    else out.push({ path: p, file: entry.isFile() });
  }
  return out;
}

/** The four noble package folders, found by Node's folder lookup from this module's folder: the nearest
 *  node_modules/@noble/<name>, walking up. A package folder, or the @noble folder holding it, that is not a plain folder
 *  (a symbolic link, a file) is refused (PinnedTreeChanged), as is a package not found. Nothing is resolved through a
 *  package.json, and no code of a package runs. */
export function nobleDirectories(): string[] {
  return NOBLE_PACKAGES.map(packageFolder);
}

function packageFolder(pkg: NoblePackage): string {
  for (let dir = HERE; ; ) {
    const scope = join(dir, "node_modules", "@noble");
    const candidate = join(dir, "node_modules", pkg);
    let stat: fs.Stats | undefined;
    try {
      stat = lstatSync(candidate);
    } catch {
      stat = undefined;
    }
    if (stat !== undefined) {
      if (!stat.isDirectory() || !lstatSync(scope).isDirectory()) {
        throw new PinnedTreeChanged(`${pkg} is not installed as a plain folder (it, or its @noble folder, is a symbolic link or not a folder)`);
      }
      return candidate;
    }
    const up = dirname(dir);
    if (up === dir) throw new PinnedTreeChanged(`${pkg} is not installed`);
    dir = up;
  }
}

/** The sha256 tree digest of the noble package folders: every entry, sorted by path; a regular file by the sha256 of
 *  its bytes, any other entry (never followed) by its kind and, for a link, its target. */
export function nobleTreeDigest(): string {
  return readTree(nobleDirectories()).digest;
}

/** Each folder read once: its digest, and the bytes of every regular file (the bytes that are hashed are the bytes that
 *  are loaded). */
function readTree(dirs: string[]): { digest: string; tree: PinnedTree } {
  const digest = createHash("sha256");
  const tree: PinnedTree = new Map();
  for (const [i, pkg] of NOBLE_PACKAGES.entries()) {
    const base = dirs[i]!;
    const files = new Map<string, Buffer>();
    const list = entries(base).map((e) => ({ ...e, rel: relative(base, e.path).split("\\").join("/") }))
      .sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
    for (const e of list) {
      let what: string;
      if (e.file) {
        const bytes = readFileSync(e.path);
        files.set(e.rel, bytes);
        what = createHash("sha256").update(bytes).digest("hex");
      } else {
        what = `not a file: ${linkTarget(e.path)}`;
      }
      digest.update(`${pkg}/${e.rel}\0${what}\n`);
    }
    tree.set(pkg, files);
  }
  return { digest: digest.digest("hex"), tree };
}

function linkTarget(path: string): string {
  try {
    return `link to ${readlinkSync(path)}`;
  } catch {
    return "no link";
  }
}

/** The pinned value nobleTreeDigest() must equal before any verification. */
export function pinnedTreeDigest(): string {
  return PINNED_TREE_SHA256;
}

/** Throws PinnedTreeChanged unless the noble tree hashes to `pinned`. */
export function checkTree(pinned: string = PINNED_TREE_SHA256): void {
  verifiedTree(pinned);
}

/** The noble tree, once it hashes to `pinned` (PinnedTreeChanged otherwise). */
function verifiedTree(pinned: string): PinnedTree {
  const { digest, tree } = readTree(nobleDirectories());
  if (digest !== pinned) throw new PinnedTreeChanged(`the installed noble packages are not the pinned ones (${digest})`);
  return tree;
}

/** Where an import made by the noble module `from` leads inside the tree, from the tree alone: a relative specifier to a
 *  file of the same package, or `@noble/<name>` / `@noble/<name>/<path>` through that package's exports map (read from its
 *  hashed package.json; a package that is not an ES module package is refused), to a regular `.js` file of the tree. Any
 *  other specifier (a built-in, a `#` import, another package, a path out of the package, a file the tree does not hold,
 *  a link) is refused (PinnedTreeChanged). */
export function pinnedResolution(tree: PinnedTree, from: PinnedModule, specifier: string): PinnedModule {
  const refused = () => new PinnedTreeChanged(`a noble module imports ${JSON.stringify(specifier)}, which leads outside the pinned tree`);
  let pkg: NoblePackage;
  let target: string;
  if (specifier.startsWith("./") || specifier.startsWith("../")) {
    pkg = from.pkg;
    target = posix.join(posix.dirname(from.rel), specifier);
  } else {
    const name = NOBLE_PACKAGES.find((p) => specifier === p || specifier.startsWith(`${p}/`));
    if (name === undefined) throw refused();
    pkg = name;
    const mapped = packageExports(tree, pkg)[specifier === name ? "." : `.${specifier.slice(name.length)}`];
    if (typeof mapped !== "string" || !mapped.startsWith("./")) throw refused();
    target = posix.normalize(mapped.slice(2));
  }
  // the tree holds a package's files by their path inside it ("/"-separated, normalized), so a path out of the package,
  // an absolute one, a folder, a link or a spelling with a query or an encoded part names none of them
  if (!target.endsWith(".js") || tree.get(pkg)?.has(target) !== true) throw refused();
  return { pkg, rel: target };
}

function packageExports(tree: PinnedTree, pkg: NoblePackage): Record<string, unknown> {
  const bytes = tree.get(pkg)?.get("package.json");
  let manifest: unknown;
  try {
    manifest = bytes === undefined ? undefined : JSON.parse(bytes.toString("utf8"));
  } catch {
    manifest = undefined;
  }
  const m = manifest as { type?: unknown; exports?: unknown } | null | undefined;
  const map = m?.type === "module" ? m.exports : undefined;
  if (map === null || typeof map !== "object") {
    throw new PinnedTreeChanged(`${pkg}'s package.json is not an ES module package with an exports map`);
  }
  return map as Record<string, unknown>;
}

type Noble = { ml_dsa87: typeof MlDsa87; ed25519: typeof Ed25519 };
let noble: Noble | null = null;

/** Once per process: the tree check, then the modules loaded from the hashed bytes (no noble code runs before the check;
 *  no import of a noble module is resolved by Node, or read from disk, while they load). */
export function ensureTree(): Noble {
  if (noble === null) noble = loadTree(verifiedTree(PINNED_TREE_SHA256));
  return noble;
}

function loadTree(tree: PinnedTree): Noble {
  if (typeof registerHooks !== "function") {
    throw new PinnedTreeChanged("this Node has no module.registerHooks: the pinned noble tree cannot be loaded");
  }
  const issued = new Map<string, PinnedModule>();
  const address = (m: PinnedModule): string => {
    const url = `${PINNED_BASE}${m.pkg}/${m.rel}`;
    issued.set(url, m);
    return url;
  };
  const entry = (specifier: string): string => address(pinnedResolution(tree, { pkg: "@noble/post-quantum", rel: "index.js" }, specifier));
  const hooks = registerHooks({
    resolve(specifier, context, nextResolve) {
      const parent = context.parentURL === undefined ? undefined : issued.get(context.parentURL);
      if (parent !== undefined) return { url: address(pinnedResolution(tree, parent, specifier)), format: "module", shortCircuit: true };
      if (issued.has(specifier)) return { url: specifier, format: "module", shortCircuit: true };
      return nextResolve(specifier, context);
    },
    load(url, context, nextLoad) {
      const m = issued.get(url);
      if (m !== undefined) return { format: "module", source: tree.get(m.pkg)!.get(m.rel)!, shortCircuit: true };
      return nextLoad(url, context);
    },
  });
  try {
    const mlDsa = entry("@noble/post-quantum/ml-dsa.js");
    const ed = entry("@noble/curves/ed25519.js");
    return { ml_dsa87: load(mlDsa).ml_dsa87, ed25519: load(ed).ed25519 };
  } finally {
    hooks.deregister();
  }
}

/** Pure ML-DSA-87; false for any invalid signature, key or context; throws PinnedTreeChanged. */
export function verifyMldsa87(publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array, context?: Uint8Array): boolean {
  const { ml_dsa87 } = ensureTree();
  try {
    return ml_dsa87.verify(signature, message, publicKey, context === undefined ? {} : { context }) === true;
  } catch {
    return false;
  }
}

