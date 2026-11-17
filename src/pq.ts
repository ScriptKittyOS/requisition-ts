// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// ML-DSA-87 verification (FIPS 204, pure, empty context by default) through @noble/post-quantum 0.7.1, pinned
// exactly. Before the first verification the installed noble packages must
// hash to the pinned tree digest, or every verification throws PinnedTreeChanged (fail closed: the module
// is loaded, but never trusted). Any throw from noble (an over-long context, a wrong key or signature
// length) is a `false`. Verification only.

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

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

function files(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...files(p));
    else if (entry.isFile()) out.push(p);
  }
  return out;
}

/** The package directories Node resolves from this module (each package's top-level utils.js). */
export function nobleDirectories(): string[] {
  return NOBLE_PACKAGES.map((pkg) => dirname(fileURLToPath(import.meta.resolve(`${pkg}/utils.js`))));
}

/** The sha256 tree digest of the resolved noble packages (every file, sorted by path). */
export function nobleTreeDigest(): string {
  const tree = createHash("sha256");
  const dirs = nobleDirectories();
  for (const [i, pkg] of NOBLE_PACKAGES.entries()) {
    const base = dirs[i];
    const list = files(base).map((f) => relative(base, f).split("\\").join("/")).sort();
    for (const rel of list) {
      tree.update(`${pkg}/${rel}\0${createHash("sha256").update(readFileSync(join(base, rel))).digest("hex")}\n`);
    }
  }
  return tree.digest("hex");
}

/** The pinned value nobleTreeDigest() must equal before any verification. */
export function pinnedTreeDigest(): string {
  return PINNED_TREE_SHA256;
}

let checked = false;

/** Throws PinnedTreeChanged unless the resolved noble tree hashes to `pinned`. */
export function checkTree(pinned: string = PINNED_TREE_SHA256): void {
  const got = nobleTreeDigest();
  if (got !== pinned) throw new PinnedTreeChanged(`the installed noble packages are not the pinned ones (${got})`);
}

/** Once per process: the tree check before any noble code is trusted. */
export function ensureTree(): void {
  if (!checked) {
    checkTree();
    checked = true;
  }
}

/** Pure ML-DSA-87; false for any invalid signature, key or context; throws PinnedTreeChanged. */
export function verifyMldsa87(publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array, context?: Uint8Array): boolean {
  ensureTree();
  try {
    return ml_dsa87.verify(signature, message, publicKey, context === undefined ? {} : { context }) === true;
  } catch {
    return false;
  }
}

