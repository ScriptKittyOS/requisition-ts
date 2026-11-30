// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// This repository is Apache-2.0: the exact licence text in LICENSE, a NOTICE naming the copyright holder, the SPDX
// expression in package.json and package-lock.json, and the SPDX identifier with the copyright line at the top of
// every source file the repository authors. A file is a source file when it is tracked and is TypeScript,
// JavaScript, Python or shell, or starts with "#!". EXEMPT lists the files that do not carry the header, each with
// its reason; the list is exact (an entry that is not a tracked source file, or that carries the header, fails).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join, extname } from "node:path";
import { ROOT } from "./support/vectors.ts";

const SPDX = "SPDX-License-Identifier: Apache-2.0";
const COPYRIGHT = "Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)";
// The Apache License 2.0 text, byte for byte as the Apache Software Foundation distributes it (11,358 bytes).
const APACHE_2_0_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30";
const SOURCE_SUFFIXES = new Set([".ts", ".js", ".mjs", ".cjs", ".py", ".sh"]);
// The header is a comment in the first lines of the file (after a "#!" line, where there is one).
const HEADER_LINES = 5;
const COMMENT_LEADERS = ["//", "#"];
const EXEMPT: Record<string, string> = {
};

function tracked(): string[] {
  // a failure to list the files FAILS the test; it never skips
  const out = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT });
  return out.toString("utf8").split("\0").filter((name) => name !== "").sort();
}

function isSource(name: string): boolean {
  const path = join(ROOT, name);
  if (!existsSync(path) || !statSync(path).isFile()) return false;
  if (SOURCE_SUFFIXES.has(extname(name))) return true;
  return readFileSync(path).subarray(0, 2).toString("latin1") === "#!";
}

function commentTexts(name: string): string[] {
  let lines = readFileSync(join(ROOT, name), "utf8").split("\n");
  if (lines[0]?.startsWith("#!")) lines = lines.slice(1);
  const texts: string[] = [];
  for (const line of lines.slice(0, HEADER_LINES)) {
    const leader = COMMENT_LEADERS.find((l) => line.startsWith(l));
    if (leader !== undefined) texts.push(line.slice(leader.length).trim());
  }
  return texts;
}

function hasHeader(name: string): boolean {
  const texts = commentTexts(name);
  return texts.includes(SPDX) && texts.includes(COPYRIGHT);
}

const sources = (): string[] => tracked().filter(isSource);

test("LICENSE is the Apache License 2.0 text", () => {
  const digest = createHash("sha256").update(readFileSync(join(ROOT, "LICENSE"))).digest("hex");
  assert.equal(digest, APACHE_2_0_SHA256);
});

test("NOTICE names the copyright holder", () => {
  assert.ok(readFileSync(join(ROOT, "NOTICE"), "utf8").split("\n").includes(COPYRIGHT));
});

test("package.json and package-lock.json declare Apache-2.0", () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.license, "Apache-2.0");
  const lock = JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8"));
  assert.equal(lock.packages[""].license, "Apache-2.0");
});

test("every source file carries the licence header", () => {
  const missing = sources().filter((name) => !(name in EXEMPT) && !hasHeader(name));
  assert.deepEqual(missing, []);
});

test("the exempt list is exact", () => {
  const all = new Set(sources());
  assert.deepEqual(Object.keys(EXEMPT).filter((name) => !all.has(name)), [], "exempt entries that are not tracked source files");
  assert.deepEqual(Object.keys(EXEMPT).filter((name) => all.has(name) && hasHeader(name)), [], "exempt entries that carry the header");
});
