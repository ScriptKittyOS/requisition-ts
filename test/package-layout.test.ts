// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The package as npm installs it: a folder under node_modules holding package.json and what its "files" ship, with
// its dependencies beside it. Node refuses to strip types from a .ts file under node_modules, so what the package
// exports must be JavaScript. When tsconfig.build.json exists, it is compiled into the installed folder (as
// `npm run build` compiles it into dist/ before `npm pack`); otherwise src/ is copied, which is what the package
// shipped before it had a build.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { ROOT } from "./support/vectors.ts";

const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));

function installed(): { site: string; dir: string } {
  const site = mkdtempSync(join(tmpdir(), "rts-pkg-"));
  const dir = join(site, "node_modules", pkg.name);
  mkdirSync(dir, { recursive: true });
  cpSync(join(ROOT, "package.json"), join(dir, "package.json"));
  if (existsSync(join(ROOT, "tsconfig.build.json"))) {
    const tsc = join(ROOT, "node_modules", "typescript", "bin", "tsc");
    const built = spawnSync(process.execPath, [tsc, "-p", join(ROOT, "tsconfig.build.json"), "--outDir", join(dir, "dist")],
      { encoding: "utf8" });
    assert.equal(built.status, 0, built.stdout + built.stderr);
  } else {
    cpSync(join(ROOT, "src"), join(dir, "src"), { recursive: true });
  }
  symlinkSync(join(ROOT, "node_modules", "@noble"), join(site, "node_modules", "@noble"), "dir");
  return { site, dir };
}

test("the installed package imports from node_modules and exports what src/index.ts exports", async () => {
  const { site } = installed();
  try {
    const run = spawnSync(process.execPath, ["--input-type=module", "-e",
      `import * as m from ${JSON.stringify(pkg.name)}; console.log(Object.keys(m).sort().join(","));`],
      { cwd: site, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    const source = await import(pathToFileURL(join(ROOT, "src", "index.ts")).href);
    assert.equal(run.stdout.trim(), Object.keys(source).sort().join(","));
  } finally {
    rmSync(site, { recursive: true, force: true });
  }
});

test("the installed package's bin is the MCP proxy, and it runs (a missing configuration exits 78)", () => {
  assert.deepEqual(Object.keys(pkg.bin ?? {}), ["requisition-mcp-proxy"]);
  const { site, dir } = installed();
  try {
    const bin = join(dir, pkg.bin["requisition-mcp-proxy"]);
    assert.ok(readFileSync(bin, "utf8").startsWith("#!/usr/bin/env node\n"), "the bin starts with a node #! line");
    const run = spawnSync(process.execPath, [bin], { cwd: site, encoding: "utf8" });
    assert.equal(run.status, 78, run.stderr);
    assert.match(run.stderr, /usage: --config FILE/);
  } finally {
    rmSync(site, { recursive: true, force: true });
  }
});

test("the package ships the build, the licence files and nothing of the tests", () => {
  assert.deepEqual(pkg.files, ["dist/src/", "dist/bin/", "NOTICE", "README.md", "CHANGELOG.md"]);
  assert.equal(pkg.private, undefined);
  assert.deepEqual(pkg.exports, { ".": { types: "./dist/src/index.d.ts", default: "./dist/src/index.js" } });
});

test("the package carries its page: a README that names the install command and the public entry points", () => {
  const path = join(ROOT, "README.md");
  assert.ok(existsSync(path), "README.md is missing: the registry page would be empty");
  const text = readFileSync(path, "utf8");
  assert.ok(text.startsWith(`# ${pkg.name}\n`), "the page starts with the package's name");
  assert.ok(text.includes(`npm install --save-exact ${pkg.name}@${pkg.version}`), "the page names the exact install command of this version");
  for (const name of ["verifyRecord", "requisition-mcp-proxy", "float_refused", "Apache License 2.0"]) {
    assert.ok(text.includes(name), `the page does not name ${name}`);
  }
});

test("the package names its author, its repository, its home page and its issue tracker", () => {
  const repo = "https://github.com/ScriptKittyOS/" + pkg.name;
  assert.deepEqual(pkg.author, { name: "Sudo Apt Holdings LLC (Script Kitty OS & Labs)" });
  assert.deepEqual(pkg.repository, { type: "git", url: `git+${repo}.git` });
  assert.equal(pkg.homepage, `${repo}#readme`);
  assert.deepEqual(pkg.bugs, { url: `${repo}/issues` });
});
