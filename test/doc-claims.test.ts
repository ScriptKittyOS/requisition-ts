// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The documents of this repository agree with the files that decide what they state. Node standard library only;
// reads files, writes nothing. Each failure names the document and line. The rules are over text, not a reading of
// meaning:
//
// R1  Keys. Every OpenPGP fingerprint (40 hexadecimal digits, joined or in the spaced form) and every SHA-256 or
//     8-digit prefix (in backticks) of a key in RELEASE-KEYS.json, in either of its two forms (the SHA-256 of the raw
//     public key, which must equal the file's key_sha256, and the SHA-256 of its DER SubjectPublicKeyInfo; upper or
//     lower case) that a top-level document names is a key listed in
//     RELEASE-SIGNERS or RELEASE-KEYS.json, or is in HISTORY_KEYS below. The unit that names a key is one paragraph,
//     one list item, one table row or one code block. For a key listed as retired or standby the unit must contain
//     that word; for a key listed as release, the sentence that names it must not call it retired; a status quoted
//     in backticks after the word "status" must equal the status the file gives every key named in the same
//     sentence (or, when that sentence names none, the sentence before it).
// R2  The statuses present in RELEASE-KEYS.json, and in RELEASE-SIGNERS, are each named in the row or sentence of
//     SECURITY.md that describes that file.
// R3  The release file names the documents give (the table "What the release holds", and every file name in the
//     documents that carries a version) are the names the release workflow attaches, derived from .github/workflows/
//     release.yml and the scripts it calls; each attached name is in the table.
// R4  The version of the package (package.json) is the version of every use of the current release in README.md,
//     SECURITY.md and RELEASING.md (file names, tags, install lines, "The examples are for"), of the newest heading
//     of CHANGELOG.md, and VERSIONS lists the versions published before this release, newest first, each version
//     older than the package that CHANGELOG.md headed. In a table row or sentence that holds a registry address with
//     a version (pypi.org, npmjs.com, hex.pm), every other version printed there equals the address's. Known limit:
//     whether a version is already published cannot be known offline, so the VERSIONS rows are checked for form,
//     order and completeness against CHANGELOG.md only.
// R5  Each SHA-256 that SECURITY.md gives for a file of the checker (step 0) is the SHA-256 of that file here.
// R6  Every relative link and anchor of the top-level documents resolves.
// R7  Every SHA-256 (64 hexadecimal digits) a prose document prints in the same paragraph, list item or table row as the
//     path of a file of this tree is the SHA-256 of one of those files. A digest beside no path of this tree is not
//     judged; it is named in the test's output.
// R8  No document holds a placeholder of the form @@DIGEST:name@@ (a release must not carry one).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { ROOT } from "./support/vectors.ts";

// the names this repository's own files and packages carry in a release file name, an install line or a registry address
const OWN_NAMES = ["requisition-ts"];
// the address of this repository on GitHub (the part after github.com/)
const OWN_SLUG = "ScriptKittyOS/requisition-ts";
// documents read for the uses of the current version
const VERSION_DOCS = ["README.md", "SECURITY.md", "RELEASING.md"];
// files of other packages that the documents give names or digests for; none are files of this repository's release
const COMPANION_FILES = new Set<string>();
// Keys that the files do not list because they never signed a release of this package family; each with its reason.
const HISTORY_KEYS: Record<string, string> = {
  "24FE4F05E3E8EC261462A0C782A67035D6287F15": "the personal key that signed the commits and tags up to release 0.2.0",
};
// DER SubjectPublicKeyInfo prefix of an ML-DSA-87 public key (the constant of .github/release/wrap_release_signature.py)
const SPKI_PREFIX = Buffer.from("30820a32300b060960864801650304031303820a2100", "hex");
const SKIP_FOLDERS = new Set([".git", "node_modules", ".venv", "__pycache__", "_build", "deps", "dist"]);
const STATUS_WORDS = ["release", "retired", "standby", "test"] as const;
const HEX40 = /(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])/g;
const HEX40_SPACED = /(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{4} ){9}[0-9A-Fa-f]{4}(?![0-9A-Fa-f])/g;
const HEX64 = /(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])/g;
const HEX8_QUOTED = /`([0-9A-Fa-f]{8})`/g;
const SEMVER = String.raw`\d+\.\d+\.\d+`;
const ASSET_EXT = String.raw`(?:tar\.gz|tar|whl|tgz|cdx\.json)`;

class Failures {
  items: string[] = [];
  add(path: string, line: number, message: string): void {
    const item = `${path}:${line}: ${message}`;
    if (!this.items.includes(item)) this.items.push(item);
  }
}

function read(root: string, rel: string): string {
  return readFileSync(join(root, rel), "utf8");
}

function isFile(path: string): boolean {
  return existsSync(path) && statSync(path).isFile();
}

function topLevelDocs(root: string): string[] {
  return readdirSync(root).filter((name) => name.endsWith(".md") && isFile(join(root, name))).sort();
}

function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function matches(rx: RegExp, text: string): RegExpMatchArray[] {
  return [...text.matchAll(new RegExp(rx.source, rx.flags.includes("g") ? rx.flags : rx.flags + "g"))];
}

// ---------------------------------------------------------------------------------------------------------------
// text units: a paragraph, a list item, a table row, or a fenced code block, each with its first line number

type Unit = { line: number; text: string };

function units(text: string, codeLines = false): Unit[] {
  const lines = text.split("\n");
  const out: Unit[] = [];
  const itemStart = /^\s*(?:[-*+]|\d+[.)])\s/;
  const joined = (from: number, to: number): string =>
    lines.slice(from, to).map((x) => x.trim()).join(" ");
  const continues = (j: number): boolean => {
    const line = lines[j] ?? "";
    return line.trim() !== "" && !itemStart.test(line) && !line.trimStart().startsWith("```")
      && !line.trimStart().startsWith("|");
  };
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] ?? "";
    if (line.trimStart().startsWith("```")) {
      let j = i + 1;
      while (j < lines.length && !(lines[j] ?? "").trimStart().startsWith("```")) j++;
      if (codeLines) {
        for (let n = i + 1; n < j; n++) if ((lines[n] ?? "").trim() !== "") out.push({ line: n + 1, text: (lines[n] ?? "").trim() });
      } else {
        out.push({ line: i + 1, text: joined(i, j + 1) });
      }
      i = j + 1;
    } else if (line.trim() === "") {
      i++;
    } else if (line.trimStart().startsWith("|")) {
      out.push({ line: i + 1, text: line.trim() });
      i++;
    } else {
      let j = i + 1;
      while (j < lines.length && continues(j)) j++;
      out.push({ line: i + 1, text: joined(i, j) });
      i = j;
    }
  }
  return out;
}

function sentences(unitText: string): string[] {
  return unitText.split(/(?<=[.!?])\s+(?=[A-Z`(])/).filter((s) => s !== "");
}

function collapse(text: string): string {
  return text.replace(/ {2,}/g, " ");
}

type KeyRef = { start: number; end: number; kind: "fpr" | "sha"; id: string };
type KeyTables = { fprs: Map<string, string>; shas: Map<string, string> };

function keyRefs(raw: string, keys: KeyTables): KeyRef[] {
  const text = collapse(raw);
  const found: KeyRef[] = [];
  for (const rx of [HEX40_SPACED, HEX40]) {
    for (const m of matches(rx, text)) {
      found.push({ start: m.index ?? 0, end: (m.index ?? 0) + m[0].length, kind: "fpr", id: m[0].replaceAll(" ", "").toUpperCase() });
    }
  }
  for (const m of matches(HEX64, text)) {
    if (keys.shas.has(m[0].toLowerCase())) found.push({ start: m.index ?? 0, end: (m.index ?? 0) + m[0].length, kind: "sha", id: m[0].toLowerCase() });
  }
  for (const m of matches(HEX8_QUOTED, text)) {
    const prefix = (m[1] ?? "").toLowerCase();
    const owners = [...keys.shas.keys()].filter((k) => k.startsWith(prefix));
    if (owners.length === 1) found.push({ start: m.index ?? 0, end: (m.index ?? 0) + m[0].length, kind: "sha", id: owners[0] ?? "" });
  }
  return found;
}

function statusOf(ref: KeyRef, keys: KeyTables): string | undefined {
  return ref.kind === "fpr" ? keys.fprs.get(ref.id) : keys.shas.get(ref.id);
}

// ---------------------------------------------------------------------------------------------------------------

function loadKeys(root: string, fail: Failures): KeyTables {
  const fprs = new Map<string, string>();
  const shas = new Map<string, string>();
  read(root, "RELEASE-SIGNERS").split("\n").forEach((line, index) => {
    if (!line.startsWith("openpgp ")) return;
    const parts = line.split(/\s+/);
    if (parts.length < 3 || !/^[0-9A-F]{40}$/.test(parts[1] ?? "")) {
      fail.add("RELEASE-SIGNERS", index + 1, "a line that is not 'openpgp <fingerprint> <status> <label>'");
      return;
    }
    fprs.set(parts[1] ?? "", parts[2] ?? "");
  });
  const data = JSON.parse(read(root, "RELEASE-KEYS.json")) as { keys: { key_sha256: string; status: string; public_key: string }[] };
  for (const entry of data.keys) {
    const raw = Buffer.from(entry.public_key, "base64");
    if (createHash("sha256").update(raw).digest("hex") !== entry.key_sha256) {
      fail.add("RELEASE-KEYS.json", 1, `the key_sha256 ${entry.key_sha256} is not the SHA-256 of the public_key it sits beside`);
    }
    // both forms of a key's SHA-256 are references to the key: the raw public key and its DER SubjectPublicKeyInfo
    shas.set(entry.key_sha256, entry.status);
    shas.set(createHash("sha256").update(SPKI_PREFIX).update(raw).digest("hex"), entry.status);
  }
  return { fprs, shas };
}

const wordRx = (status: string): RegExp => new RegExp(`\\b${status}\\b`, "i");

function checkKeys(root: string, docs: string[], keys: KeyTables, fail: Failures): void {
  for (const doc of docs) {
    if (doc === "VERSIONS") continue;
    for (const unit of units(read(root, doc))) {
      const refs = keyRefs(unit.text, keys);
      if (refs.length === 0) continue;
      for (const ref of refs) {
        const status = statusOf(ref, keys);
        if (ref.kind === "fpr" && status === undefined) {
          if (!(ref.id in HISTORY_KEYS)) {
            fail.add(doc, unit.line, `names the key ${ref.id}, which RELEASE-SIGNERS does not list and the test's history table does not hold`);
          }
          continue;
        }
        if ((status === "retired" || status === "standby" || status === "test") && !wordRx(status).test(unit.text)) {
          fail.add(doc, unit.line, `names the key ${ref.id.slice(0, 12)}, which the file lists as ${status}, in a text that does not say '${status}'`);
        }
      }
      if (unit.text.startsWith("```")) continue;
      // sentences: what a sentence says of the keys it names
      const sents = sentences(unit.text);
      const sentKeys = sents.map((s) => keyRefs(s, keys));
      sents.forEach((sentence, idx) => {
        const flat = collapse(sentence);
        const here = sentKeys[idx] ?? [];
        for (const ref of here) {
          if (statusOf(ref, keys) !== "release") continue;
          // "retired" just before the key ("the retired key `...`") or just after it ("`...` is retired", with no
          // other noun "key" between them)
          const before = flat.slice(Math.max(0, ref.start - 30), ref.start);
          const later = here.filter((o) => o.start > ref.start).map((o) => o.start);
          const tail = flat.slice(ref.end, later.length > 0 ? Math.min(...later) : flat.length).slice(0, 45);
          const called = wordRx("retired").test(before)
            || (wordRx("retired").test(tail) && !/\bkeys?\b/.test(tail.split("retired")[0] ?? ""));
          if (called) {
            fail.add(doc, unit.line, `the sentence calls the release key ${ref.id.slice(0, 12)} retired: ${sentence.slice(0, 110)}`);
          }
        }
        for (const quote of matches(/status\s+`(release|retired|standby|test)`/g, flat)) {
          const scope = here.length > 0 ? here : idx > 0 ? sentKeys[idx - 1] ?? [] : [];
          const own = here.length > 0;
          for (const ref of scope) {
            const status = statusOf(ref, keys);
            // the quote belongs to the key when no other key is named between them ("the retired key with the
            // status `retired`" names another one)
            const between = own ? flat.slice(ref.end, quote.index ?? 0) : "";
            if (/\bkeys?\b/.test(between.replace(/`[^`]*`/g, ""))) continue;
            if (status !== undefined && status !== quote[1]) {
              fail.add(doc, unit.line, `quotes the status \`${quote[1]}\` for the key ${ref.id.slice(0, 12)}, which the file lists as ${status}`);
            }
          }
        }
      });
    }
  }
}

function checkKeyFileRows(root: string, keys: KeyTables, fail: Failures): void {
  let rowKeys: [number, string] | undefined;
  let rowSigners: [number, string] | undefined;
  for (const unit of units(read(root, "SECURITY.md"))) {
    if (unit.text.startsWith("| `RELEASE-KEYS.json`")) rowKeys = [unit.line, unit.text];
    const marker = "`RELEASE-SIGNERS` lists the OpenPGP keys";
    if (unit.text.includes(marker)) {
      rowSigners = [unit.line, sentences(unit.text).find((s) => s.includes(marker)) ?? unit.text];
    }
  }
  const cases: [string, [number, string] | undefined, Set<string>][] = [
    ["RELEASE-KEYS.json", rowKeys, new Set(keys.shas.values())],
    ["RELEASE-SIGNERS", rowSigners, new Set(keys.fprs.values())],
  ];
  for (const [label, found, statuses] of cases) {
    if (found === undefined) {
      fail.add("SECURITY.md", 1, `no row or sentence that describes ${label} was found`);
      continue;
    }
    for (const status of [...statuses].sort()) {
      if (!wordRx(status).test(found[1])) {
        fail.add("SECURITY.md", found[0], `describes ${label} without naming its status '${status}' (the file lists ${[...statuses].sort().join(", ")})`);
      }
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// R3: the release files

const PLACEHOLDER = String.raw`(?:\$\{?(?:VERSION|version)\}?|\{(?:args\.)?version\})`;

function assetTemplates(root: string): Set<string> {
  const lines = read(root, ".github/workflows/release.yml").split("\n");
  const start = lines.findIndex((l) => l.includes('assets="$RUNNER_TEMP/assets"'));
  const end = lines.findIndex((l, i) => i > start && l.includes("gh release create"));
  if (start < 0 || end < 0) throw new Error("the release step that fills the assets folder was not found in release.yml");
  const step = lines.slice(start, end + 1).join("\n").replace(/\\\n\s*/g, " ");
  const fixed = new Set<string>();
  const folders = new Set<string>();
  for (const m of step.matchAll(/\b(?:cp|mv)\s+[^\n;&|()]+/g)) {
    const tokens = m[0].split(/\s+/).slice(1).filter((t) => !t.startsWith("-")).map((t) => t.replace(/^"+|"+$/g, ""));
    const last = tokens[tokens.length - 1] ?? "";
    if (!last.includes("$assets")) continue;
    const target = last.replace("${assets}", "$assets");
    const named = target.includes("$assets/") ? target.split("$assets/")[1] ?? "" : "";
    for (const source of tokens.slice(0, -1)) {
      const base = basename(source);
      if (base === "*") folders.add(basename(dirname(source)));
      else fixed.add(named !== "" ? named : base);
    }
  }
  const names = new Set([...fixed].map((n) => n.replaceAll("$TAG", "v{V}")));
  // names the build steps and scripts write into those folders: file name templates that carry the version
  const scripts = [".github/workflows/release.yml"].concat(
    readdirSync(join(root, ".github/release")).sort()
      .filter((n) => /\.(sh|py|mjs)$/.test(n) && !/^(test-|check_workflow|verify)/.test(n))
      .map((n) => ".github/release/" + n));
  const toV = (text: string): string => text.replace(new RegExp(PLACEHOLDER, "g"), "{V}");
  const nameRx = new RegExp(`(?<![\\w.$-])([A-Za-z][\\w.-]*${PLACEHOLDER}[\\w.-]*\\.${ASSET_EXT})\\b`, "g");
  let packs = false;
  for (const rel of scripts) {
    const source = read(root, rel);
    for (const m of source.matchAll(nameRx)) names.add(toV(m[1] ?? ""));
    // a name built in a variable and used with its extension: name="x-$version", "$name.tar.gz"
    for (const m of source.matchAll(new RegExp(`^\\s*(\\w+)="?([^\\s"]*${PLACEHOLDER}[^\\s"]*)"?\\s*$`, "gm"))) {
      for (const use of source.matchAll(new RegExp(`[{$]\\{?${m[1]}\\}?(\\.${ASSET_EXT})\\b`, "g"))) {
        names.add(toV(m[2] ?? "") + (use[1] ?? ""));
      }
    }
    if (/\bnpm pack\b/.test(source) && rel.startsWith(".github/release/")) packs = true;
  }
  // only the files this repository's own packages carry the names of (not a tool the build downloads)
  for (const name of [...names]) {
    if (name.includes("{V}") && !OWN_NAMES.some((o) => name.startsWith(o + "-")) && !name.startsWith("v{V}")) names.delete(name);
  }
  if (packs) {
    // npm pack writes <name>-<version>.tgz, the name of package.json (a scope becomes a prefix without "@" and "/")
    const pkg = JSON.parse(read(root, "package.json")) as { name: string };
    names.add(`${pkg.name.replace(/^@/, "").replace("/", "-")}-{V}.tgz`);
  }
  if (![...folders].some((f) => f === "dist" || f === "archive" || f === "sbom")) {
    throw new Error("the release step attaches none of the build folders");
  }
  return names;
}

function normName(name: string): string {
  return name.replaceAll("<version>", "{V}").replaceAll("<VERSION>", "{V}")
    .replace(new RegExp(`(?<![\\d.])${SEMVER}(?![\\d])`, "g"), "{V}");
}

type DocName = { name: string; doc: string; line: number };

function docNames(root: string): { table: Map<string, number>; other: DocName[] } {
  const table = new Map<string, number>();
  const other: DocName[] = [];
  let inTable = false;
  read(root, "SECURITY.md").split("\n").forEach((line, index) => {
    if (line.startsWith("What the release holds")) { inTable = true; return; }
    if (inTable && line.startsWith("|")) {
      const first = line.split("|")[1] ?? "";
      for (const m of first.matchAll(/`([^`]+)`/g)) {
        if (m[1] !== "File") table.set(normName(m[1] ?? ""), index + 1);
      }
    } else if (inTable && table.size > 0 && !line.startsWith("|")) {
      inTable = false;
    }
  });
  const versionName = new RegExp(
    `(?<![\\w.<>{}$/-])([A-Za-z0-9_][\\w.-]*(?:<version>|${SEMVER})[\\w.<>-]*\\.${ASSET_EXT}|v(?:<version>|${SEMVER})\\.provenance\\.sigstore\\.json)(?![\\w])`, "g");
  for (const doc of ["README.md", "SECURITY.md", "RELEASING.md"]) {
    read(root, doc).split("\n").forEach((line, index) => {
      for (const m of line.matchAll(versionName)) other.push({ name: normName(m[1] ?? ""), doc, line: index + 1 });
    });
  }
  // the install text of README.md: release files by their suffix (a detached signature, a bundle) too
  let section = false;
  read(root, "README.md").split("\n").forEach((line, index) => {
    if (line.startsWith("## ")) section = line.startsWith("## Install");
    if (!section) return;
    for (const m of line.matchAll(/`?([A-Za-z0-9_][\w.-]*\.(?:asc|sigstore\.json|mldsa87\.json|cdx\.json|sha256))`?/g)) {
      other.push({ name: normName(m[1] ?? ""), doc: "README.md", line: index + 1 });
    }
  });
  return { table, other };
}

function checkAssets(root: string, fail: Failures): void {
  const attached = assetTemplates(root);
  const { table, other } = docNames(root);
  const atRoot = new Set(readdirSync(root));
  for (const [name, line] of [...table.entries()].sort((a, b) => a[1] - b[1])) {
    if (!attached.has(name)) fail.add("SECURITY.md", line, `the table lists ${name}, which the release workflow does not attach`);
  }
  for (const name of [...attached].sort()) {
    if (!table.has(name)) fail.add("SECURITY.md", 1, `the release workflow attaches ${name}, which the table 'What the release holds' does not list`);
  }
  for (const { name, doc, line } of other) {
    if (attached.has(name) || COMPANION_FILES.has(name) || atRoot.has(name)) continue;
    fail.add(doc, line, `names the release file ${name}, which the release workflow does not attach`);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// R4: versions

const semverKey = (v: string): number[] => v.split(".").map((x) => Number(x));

function semverLess(a: string, b: string): boolean {
  const x = semverKey(a);
  const y = semverKey(b);
  for (let i = 0; i < 3; i++) {
    if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) < (y[i] ?? 0);
  }
  return false;
}

const REGISTRY_ADDRESS = new RegExp(String.raw`(?:pypi\.org/project|npmjs\.com/package|hex\.pm/packages)/(@?[\w.-]+(?:/[\w.-]+)?)/(?:v/)?(${SEMVER})\b`, "g");

// In a table row or sentence that holds a registry address with a version, every other version printed in that row
// or sentence equals the address's version.
function checkRegistryVersions(root: string, docs: string[], fail: Failures): void {
  for (const doc of docs) {
    for (const unit of units(read(root, doc))) {
      const scopes = unit.text.startsWith("|") ? [unit.text] : sentences(unit.text);
      for (const scope of scopes) {
        const addresses = matches(REGISTRY_ADDRESS, scope);
        if (addresses.length === 0) continue;
        const wanted = new Set(addresses.map((m) => m[2] ?? ""));
        for (const m of scope.matchAll(new RegExp(String.raw`(?<![\w.-])v?(${SEMVER})(?![\w.-]*\w)`, "g"))) {
          if (!wanted.has(m[1] ?? "")) {
            fail.add(doc, unit.line, `prints the version ${m[1]} beside a registry address for ${[...wanted].sort().join(", ")}: ${scope.trim().slice(0, 90)}`);
          }
        }
        if (wanted.size > 1) fail.add(doc, unit.line, `holds registry addresses for different versions: ${[...wanted].sort().join(", ")}`);
      }
    }
  }
}

function checkVersions(root: string, version: string, fail: Failures): void {
  const names = OWN_NAMES.map(escapeRegex).join("|");
  const slug = escapeRegex(OWN_SLUG);
  const patterns: [RegExp, string][] = [
    [new RegExp(`(?<![\\w.-])(?:${names})-(${SEMVER})(?:-[\\w.]+)?\\.${ASSET_EXT}\\b`, "g"), "file name"],
    [new RegExp(`(?<![\\w.-])(?:${names})(?:==|@|/|/v/)(${SEMVER})\\b`, "g"), "install line or registry address"],
    [new RegExp(`(?:hex\\.info|hex\\.package fetch) (?:${names}) (${SEMVER})\\b`, "g"), "registry command"],
    [new RegExp(`${slug}/(?:releases/tag|tree|releases/download)/v(${SEMVER})\\b`, "g"), "release address"],
    [new RegExp(`[Tt]he examples are for (${SEMVER})\\b`, "g"), "'the examples are for'"],
    [new RegExp(`\\bv(${SEMVER})\\.provenance\\.sigstore\\.json`, "g"), "attestation file name"],
    [new RegExp(`(?<![\\w.-])v(${SEMVER}) ${SEMVER}\\b`, "g"), "tag and version"],
    [new RegExp(`(?<![\\w.-])v${SEMVER} (${SEMVER})\\b`, "g"), "tag and version"],
  ];
  for (const doc of VERSION_DOCS) {
    read(root, doc).split("\n").forEach((line, index) => {
      const found: [string, string][] = [];
      for (const [rx, what] of patterns) for (const m of line.matchAll(rx)) found.push([m[1] ?? "", what]);
      if (doc === "SECURITY.md") {
        for (const m of line.matchAll(new RegExp(`(?<![\\w.-])v(${SEMVER})\\b`, "g"))) found.push([m[1] ?? "", "tag"]);
      }
      for (const [value, what] of found) {
        if (value !== version) fail.add(doc, index + 1, `${what} names ${value}, the package's own version is ${version}`);
      }
    });
  }
  checkRegistryVersions(root, VERSION_DOCS, fail);
  // CHANGELOG
  const headings: [number, string][] = [];
  read(root, "CHANGELOG.md").split("\n").forEach((line, index) => {
    const m = new RegExp(`^## v?(${SEMVER})\\b`).exec(line);
    if (m) headings.push([index + 1, m[1] ?? ""]);
  });
  const newest = headings[0];
  if (newest === undefined) fail.add("CHANGELOG.md", 1, "no release heading");
  else if (newest[1] !== version) fail.add("CHANGELOG.md", newest[0], `the newest heading is ${newest[1]}, the package's own version is ${version}`);
  // VERSIONS
  const header: [number, string][] = [];
  const rows: [number, string][] = [];
  read(root, "VERSIONS").split("\n").forEach((line, index) => {
    if (line.startsWith("#")) header.push([index + 1, line]);
    else if (line.trim() !== "") {
      const m = /^(\d+\.\d+\.\d+(?:-\w+)?)\s*\|/.exec(line);
      if (m) rows.push([index + 1, m[1] ?? ""]);
    }
  });
  const headText = header.map(([, l]) => l).join(" ");
  const headLine = header[0]?.[0] ?? 1;
  if (!/published before the release that carries this file/.test(headText)) {
    fail.add("VERSIONS", headLine, "the header does not say that the rows are the versions published before the release that carries the file");
  }
  const numeric = rows.filter(([, v]) => new RegExp(`^${SEMVER}$`).test(v));
  const top = numeric[0];
  if (top !== undefined && !semverLess(top[1], version)) {
    fail.add("VERSIONS", top[0], `the top row ${top[1]} is not older than the package's own version ${version}`);
  }
  numeric.slice(1).forEach(([line, v2], i) => {
    const v1 = numeric[i]?.[1] ?? "";
    if (semverLess(v1, v2)) fail.add("VERSIONS", line, `row ${v2} comes after ${v1}: rows run newest first`);
  });
  const listed = new Set(numeric.map(([, v]) => v));
  for (const [line, heading] of headings) {
    if (heading !== version && semverLess(heading, version) && !listed.has(heading)) {
      fail.add("CHANGELOG.md", line, `the release ${heading} has a heading and no row in VERSIONS`);
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// R5: digests

function walk(root: string, folder: string, out: string[]): void {
  for (const entry of readdirSync(join(root, folder), { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_FOLDERS.has(entry.name)) walk(root, join(folder, entry.name), out);
    } else {
      out.push(join(folder, entry.name));
    }
  }
}

function checkDigests(root: string, fail: Failures, notes: string[]): void {
  const tracked: string[] = [];
  walk(root, "", tracked);
  const byBase = new Map<string, string[]>();
  for (const rel of tracked) byBase.set(basename(rel), [...(byBase.get(basename(rel)) ?? []), rel]);
  read(root, "SECURITY.md").split("\n").forEach((line, index) => {
    const m = /^echo "([0-9A-Fa-f]{64}) {2}<kit>\/([^"]+)"/.exec(line);
    if (!m) return;
    const digest = (m[1] ?? "").toLowerCase();
    const path = m[2] ?? "";
    const candidates = isFile(join(root, path)) ? [path] : byBase.get(basename(path)) ?? [];
    if (candidates.length === 0) {
      notes.push(`not checked: SECURITY.md:${index + 1} gives the SHA-256 of ${path}, a file this tree does not hold`);
      return;
    }
    const actual = candidates.map((c) => createHash("sha256").update(readFileSync(join(root, c))).digest("hex")).sort();
    if (!actual.includes(digest)) {
      fail.add("SECURITY.md", index + 1, `gives ${digest} for ${path}; the file here has ${actual[0]}`);
    }
  });
}

// ---------------------------------------------------------------------------------------------------------------
// R6: links

function slugOf(heading: string): string {
  return heading.trim().toLowerCase().replaceAll("`", "")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/[^\p{L}\p{N}_\- ]/gu, "").replaceAll(" ", "-");
}

function anchorsOf(text: string): Set<string> {
  const seen = new Map<string, number>();
  const out = new Set<string>();
  let infence = false;
  for (const line of text.split("\n")) {
    if (line.trimStart().startsWith("```")) infence = !infence;
    const m = infence ? null : /^#{1,6}\s+(.*?)\s*#*\s*$/.exec(line);
    if (m) {
      const base = slugOf(m[1] ?? "");
      const count = seen.get(base) ?? 0;
      out.add(count === 0 ? base : `${base}-${count}`);
      seen.set(base, count + 1);
    }
  }
  return out;
}

function checkLinks(root: string, docs: string[], fail: Failures): void {
  const cache = new Map<string, Set<string>>();
  for (const doc of docs) {
    let infence = false;
    read(root, doc).split("\n").forEach((line, index) => {
      if (line.trimStart().startsWith("```")) infence = !infence;
      if (infence) return;
      for (const m of line.replace(/`[^`]*`/g, "").matchAll(/\]\(([^)\s]+)\)/g)) {
        const target = m[1] ?? "";
        if (/^[a-z][a-z0-9+.-]*:/.test(target)) continue;
        const hash = target.indexOf("#");
        const path = hash < 0 ? target : target.slice(0, hash);
        const anchor = hash < 0 ? "" : target.slice(hash + 1);
        const full = path !== "" ? join(root, dirname(doc), path) : join(root, doc);
        if (path !== "" && !existsSync(full)) {
          fail.add(doc, index + 1, `the link ${target} points at a file that does not exist`);
          continue;
        }
        if (anchor !== "" && (path === "" || path.endsWith(".md"))) {
          if (!cache.has(full)) cache.set(full, anchorsOf(readFileSync(full, "utf8")));
          if (!cache.get(full)?.has(anchor)) fail.add(doc, index + 1, `the link ${target} points at a heading that does not exist`);
        }
      }
    });
  }
}

// ---------------------------------------------------------------------------------------------------------------
// R7: SHA-256 values printed beside the path of a file of this tree

function proseDocs(root: string): string[] {
  const all: string[] = [];
  walk(root, "", all);
  return all.filter((p) => p.endsWith(".md")).sort();
}

function checkPrintedDigests(root: string, keys: KeyTables, fail: Failures, notes: string[]): void {
  const cache = new Map<string, string>();
  const digestOf = (rel: string): string => {
    if (!cache.has(rel)) cache.set(rel, createHash("sha256").update(readFileSync(join(root, rel))).digest("hex"));
    return cache.get(rel) ?? "";
  };
  for (const doc of proseDocs(root)) {
    const raw = read(root, doc).split("\n");
    for (const unit of units(raw.join("\n"), true)) {
      const digests = [...new Set(matches(HEX64, unit.text).map((m) => m[0].toLowerCase()).filter((d) => !keys.shas.has(d)))];
      if (digests.length === 0) continue;
      const tokens = (unit.text.match(/[\w./+-]+/g) ?? []).map((t) => t.replace(/^[.,;:]+|[.,;:]+$/g, "").replace(/^\/+/, ""));
      const named = tokens.filter((t) => t.endsWith("/") && existsSync(join(root, t)) && statSync(join(root, t)).isDirectory());
      const paths: string[] = [];
      for (const token of tokens) {
        if (!token.includes("/") && !token.includes(".")) continue;
        const tries = [token, join(dirname(doc), token), ...named.map((f) => join(f, token))];
        const hit = tries.find((t) => isFile(join(root, t)));
        if (hit !== undefined && !paths.includes(hit)) paths.push(hit);
      }
      for (const digest of digests) {
        let at = unit.line;
        for (let n = unit.line; n <= raw.length; n++) {
          if ((raw[n - 1] ?? "").toLowerCase().includes(digest)) { at = n; break; }
        }
        if (paths.length === 0) {
          notes.push(`not judged: ${doc}:${at} prints ${digest} beside no path of this tree`);
          continue;
        }
        const actual = paths.map(digestOf);
        if (!actual.includes(digest)) {
          fail.add(doc, at, `prints ${digest} beside ${paths.slice(0, 3).join(", ")}; the SHA-256 of ${paths[0]} is ${actual[0]}`);
        }
      }
    }
  }
}

function checkPlaceholders(root: string, docs: string[], fail: Failures): void {
  for (const doc of docs) {
    read(root, doc).split("\n").forEach((line, index) => {
      for (const m of line.matchAll(/@@DIGEST:[^@\s]+@@/g)) {
        fail.add(doc, index + 1, `holds the placeholder ${m[0]}: a release must not carry one`);
      }
    });
  }
}

// ---------------------------------------------------------------------------------------------------------------

function packageVersion(root: string): string {
  return (JSON.parse(read(root, "package.json")) as { version: string }).version;
}

function collect(root: string, rule: string, notes: string[] = []): string[] {
  const fail = new Failures();
  const docs = [...topLevelDocs(root), "VERSIONS"];
  const keys = loadKeys(root, fail);
  switch (rule) {
    case "R1": checkKeys(root, docs, keys, fail); break;
    case "R2": checkKeyFileRows(root, keys, fail); break;
    case "R3": checkAssets(root, fail); break;
    case "R4": checkVersions(root, packageVersion(root), fail); break;
    case "R5": checkDigests(root, fail, notes); break;
    case "R6": checkLinks(root, topLevelDocs(root), fail); break;
    case "R7": checkPrintedDigests(root, keys, fail, notes); break;
    case "R8": checkPlaceholders(root, docs, fail); break;
    default: throw new Error(`no rule ${rule}`);
  }
  return fail.items;
}

const TITLES: Record<string, string> = {
  R1: "R1 keys: a key named in a document has the status the files give it",
  R2: "R2 key files: SECURITY.md names every status the key files hold",
  R3: "R3 release files: the documents and the release workflow name the same files",
  R4: "R4 versions: every use of the current release, CHANGELOG.md and VERSIONS agree with package.json",
  R5: "R5 digests: each SHA-256 SECURITY.md gives for a checker file is the file's",
  R6: "R6 links: every relative link and anchor resolves",
  R7: "R7 printed digests: a SHA-256 printed beside the path of a file of this tree is that file's",
  R8: "R8 placeholders: no document holds an @@DIGEST:name@@ token",
};

for (const rule of Object.keys(TITLES)) {
  test(TITLES[rule] ?? rule, (t) => {
    const notes: string[] = [];
    const problems = collect(ROOT, rule, notes);
    for (const note of notes) t.diagnostic(note);
    assert.deepEqual(problems, [], "\n" + problems.join("\n"));
  });
}
