// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// No tracked file names a home directory, one of the project's private working folders, or the project's internal
// workflow (who runs what, review and finding ids, lane and plan names, internal gap and requirement ids). A path that
// exists on one machine passes there and fails, or reads something else, everywhere else; a pointer into a private
// folder or an internal process means nothing to a reader of this repository.
//
// The patterns are requisition-aws's (tests/test_no_machine_paths.py), plus the ones this repository's history
// needs: plan item numbers (a capital R, a digit, a dot and a digit), revision tags (a small r and a digit before a
// colon or a bracket, or after "--- "), review stage tags (S and two digits), severity tags (the word LOW and a digit),
// rulings, and the earlier project name (in either spelling). Every pattern below is split into pieces, so that this file does not match
// itself. The names it refuses that are themselves private are held only as SHA-256 digests, so that this file does not
// spell them. A failure to list the files FAILS; nothing skips.
//
// This repository stands alone: no tracked file names the source tree of the issuing server (its application name, one
// of its Elixir source files, one of its functions written as Module.function/arity, a path under one of its folders, or
// one of its own commands), or a secret-shaped string outside the redactor's test strings. A comment says what the
// server does; a reader of this repository cannot open the server's files. A check of build-machine names runs before
// publication, outside this repository.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { ROOT } from "./support/vectors.ts";

// a home directory in any of its forms: the absolute path; a tilde and a slash where a word starts, with or without a
// user name between them (one letter between them is an Elixir sigil, and is kept); the HOME variable
const HOME_PATH = new RegExp(["/ho" + "me/", "/Us" + "ers/[A-Za-z0-9_.-]+", "(?<![A-Za-z0-9_~])~(?:[A-Za-z0-9_.-]{2,})?" + "/",
  "\\$\\{?HO" + "ME\\b"].join("|"));
// a working folder, dated or not, or the project folder holding them
const PRIVATE_FOLDER = new RegExp(["\\.scra" + "tch-", "proj" + "ect-sanction"].join("|"));
// the workflow wording; an internal lane label is "lane" and a digit, in any case, with or without a space, "_" or "-"
// between them and no letter before it, in prose or inside an identifier (a test option, a field, a file name)
const WORKFLOW = new RegExp([
  "coordi" + "nator", "owner's" + " go", "owner" + "-run", "delta[- ]" + "review", "build" + " review",
  "review" + "-r[0-9]", "fix" + " round", "(?<![A-Za-z])[Ll][Aa]" + "[Nn][Ee][ _-]?[0-9]", "PLAN" + "\\.md",
  "HAND" + "BACK", "OWNER" + "-GOS", "RULES" + "\\.md", "\\bW1" + "-[0-9]", "GAP" + "-[A-Z]+-[0-9]",
  // a reference number of the project: one of its letter prefixes, a hyphen, digits
  "\\bREQ" + "-[0-9]+", "\\bG" + "-[0-9]+", "\\bD" + "-[0-9]+",
  // this repository's additions
  "\\bR[0-9]" + "\\.[0-9]+\\b", "\\br[0-9]" + "(:| \\()", "--- " + "r[0-9]\\b", "\\bS0" + "[0-9]\\b",
  "\\bLO" + "W [0-9]", "\\brul" + "ing\\b", "R-" + "SDK", "(?<![A-Za-z])[Rr][Ss]" + "[Dd][Kk](?![A-Za-z])",
  // how the project speaks of merging a change and of a group of changes
  "\\b[Ll][Aa][Nn]" + "[Dd](?:[Ii][Nn][Gg]|[Ee][Dd])\\b", "\\b[Ss][Ee][Rr]" + "[Ii][Ee][Ss]\\b",
  // the private server tree named as one block (a public text says what the server does, not what it is called inside)
  "[Mm][Oo][Nn][Oo]" + "[Ll][Ii][Tt][Hh]",
  // the project's verifier wording census: tracker ids and finding ids
  "\\b(SC" + "R|RE" + "Q|PLA" + "T)-[0-9]+\\b", "\\b[F" + "C]-[0-9]+\\b",
  // a numbered round of the work, a shape named after the one who reviewed it, a vector by the specification's own number
  "\\b[Rr][Oo]" + "[Uu][Nn][Dd][- ][0-9]+\\b", "[Rr][Ee][Vv][Ii][Ee]" + "[Ww][Ee][Rr]'[Ss]", "\\bV-[0-9]+" + "-[0-9]+\\b",
].join("|"));

// Text this repository does not author, so the workflow census does not read it (each with its reason). Empty: the
// byte copies here (the key-rule vectors among them) carry no workflow wording, and are read like any other file.
const WORKFLOW_EXEMPT: Record<string, string> = {};
// the label Requisition signed into every lab record (its "hands" member) until 2026-11-19; a record copied from it may
// still carry this value. Requisition and the fake now sign the same label without the suffix, which needs no entry here
const SIGNED_LABELS = ["one-person (G" + "-301)"];
// The label is not read only where it is quoted whole, as the signed value is: the label and nothing else between two
// double quotation marks (inside a record's signed bytes each mark has a backslash before it) or two backticks.
// Anywhere else its reference number is reported like any other: in prose, or quoted with other words.
const SIGNED_LABEL_QUOTED = new RegExp(SIGNED_LABELS.map((label) => label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
  .map((label) => `(?<=")${label}(?=\\\\?")|(?<=\`)${label}(?=\`)`).join("|"), "g");
// What the workflow census does not read in a line: the signed label quoted whole (above), and the value of a member
// "signature" or "public_key" (as JSON writes it, or inside signed bytes with each mark escaped) of base64 characters
// alone, 64 or more of them: a signature or a key, random bytes, in which a workflow word occurs by chance. It goes by
// the member that holds random bytes, never by the value's characters alone: a value of the same characters under any
// other member (a path, a label, an id) is read, and so is a value with any other character, or a shorter one.
const RANDOM_MEMBERS = ["signature", "public_key"];
const BASE64_VALUE = `(?<=(?:${RANDOM_MEMBERS.map((name) => `"${name}": ?"|\\\\"${name}\\\\": ?\\\\"`).join("|")}))` +
  '[A-Za-z0-9+/]{64,}={0,2}(?=\\\\?")';
const WORKFLOW_DROP = new RegExp(SIGNED_LABEL_QUOTED.source + "|" + BASE64_VALUE, "g");

// A commit id, in any tracked text file (prose, comments, data) or in a file or folder name. The history of this
// repository and of the repositories it follows is private, so such an id means nothing to a reader. A candidate is 7 to
// 40 hexadecimal characters holding a letter and a digit, not part of a longer word, number or base64 run (a UUID is
// blanked first, and a longer hex run such as a sha256 is never a candidate). It is refused when:
//   - it is NAMED as a commit: right after "commit", "at", "from", "since", "rev", "tree", "version", "tip", "main" or a
//     repository name (requisition, requisition-aws, requisition-ts), with a space, a hyphen, a colon, "(" or "`" between;
//   - or it stands alone (no hyphen joined to it) and is 7 to 12 or 40 characters long, the lengths git prints;
//   - or it stands alone in prose (.md, .txt) at any length from 7 to 40;
//   - or it is a whole piece of a file or folder name.
// Hex data joined by hyphens or of other lengths in code and data (a session id, an RFC 8785 test value, a nonce) is
// not named as a commit and is kept. Also kept: a public upstream commit listed below with its repository; the git tree
// id of requisition-aws's requisition_aws/ folder written where it is named as that tree; a digest named as a sha256;
// the word ed25519, an algorithm's name.
const COMMIT_ID = new RegExp("(?<![0-9A-Za-z_./+])(?=[0-9a-f]*[a-f])(?=[0-9a-f]*[0-9])[0-9a-f]{7," +
  "40}(?![0-9A-Za-z_+/])", "g");
const UUID = /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g;
const NAMED_AS_COMMIT = /\b(?:[Cc]ommits?|[Aa]t|[Ff]rom|[Ss]ince|[Rr]ev|[Tt]ree|[Vv]ersion|[Tt]ip|[Mm]ain|[Rr]equisition(?:-aws|-ts)?)[ \t`(:-]+$/;
const PUBLIC_COMMITS: Record<string, string> = {
  "975de31e": "usnistgov/ACVP-Server, release v1.1.0.43 (test/vectors/mldsa87/PROVENANCE.md)",
  "d17cc89f": "C2SP/wycheproof (test/vectors/mldsa87/PROVENANCE.md)",
  "13247ea5": "Probity agent-evidence-vectors (test/vectors/canonical_v4/PROVENANCE.md)",
  "3d3c42e5": "actions/checkout v7.0.1, the release commit of that tag, pinned by .github/workflows/release.yml",
  "cf430e03": "actions/upload-artifact v7.0.2, the release commit of that tag, pinned by .github/workflows/release.yml",
  "9000827c": "actions/download-artifact v8.0.2, the release commit of that tag, pinned by .github/workflows/release.yml",
  "949feb24": "actions/setup-node v7.1.0, the release commit of that tag, pinned by .github/workflows/release.yml",
  "1e69f48a": "actions/attest v4.2.2, the release commit of that tag, pinned by .github/workflows/release.yml",
  "7245906f": "pypa/gh-action-pypi-publish v1.14.3, the release commit of that tag, an action pin the release workflow check allows (.github/release/check_workflow.py)",
  "ee97df44": "this repository's public tag v0.3.0: the commit it names (VERSIONS)",
  "5604da3e": "this repository's public tag v0.3.0: the tag object (VERSIONS)",
  "61f45655": "this repository's public tag v0.3.0: the tree of its commit (VERSIONS)",
  "4872235e": "this repository's public tag v0.4.0: the commit it names (VERSIONS)",
  "da47ad02": "this repository's public tag v0.4.0: the tag object (VERSIONS)",
  "f3776791": "this repository's public tag v0.4.0: the tree of its commit (VERSIONS)",
  "82cd4ca1": "this repository's public tag v0.5.0: the commit it names (VERSIONS)",
  "e437ebfe": "this repository's public tag v0.5.0: the tag object (VERSIONS)",
  "82839c05": "this repository's public tag v0.5.0: the tree of its commit (VERSIONS)",
};
const NAMED_NOT_A_COMMIT = /(?:requisition_aws tree: `|"requisition_aws_tree": "|PINNED_TREE = "|[Ss][Hh][Aa]-?256:? )$/;
const NOT_A_COMMIT_WORDS = new Set(["ed25519"]);
const PROSE = [".md", ".txt"];
const PATH_PIECES = /[/_.\- ]/;

const masked = (line: string) => line.replace(UUID, (m) => " ".repeat(m.length));
const kept = (token: string) => token.slice(0, 8) in PUBLIC_COMMITS || NOT_A_COMMIT_WORDS.has(token);

// The release tag test repository (its files in .github/release/tests/mldsa-tag/): the statements there name its tree,
// its one commit and its tag objects, by their git ids. Each id is derived here from the files that make the object
// (repo/, the commit header README.md there states, the *.tag files), so a reader can recompute every one; in that
// folder only those ids are kept, and any other id is read like any other.
const RELEASE_TAG_TESTS = ".github/release/tests/mldsa-tag/";
const gitId = (kind: string, data: Buffer) =>
  createHash("sha1").update(Buffer.concat([Buffer.from(`${kind} ${data.length}\0`), data])).digest("hex");

function releaseTagTestIds(base = join(ROOT, RELEASE_TAG_TESTS)): Set<string> {
  if (!existsSync(join(base, "repo"))) return new Set();
  const names = readdirSync(join(base, "repo")).filter((n) => statSync(join(base, "repo", n)).isFile())
    .sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  const tree = gitId("tree", Buffer.concat(names.map((n) => Buffer.concat([Buffer.from(`100644 ${n}\0`),
    Buffer.from(gitId("blob", readFileSync(join(base, "repo", n))), "hex")]))));
  const who = "Release Test <release-test@example.invalid> 1796342400 +0000";
  const commit = gitId("commit", Buffer.from(`tree ${tree}\nauthor ${who}\ncommitter ${who}\n\nrelease tag test commit\n`));
  const tags = (readdirSync(base, { recursive: true }) as string[]).filter((n) => n.endsWith(".tag"))
    .map((n) => gitId("tag", readFileSync(join(base, n))));
  return new Set([tree, commit, ...tags]);
}

const RELEASE_TAG_TEST_IDS = releaseTagTestIds();

function refused(name: string, line: string, token: string, start: number): boolean {
  const before = line.slice(0, start);
  const after = line.slice(start + token.length, start + token.length + 1);
  if (kept(token) || NAMED_NOT_A_COMMIT.test(before)) return false;
  if (name.startsWith(RELEASE_TAG_TESTS) && RELEASE_TAG_TEST_IDS.has(token)) return false;
  if (NAMED_AS_COMMIT.test(before)) return true;
  if (before.endsWith("-") || after === "-") return false;
  return token.length <= 12 || token.length === 40 || PROSE.some((ext) => name.endsWith(ext));
}

function commitIdsInPaths(paths: string[]): string[] {
  const hits: string[] = [];
  for (const path of paths) {
    for (const piece of path.split(PATH_PIECES)) {
      if (new RegExp("^(?:" + COMMIT_ID.source + ")$").test(piece) && !kept(piece)) hits.push(`${path}: ${piece}`);
    }
  }
  return hits;
}

// the files the commit check reads: every tracked text file but the exempt byte copies
function commitScanned(): [string, string][] {
  return [...texts()].filter(([name]) => !(name in WORKFLOW_EXEMPT));
}

function commitIdsIn(name: string, text: string): string[] {
  const hits: string[] = [];
  text.split("\n").forEach((raw, i) => {
    const line = masked(raw);
    for (const m of line.matchAll(COMMIT_ID)) {
      if (refused(name, line, m[0], m.index!)) hits.push(`${name}:${i + 1}: ${m[0]}`);
    }
  });
  return hits;
}

function tracked(): string[] {
  const out = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT });
  return out.toString("utf8").split("\0").filter((name) => name !== "").sort();
}

// The bytes as UTF-8 text, or, when they are not UTF-8, as Latin-1, which never fails and keeps every ASCII character in
// place, so a census still reads a path or a word in a file of another encoding.
function decode(bytes: Buffer): { text: string; utf8: boolean } {
  try {
    return { text: new TextDecoder("utf-8", { fatal: true }).decode(bytes), utf8: true };
  } catch {
    return { text: bytes.toString("latin1"), utf8: false };
  }
}

function* texts(): Generator<[string, string]> {
  for (const name of tracked()) {
    const path = join(ROOT, name);
    if (!existsSync(path) || !statSync(path).isFile()) continue;
    yield [name, decode(readFileSync(path)).text]; // a U+FFFD the file itself holds, as this line does: �, is text, and is read
  }
}

function trackedNotUtf8(): string[] {
  return tracked().filter((name) => existsSync(join(ROOT, name)) && statSync(join(ROOT, name)).isFile() &&
    !decode(readFileSync(join(ROOT, name))).utf8);
}

// Tracked files that are not UTF-8 text (each with its reason). Empty: every tracked file of this repository is UTF-8. A
// file that is not UTF-8 is read through Latin-1 by every census here, and fails the test below unless it is named here.
const NAMED_BINARY: Record<string, string> = {};

function linesMatching(pattern: RegExp, exempt: (name: string) => boolean = () => false, drop?: RegExp): string[] {
  const hits: string[] = [];
  for (const [name, text] of texts()) {
    if (exempt(name)) continue;
    text.split("\n").forEach((line, i) => {
      const matched = drop === undefined ? line : line.replace(drop, "");
      if (pattern.test(matched)) hits.push(`${name}:${i + 1}`);
    });
  }
  return hits;
}

test("the census reads the tracked files", () => {
  const names = tracked();
  assert.ok(names.includes("test/no-machine-paths.test.ts") && names.includes("src/gate.ts"), "git ls-files did not list the tree");
});

test("every tracked file is UTF-8 text or a named binary", () => {
  assert.deepEqual(trackedNotUtf8().filter((name) => !(name in NAMED_BINARY)), []);
  assert.deepEqual(Object.keys(NAMED_BINARY).filter((name) => !trackedNotUtf8().includes(name)), []);
});

test("a file that is not UTF-8 is read by the census, not skipped", () => {
  const planted = Buffer.concat([Buffer.from([0x63, 0x61, 0x66, 0xe9, 0x20, 0xff, 0x20]), Buffer.from("/ho" + "me/someone/x\n")]);
  const { text, utf8 } = decode(planted);
  assert.equal(utf8, false);
  assert.ok(HOME_PATH.test(text), "a Latin-1 file with a home path is read and refused");
  assert.deepEqual(decode(Buffer.from("caf\u00e9 \ufffd", "utf8")), { text: "caf\u00e9 \ufffd", utf8: true });
});

test("every tracked UTF-8 text file is read, one holding U+FFFD included (this file holds one)", () => {
  const read = new Set([...texts()].map(([name]) => name));
  assert.ok(read.has("test/no-machine-paths.test.ts"), "this file was not read");
  assert.ok(read.has("src/gate.ts"), "src/gate.ts was not read");
});

test("no tracked file names a home directory", () => {
  assert.deepEqual(linesMatching(HOME_PATH), []);
});

test("no tracked file names a private working folder", () => {
  assert.deepEqual(linesMatching(PRIVATE_FOLDER), []);
});

test("no tracked file speaks the internal workflow", () => {
  assert.deepEqual(linesMatching(WORKFLOW, (name) => name in WORKFLOW_EXEMPT, WORKFLOW_DROP), []);
});

// a finding or round label of the project's review work: the letter F or G and digits (a small letter may follow), or the
// same after "pre-". A run of 40 or more base64 characters (a digest, a signature, a proof: random bytes, in which a label
// occurs by chance between two slashes) is not read, nor is a mutant id of tools/run_mutants.ts (a name of its table).
const LABEL = new RegExp("\\b(?:pre-)?[F" + "G][0-9]+[a-z]?\\b");
const LABEL_DROP = new RegExp(["[A-Za-z0-9+/_-]{40,}={0,2}", '\\{ id: "[F' + 'G][0-9]+"'].join("|"), "g");
// Text this repository does not author, so the label census does not read it (each with its reason).
const LABEL_EXEMPT: Record<string, string> = {
  "test/vectors/canonical_v4/negative/cases.jsonl": "a byte copy of the public canonical v4 vectors (its PROVENANCE.md): a hexadecimal byte value in a description, not a label",
};

test("no tracked file carries a finding label", () => {
  assert.deepEqual(linesMatching(LABEL, (name) => name in LABEL_EXEMPT, LABEL_DROP), []);
});

test("the label census finds a label and keeps a mutant id", () => {
  for (const line of ["see (F" + "1)", "the pre-" + "G" + "1 limit", "G" + "2: the digest", "F" + "1b: the chain"]) {
    assert.ok(LABEL.test(line.replace(LABEL_DROP, "")), line);
  }
  for (const line of ['  { id: "G' + '2", file: "src/catalog.ts"', "id F" + "-1", "FG1", "XG1"]) {
    assert.ok(!LABEL.test(line.replace(LABEL_DROP, "")), line);
  }
  // A bare two-character hexadecimal byte written alone (an F and a digit) DOES match: the census cannot
  // tell it from a label, which is why the canonical v4 vectors (a byte copy that names such bytes) are exempt
  // by name above.
  assert.ok(LABEL.test(("a byte F" + "0 overwritten").replace(LABEL_DROP, "")));
});

test("the label exemptions are exact: each entry is tracked and would match", () => {
  const read = new Map(texts());
  for (const name of Object.keys(LABEL_EXEMPT)) {
    assert.ok(read.has(name) && read.get(name)!.split("\n").some((line) => LABEL.test(line.replace(LABEL_DROP, ""))), name);
  }
});

test("no tracked file names a private commit", () => {
  const hits = commitScanned().flatMap(([name, text]) => commitIdsIn(name, text));
  assert.deepEqual(hits, []);
});

// Made-up ids for the plants below: none is, or abbreviates, a commit or tree of any repository (checked with
// git cat-file -e in every local repository on 2026-11-17). Each is split so that this file does not match itself.
const FAKE_7 = "c0ff" + "ee7";
const FAKE_8 = "5eed" + "f00d";
const FAKE_16 = "0ddb" + "a11c" + "0ffe" + "e123";
const FAKE_40 = "f00d" + "f00d".repeat(9);
const FAKE_TREE = "7ee5" + "1d".repeat(18);
const FAKE_SHA256 = "a1b2" + "a1b2".repeat(15);

test("the commit check refuses a private commit and keeps the named values", () => {
  const text = ["tested at `" + FAKE_8 + "`", "  x = 1; // router:121 at " + FAKE_7,
    "vectors at `" + "975de31e" + "`, ed25519", "requisition_aws tree: `" + FAKE_TREE + "`",
    "sha256 " + FAKE_8 + "...86db8c, sha256: " + FAKE_SHA256, "// from requisition-" + FAKE_8, "// the code at " + FAKE_16,
    'const session = "mcp-session-' + FAKE_8 + '", value = "' + FAKE_16 + '";', "// see " + FAKE_8 + " for the change",
    "base64 +" + FAKE_8 + "+x", "created at " + "8979b" + "ed4-1111-2222-3333-44445555aaaa"].join("\n");
  assert.deepEqual(commitIdsIn("planted.ts", text), ["planted.ts:1: " + FAKE_8, "planted.ts:2: " + FAKE_7,
    "planted.ts:6: " + FAKE_8, "planted.ts:7: " + FAKE_16, "planted.ts:9: " + FAKE_8]);
  assert.deepEqual(commitIdsIn("p.md", "requisition " + FAKE_40 + " here\nbuilt from an id of " + FAKE_16 + " characters"),
    ["p.md:1: " + FAKE_40, "p.md:2: " + FAKE_16]);
  assert.deepEqual(commitIdsIn("seven.ts", "// as at " + FAKE_7), ["seven.ts:1: " + FAKE_7]);
});

test("the release tag test ids are derived, and only they are kept", () => {
  // the tree, the commit, and the three tag objects (v1.0.0, v1.0.1, and forged/v1.0.3 whose target is v1.0.1's)
  assert.equal(RELEASE_TAG_TEST_IDS.size, 5);
  const commit = readFileSync(join(ROOT, RELEASE_TAG_TESTS, "commit"), "utf8").trim();
  assert.ok(RELEASE_TAG_TEST_IDS.has(commit));
  const statement = RELEASE_TAG_TESTS + "v1.0.0/RELEASE-TAG.json";
  assert.deepEqual(commitIdsIn(statement, `  "commit": "${commit}",`), []);
  assert.deepEqual(commitIdsIn(statement, `  "commit": "${FAKE_40}",`), [`${statement}:1: ${FAKE_40}`]);
  assert.deepEqual(commitIdsIn("elsewhere.json", `  "commit": "${commit}",`), [`elsewhere.json:1: ${commit}`]);
});

test("the commit check reads paths", () => {
  const run = "tes" + "t/fixtures/run_";
  const paths = [run + FAKE_8 + "/a.txt", "test/" + FAKE_16 + ".json", "test/vectors/python/ed25519.json"];
  assert.deepEqual(commitIdsInPaths(paths), [run + FAKE_8 + "/a.txt: " + FAKE_8, "test/" + FAKE_16 + ".json: " + FAKE_16]);
});

test("no tracked path names a private commit", () => {
  assert.deepEqual(commitIdsInPaths(tracked()), []);
});

test("the commit check reads code, data and prose", () => {
  const names = new Set(commitScanned().map(([name]) => name));
  for (const name of ["src/gate.ts", "tools/gen_python_vectors.py", "test/vectors/python/intake.json", "THIRD-PARTY.md"]) {
    assert.ok(names.has(name), name);
  }
});

test("the public commit list is used", () => {
  const used = new Set([...texts()].flatMap(([, text]) => [...text.matchAll(COMMIT_ID)].map((m) => m[0].slice(0, 8))));
  assert.deepEqual(Object.keys(PUBLIC_COMMITS).filter((k) => !used.has(k)), []);
});

test("the exempt list is exact: each entry is tracked and would match", () => {
  const names = new Set(tracked());
  for (const name of Object.keys(WORKFLOW_EXEMPT)) {
    assert.ok(names.has(name), `${name} is not tracked`);
    const text = readFileSync(join(ROOT, name), "utf8");
    assert.ok(text.split("\n").some((line) => WORKFLOW.test(line)), `${name} carries no workflow wording: drop it from the list`);
  }
});

test("the census finds each kind: one planted line per pattern is found", () => {
  const planted = [
    "/ho" + "me/someone/x", "/Us" + "ers/someone", ".scra" + "tch-2026-01-01/x", "proj" + "ect-sanction",
    "the coordi" + "nator", "after the owner's" + " go", "owner" + "-run", "delta" + " review", "build" + " review",
    "review" + "-r2", "fix" + " ro" + "und 1", "La" + "ne 2a", "la" + "ne3", "PLAN" + ".md", "HAND" + "BACK.md", "OWNER" + "-GOS",
    "RULES" + ".md", "W1" + "-9", "GAP" + "-XYZ-9", "REQ" + "-901", "G" + "-901", "R9" + ".9", "r3" + ": x", "r2" + " (x)",
    "--- " + "r2 ---", "S0" + "0", "LO" + "W 9", "the rul" + "ing", "R-" + "SDK", "SC" + "R-90001 and F" + "-91", "F" + "-91",
    "C" + "-91", "RE" + "Q-902", "PLA" + "T-901", "rs" + "dk-1-2", "rs" + "dk-gate-", "in this lan" + "ding", "Lan" + "ded on main", "the fix ser" + "ies", "/ho" + "me/$USER", "la" + "ne2b", "fake.la" + "ne1b = true", "LA" + "NE3_KEYS", "la" + "ne_4",
    "(2026-11-29, ro" + "und 2)", "Ro" + "und 3: the raw form", "The ro" + "und-2 review: the forms", "(the ro" + "und-3 case)", "The review" + "er's shape", "vectors V-8" + "-72 to V-8" + "-92",
  ];
  for (const line of planted) {
    const found = HOME_PATH.test(line) || PRIVATE_FOLDER.test(line) || WORKFLOW.test(line);
    assert.ok(found, `the census does not find ${JSON.stringify(line)}`);
  }
  // the signed label: kept where it is quoted whole, reported in prose and when quoted with anything else
  const label = SIGNED_LABELS[0];
  for (const line of [`{ hands: "${label}" }`, `\\"hands\\":\\"${label}\\",\\"k\\":1`, "signed as `" + label + "`"]) {
    assert.equal(WORKFLOW.test(line.replace(SIGNED_LABEL_QUOTED, "")), false, line);
  }
  for (const line of ["the label " + label + " means one operator", `"${label} per SC` + `R-1513"`, "`" + label + " and more`",
    `"hands: ${label}"`, `'${label}'`, `"${label}" as SC` + "R-1513 says", `"${label} means one operator"`,
    `see ${label}" here`, `"the label ${label}"`, "see " + label + "` here"]) {
    assert.ok(WORKFLOW.test(line.replace(SIGNED_LABEL_QUOTED, "")), line);
  }
  assert.equal(WORKFLOW.test('"a": "\\ue000\\u20ac\\r2"'), false, "an escaped carriage return followed by a digit is data");
  for (const line of ["the island", "a serious error", "outlanding"]) assert.equal(WORKFLOW.test(line), false, line);
});

// --- this repository stands alone ----------------------------------------------------------------------------------
// The issuing server's source tree is private. Three ways of naming it are refused, in every tracked text file:
//   - its application name, in either spelling;
//   - an Elixir source file (a name ending in .ex or .exs) that is neither a tracked file of this repository nor a file
//     of a public release (PUBLIC_ELIXIR_FILES);
//   - an Elixir function written as Module.function/arity.
const PRIVATE_APP = new RegExp("autonomous" + "_agency|Autonomous" + "Agency");
const ELIXIR_FILE = new RegExp("(?<![A-Za-z0-9_])[A-Za-z0-9_]+\\.e" + "xs?(?![A-Za-z0-9_])", "g");
const ELIXIR_FUNCTION = new RegExp("(?<![A-Za-z0-9_.])[A-Z][A-Za-z0-9]*(?:\\.[A-Z][A-Za-z0-9]*)*\\.[a-z_][a-z0-9_]*[!?]?/[0-9]" +
  "(?![0-9A-Za-z])");
const PUBLIC_ELIXIR_FILES: Record<string, string> = {
  ["verify_receipt" + ".exs"]: "the Elixir receipt verifier of the public receipt-verification release",
  ["verify_receipt_checkpoint" + ".exs"]: "its checkpoint module, in the same release",
};
// Byte copies of Requisition's files, pinned by sha256 and never edited here: each follows Requisition's file, so its
// wording is corrected there and arrives with the next refresh. An entry whose file no longer names the private tree
// FAILS, so an entry cannot outlive its reason.
const PRIVATE_TREE_EXEMPT: Record<string, string> = {
  "test/vectors/key_rule_vectors.v1.json": "a byte copy of Requisition's vector file (test/key-rule.test.ts pins the sha256)",
};
// A secret-shaped string: the shapes a secret scanner stops a push for. The redactor's differential cases are 4,010
// strings built from secret-shaped words, by design; no other file may hold one.
const SECRET_SHAPE = new RegExp("sk_li" + "ve_[0-9A-Za-z]{8,}|(?<![0-9A-Z])A[KS]" + "IA[0-9A-Z]{16}(?![0-9A-Z])|" +
  "gh[pousr]" + "_[0-9A-Za-z]{20,}|xo" + "x[abprs]-[0-9A-Za-z-]{8,}");
const SECRET_SHAPE_EXEMPT: Record<string, string> = { "test/vectors/elixir/redact_cases.json": "the redactor's test strings" };

const ownFileNames = () => new Set(tracked().map((name) => name.split("/").pop() as string));

function privateTreeIn(name: string, text: string, own: Set<string> = new Set()): string[] {
  const hits: string[] = [];
  text.split("\n").forEach((line, i) => {
    if (PRIVATE_APP.test(line)) hits.push(`${name}:${i + 1}: application name`);
    const files = line.match(ELIXIR_FILE) ?? [];
    if (files.some((file) => !own.has(file) && !(file in PUBLIC_ELIXIR_FILES))) hits.push(`${name}:${i + 1}: Elixir source file`);
    if (ELIXIR_FUNCTION.test(line)) hits.push(`${name}:${i + 1}: Elixir function`);
  });
  return hits;
}

const trackedTexts = (): [string, string][] => [...texts()];

// A reference to the source tree of the issuing server: a path under one of that tree's top folders, or one of the
// server's own commands. Every run of path characters that holds a "/" is read, whatever it starts with: a folder
// name, "./", "../", "/", a tilde, a variable, the name of a repository. Leading "./" and "../" are dropped. The
// reference is the run from its first piece that is one of SERVER_FOLDERS and has a piece after it. It is kept only
// when
//   - the whole run is a path of this repository (whole, or a part of one), or is listed in KEPT_PATHS; or
//   - the reference is such a path or is listed, and no piece before it is the name of the server's repository.
// Anything else is refused, so a path that only starts like one of those folders (a system folder, a method name of a
// protocol, a file of another public repository or package) is listed below with what it is. The byte copies
// PRIVATE_TREE_EXEMPT lists are not read.
const SERVER_FOLDERS = new Set([".github", "artifacts", "assets", "bench", "bin", "config", "docs", "lab", "lib", "ops", "priv",
  "rel", "scripts", "test", "toolchain", "tools", "vectors"]);
// The names of the server's repository: its public name, and the private name of its repository held as the SHA-256
// of the name as normalisedName writes it.
const SERVER_REPOSITORIES = new Set(["requisition"]);
const SERVER_REPOSITORY_DIGESTS = new Set(["c258b0e237e78f7e3f74835b8b7a7282bff76a2dc183470d242af0bc82866fb0"]);
// The one top folder of that tree whose name holds a space, so no run of path characters can hold it: [the SHA-256 of
// its name as normalisedName writes it, the length of that name]. A line names it when, read as normalisedName reads
// it, the characters of that length right before a "/" or a "\" have that digest.
const SPACED_FOLDER_DIGESTS: [string, number][] = [["aa0bdb8356181453d274be58d85995a0354a00d9772404af6dd9cb32d48d4ebd", 14]];
// every run of spaces, underscores, hyphens and dashes, a "%20" and a backslash before a space
const NAME_SEPARATORS = /(?:\\ |%20|[\s_\u2010-\u2015-])+/g;
const PATH_RUN = /[A-Za-z0-9_.~$@+{}<>/-]+/g;
const SERVER_COMMAND = new RegExp("\\bmi" + "x requisition\\.[a-z_.]+", "g");
const KEPT_PATHS: Record<string, string> = {
  [".gi" + "thub/release/verify_release_sums.py"]: "a file of the offline verifier kit's release workflow, named by this repository's copy of the workflow check",
  [".gi" + "thub/release/hex-publish.sh"]: "a file of the offline verifier kit's release workflow, named by this repository's copy of the workflow check",
  ["bi" + "n/vendor/mldsa.py"]: "a file of the offline verifier kit, named by this repository's copy of the workflow check",
  ["bi" + "n/sh"]: "the system's shell (.github/release/test-release-scripts.sh)",
  ["too" + "ls/check-kit-archive.py"]: "a program of the offline verifier kit, named by this repository's copy of the release script tests",
  ["bi" + "n/lab-verify"]: "Requisition's lab record checker: requisition-aws and the offline verifier kit publish byte copies of it",
  ["bi" + "n/verify_offline.py"]: "a file of the public requisition-aws repository",
  ["bi" + "n/tsc"]: "the TypeScript compiler's path inside its own package (package-lock.json)",
  ["bi" + "n/tsserver"]: "the same package (package-lock.json)",
  ["tests/vecto" + "rs/intake/intake.json"]: "a file of the public requisition-aws repository (test/vectors/python/PROVENANCE.md)",
  ["/usr/bi" + "n/env"]: "the system's env, in the first line of a program",
  ["dist/bi" + "n/requisition-mcp-proxy.js"]: "this repository's own program as the build writes it (package.json)",
  ["too" + "ls/derive-needs.py"]: "a program of the offline verifier kit, named by the corpus README and tools/build.py",
  ["too" + "ls/call"]: "a method name of the Model Context Protocol",
  ["too" + "ls/list"]: "a method name of the Model Context Protocol",
};

// the text as the private names are compared: NFKC, lower case, and every run of NAME_SEPARATORS one "-"
function normalisedName(text: string): string {
  return text.normalize("NFKC").toLowerCase().replace(NAME_SEPARATORS, "-");
}

const sha256 = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");
const nameDigest = (name: string): string => sha256(normalisedName(name));

// whether one piece of a path is the name of the server's repository
function serverRepository(piece: string, repositories: Set<string>): boolean {
  return SERVER_REPOSITORIES.has(normalisedName(piece)) || repositories.has(nameDigest(piece));
}

const spacedFolderHit = (digest: string): string => "a folder of the server's tree, by its digest " + digest.slice(0, 12);

// the digest of every listed folder the line names, once for each place it names it
function spacedFoldersIn(line: string, folders: [string, number][]): string[] {
  const normal = normalisedName(line);
  const found: string[] = [];
  for (const slash of normal.matchAll(/[/\\]/g)) {
    for (const [digest, length] of [...folders].sort()) {
      if (slash.index >= length && sha256(normal.slice(slash.index - length, slash.index)) === digest) found.push(digest);
    }
  }
  return found;
}

// every tracked path, every folder, and every end of one ("a/b/c" gives a/b/c, b/c, c, a/b, b, a)
function ownPaths(): Set<string> {
  const own = new Set<string>();
  for (const name of tracked()) {
    const parts = name.split("/");
    for (let i = 0; i < parts.length; i++) for (let j = i + 1; j <= parts.length; j++) own.add(parts.slice(i, j).join("/"));
  }
  return own;
}

// [what is refused or null, the listed path that kept it or null] for every reference in one line
function serverPathsIn(line: string, own: Set<string>, kept: Record<string, string>,
  repositories: Set<string> = SERVER_REPOSITORY_DIGESTS): [string | null, string | null][] {
  const found: [string | null, string | null][] = [];
  for (const match of line.matchAll(PATH_RUN)) {
    if (!match[0].includes("/")) continue;
    let pieces = match[0].replace(/[./-]+$/, "").split("/");
    while (pieces.length > 0 && (pieces[0] === "." || pieces[0] === "..")) pieces = pieces.slice(1);
    const start = pieces.findIndex((piece, i) => i < pieces.length - 1 && SERVER_FOLDERS.has(piece) && pieces[i + 1] !== "");
    if (start < 0) continue;
    const whole = pieces.join("/"), reference = pieces.slice(start).join("/");
    const named = pieces.slice(0, start).some((piece) => serverRepository(piece, repositories));
    if (own.has(whole)) continue;
    if (Object.hasOwn(kept, whole)) found.push([null, whole]);
    else if (!named && own.has(reference)) continue;
    else if (!named && Object.hasOwn(kept, reference)) found.push([null, reference]);
    else found.push([named ? whole : reference, null]);
  }
  return found;
}

// the digest tables are the check's own unless others are given
function serverTreeIn(name: string, text: string, own: Set<string> = new Set(), kept: Record<string, string> = KEPT_PATHS,
  repositories: Set<string> = SERVER_REPOSITORY_DIGESTS, folders: [string, number][] = SPACED_FOLDER_DIGESTS): string[] {
  const hits: string[] = [];
  text.split("\n").forEach((line, i) => {
    for (const [what] of serverPathsIn(line, own, kept, repositories)) if (what !== null) hits.push(`${name}:${i + 1}: ${what}`);
    for (const digest of spacedFoldersIn(line, folders)) hits.push(`${name}:${i + 1}: ${spacedFolderHit(digest)}`);
    for (const match of line.matchAll(SERVER_COMMAND)) hits.push(`${name}:${i + 1}: ${match[0]}`);
  });
  return hits;
}

test("no tracked file names a path or a command of the issuing server's source tree", () => {
  const own = ownPaths();
  const hits = trackedTexts().filter(([name]) => !(name in PRIVATE_TREE_EXEMPT)).flatMap(([name, text]) => serverTreeIn(name, text, own));
  assert.deepEqual(hits, [], "tracked files naming a path or a command of the issuing server's source tree (say what the file or the command is for)");
});

test("the kept paths are used and are not paths of this repository", () => {
  const own = ownPaths();
  const used = new Set(trackedTexts().filter(([name]) => !(name in PRIVATE_TREE_EXEMPT)).flatMap(([, text]) =>
    text.split("\n").flatMap((line) => serverPathsIn(line, own, KEPT_PATHS).map(([, listed]) => listed))));
  assert.deepEqual(Object.keys(KEPT_PATHS).filter((path) => !used.has(path)), [], "listed paths that no file names");
  assert.deepEqual(Object.keys(KEPT_PATHS).filter((path) => own.has(path)), [], "listed paths that are paths of this repository");
});

test("the server-tree check finds a planted line of each kind", () => {
  const own = new Set(["bi" + "n/mine.ts", "mine.ts", "bi" + "n", "kept/bi" + "n/copy", "bi" + "n/copy"]);
  const planted: [string, string][] = [
    ["run bi" + "n/scratch-db first", "bi" + "n/scratch-db"],
    ["registered from `la" + "b/seed/demo.v1.json`.", "la" + "b/seed/demo.v1.json"],
    ["reads $DIR/req/la" + "b/seed/demo.v1.json", "la" + "b/seed/demo.v1.json"],
    ["// as li" + "b/server/rule does", "li" + "b/server/rule"],
    ["(pri" + "v/repo/migrations)", "pri" + "v/repo/migrations"],
    ["see confi" + "g/runtime", "confi" + "g/runtime"],
    ["its tes" + "t/support/fixtures/x folder", "tes" + "t/support/fixtures/x"],
    ["run `mi" + "x requisition.lab.seed --set x`", "mi" + "x requisition.lab.seed"],
    // every form of a reference: after "./", "../", "/", a folder, a variable, the repository's name, a tilde
    ["run ./bi" + "n/scratch-db --keep first", "bi" + "n/scratch-db"],
    ["run ../bi" + "n/scratch-db first", "bi" + "n/scratch-db"],
    ["run requisition/bi" + "n/scratch-db first", "requisition/bi" + "n/scratch-db"],
    ["see ~" + "/requisition/bi" + "n/gate", "~" + "/requisition/bi" + "n/gate"],
    ["see $HO" + "ME/work/bi" + "n/gate", "bi" + "n/gate"],
    ["[the page](/do" + "cs/internal/page.md)", "do" + "cs/internal/page.md"],
    ["$CHECKOUT/op" + "s/runbook.md", "op" + "s/runbook.md"],
    ["the copy of another checkout: requisition/bi" + "n/copy", "requisition/bi" + "n/copy"],
    ["#!/usr/bi" + "n/env node", "bi" + "n/env"], ["/usr/li" + "b/node_modules", "li" + "b/node_modules"],
    ["$PREFIX/li" + "b/libx.a", "li" + "b/libx.a"],
  ];
  // and every top folder of that tree, written out here: a folder taken out of SERVER_FOLDERS, or put into it, fails
  const folders = [".git" + "hub", "artifa" + "cts", "asse" + "ts", "ben" + "ch", "bi" + "n", "confi" + "g", "do" + "cs", "la" + "b",
    "li" + "b", "op" + "s", "pri" + "v", "re" + "l", "script" + "s", "tes" + "t", "toolcha" + "in", "too" + "ls", "vecto" + "rs"];
  assert.deepEqual([...folders].sort(), [...SERVER_FOLDERS].sort());
  for (const folder of folders) planted.push(["see " + folder + "/" + "internal/x.md", folder + "/" + "internal/x.md"]);
  for (const [line, what] of planted) assert.deepEqual(serverTreeIn("planted.md", line, own, {}), ["planted.md:1: " + what], line);
  for (const line of ["node_modules/.bi" + "n/tsc", "run bi" + "n/mine.ts", "run ./bi" + "n/mine.ts", "the copy bi" + "n/copy",
    "the copy /path/to/bi" + "n/copy", "requisition-la" + "b:account:x", "the la" + "b / dev profile", "POST /v1/la" + "b-keys",
    "mi" + "x test", "a mi" + "x of requisition records", "src/keys.ts", "the bi" + "n/ folder", "a do" + "cs/ folder, and li" + "b/",
    'params._meta["requisition/session"]', "application/json", "a/b ratio 1/2", "tes" + "t/**/*.test.ts"]) {
    assert.deepEqual(serverTreeIn("planted.md", line, own, {}), [], line);
  }
  const listed = { ["tes" + "t/vecto" + "rs/x.json"]: "public", ["/usr/bi" + "n/env"]: "the system's" };
  for (const line of ["see tes" + "t/vecto" + "rs/x.json", "see /path/to/tes" + "t/vecto" + "rs/x.json", "#!/usr/bi" + "n/env node"]) {
    assert.deepEqual(serverTreeIn("planted.md", line, own, listed), [], line);
  }
  assert.deepEqual(serverTreeIn("planted.md", "see requisition/tes" + "t/vecto" + "rs/x.json", own, listed),
    ["planted.md:1: requisition/tes" + "t/vecto" + "rs/x.json"]);
  assert.deepEqual(serverTreeIn("planted.md", "x/usr/bi" + "n/env", own, listed), ["planted.md:1: bi" + "n/env"]);
  assert.deepEqual(serverTreeIn("planted.md", "see constructor/x and toString/y", own, {}), []);
  for (const line of ["/ho" + "me/someone/x", "see ~" + "/requisition/x", "cd ~" + "/", "in ~someone" + "/work", "$HO" + "ME/work",
    "${HO" + "ME}/work", '"$HO' + 'ME"']) assert.ok(HOME_PATH.test(line), line);
  for (const line of ["~r" + "/[0-9]+/", "~s" + "/a/", "a ~ b / c", "x~" + "/y", "$HOMEBREW_PREFIX", "at home"]) assert.equal(HOME_PATH.test(line), false, line);
  for (const line of ["see G" + "-301 for the rule", "G" + "-7", "SC" + "R-1500", "PL" + "AT-083", "decision D" + "-29", "RE" + "Q-171"]) {
    assert.ok(WORKFLOW.test(line), line);
  }
  for (const line of ["ML-DSA-87", "RFC-8785", "SHA-256", "ID-1", "MD-5"]) assert.equal(WORKFLOW.test(line), false, line);
});

// two made-up names, a repository and a folder whose name holds a space, and the digest tables that list them
function exampleTables(): [string, string, Set<string>, [string, number][]] {
  const repository = "Example-Repository", folder = "Example Folder";
  return [repository, folder, new Set([nameDigest(repository)]), [[nameDigest(folder), normalisedName(folder).length]]];
}

test("the private names are held as digests", () => {
  for (const digest of [...SERVER_REPOSITORY_DIGESTS, ...SPACED_FOLDER_DIGESTS.map(([digest]) => digest)]) {
    assert.match(digest, /^[0-9a-f]{64}$/);
  }
  assert.ok(SERVER_REPOSITORY_DIGESTS.size > 0 && SPACED_FOLDER_DIGESTS.length > 0);
  assert.ok(SPACED_FOLDER_DIGESTS.every(([, length]) => length > 0));
  // the form the digests are taken of: each separator run is one hyphen, in lower case, after NFKC
  assert.equal(normalisedName("Ex\uff41mple \u00a0_Name%20x\\ y\u2011-z"), "example-name-x-y-z");
});

test("the private names are found by their digests in every form", () => {
  // The check is given the digest tables of two made-up names in place of its own, and every generated form of each
  // name is found; the check's own tables find none of them, so a form is found by the table, not by a spelling.
  const [repository, folder, repositories, folders] = exampleTables();
  const [[digest]] = folders;
  const own = new Set(["bi" + "n/mine.ts", "mine.ts", "bi" + "n"]);
  const swap = (name: string) => [...name].map((c) => (c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase())).join("");
  const cases = (name: string) => [...new Set([name, name.toLowerCase(), name.toUpperCase(), swap(name)])].sort();
  for (const spelled of cases(folder)) {
    for (const space of [" ", "  ", "_", "-", "%20", "\\ ", " ", "‑", " - "]) {
      for (const before of ["", "in ", "x", "/", "./", "~" + "/", "a/b/", "`", "(", '"']) {
        for (const after of ["/", "/notes.md", "\\", "\\notes.md"]) {
          const line = before + spelled.replaceAll(" ", space) + after;
          assert.deepEqual(serverTreeIn("planted.md", line, own, {}, repositories, folders), ["planted.md:1: " + spacedFolderHit(digest)], line);
          assert.deepEqual(serverTreeIn("planted.md", line, own, {}), [], line);
        }
      }
    }
  }
  for (const line of ["Example Folders/", "an Example Folder here", "Example Folder.md", "Example/Folder/", "ExampleFolder/",
    "Example Folder", "an Example Folderx/", "Example Folder |"]) {
    assert.deepEqual(serverTreeIn("planted.md", line, own, {}, repositories, folders), [], line);
  }
  // the name in full-width letters is read as NFKC reads it
  const wide = [...folder].map((c) => (c === " " ? c : String.fromCharCode(c.charCodeAt(0) + 0xfee0))).join("") + "/";
  assert.deepEqual(serverTreeIn("planted.md", wide, own, {}, repositories, folders), ["planted.md:1: " + spacedFolderHit(digest)], wide);
  for (const spelled of cases(repository)) {
    for (const dash of ["-", "_", "--", "-_"]) {
      for (const before of ["", "./", "../", "/", "~" + "/", "$HO" + "ME/", "work/", "see ", "`", "("]) {
        for (const top of [...SERVER_FOLDERS].sort()) {
          for (const tail of ["x", "x/y.md", "mine.ts"]) {
            const name = spelled.replaceAll("-", dash);
            const line = before + name + "/" + top + "/" + tail;
            const lead = before.includes("/") && !before.startsWith(".") ? before : "";
            assert.deepEqual(serverTreeIn("planted.md", line, own, {}, repositories, folders), ["planted.md:1: " + lead + name + "/" + top + "/" + tail], line);
            const reference = top + "/" + tail;
            assert.deepEqual(serverTreeIn("planted.md", line, own, {}), own.has(reference) ? [] : ["planted.md:1: " + reference], line);
          }
        }
      }
    }
  }
  for (const line of ["Example-Repository-Two/bi" + "n/x", "an-Example-Repository/bi" + "n/x", "ExampleRepository/bi" + "n/x"]) {
    assert.deepEqual(serverTreeIn("planted.md", line, own, {}, repositories, folders), ["planted.md:1: bi" + "n/x"], line);
  }
});

test("no tracked file names the private tree", () => {
  const own = ownFileNames();
  const hits = trackedTexts().filter(([name]) => !(name in PRIVATE_TREE_EXEMPT)).flatMap(([name, text]) => privateTreeIn(name, text, own));
  assert.deepEqual(hits, [], "tracked files naming the issuing server's source tree (say what the server does)");
});

test("the private-tree exemptions are exact: each entry is tracked and names the private tree", () => {
  const own = ownFileNames();
  const texts = new Map(trackedTexts());
  for (const name of Object.keys(PRIVATE_TREE_EXEMPT)) {
    assert.ok(texts.has(name), `${name} is exempt and is not a tracked text file`);
    assert.notEqual(privateTreeIn(name, texts.get(name) as string, own).length, 0, `${name} is exempt and names nothing: drop its entry`);
  }
});

test("no tracked file holds a secret-shaped string, outside the redactor's test strings", () => {
  const texts = trackedTexts();
  const hits = texts.filter(([name, text]) => !(name in SECRET_SHAPE_EXEMPT) && SECRET_SHAPE.test(text)).map(([name]) => name);
  assert.deepEqual(hits, []);
  const all = new Map(texts);
  for (const name of Object.keys(SECRET_SHAPE_EXEMPT)) {
    assert.ok(SECRET_SHAPE.test(all.get(name) ?? ""), `${name} is exempt and holds no such string`);
  }
});

test("the stand-alone checks find a planted line of each kind", () => {
  const app = "autonomous" + "_agency", source = "lab_key_rule" + ".ex", fn = "LabKeyRule" + ".standing/3";
  const planted: [string, string][] = [
    ["lib/" + app + "/authority/x", "application name"], ["alias Autonomous" + "Agency.Repo", "application name"],
    ["// " + source + ":12-14", "Elixir source file"], ["see deps/jason/li" + "b/encode" + ".ex", "Elixir source file"],
    ["run diff" + ".exs here", "Elixir source file"], ["as " + fn + " does", "Elixir function"],
    ["`Security.Redaction.redact" + "_text/1`", "Elixir function"],
  ];
  for (const [line, kind] of planted) assert.deepEqual(privateTreeIn("planted.ts", line), ["planted.ts:1: " + kind], line);
  for (const line of ["the public verify_receipt" + ".exs", "an example", "index.exe", "Math.floor(n / 2)", "a/b ratio 1/2",
    "POST /v1/execute", "RFC 8785 3.2.3", "src/keys.ts", "node:fs/promises"]) {
    assert.deepEqual(privateTreeIn("planted.ts", line), [], line);
  }
  assert.deepEqual(privateTreeIn("planted.ts", "kept: mine" + ".exs", new Set(["mine" + ".exs"])), []);
  for (const value of ["sk_li" + "ve_" + "a1B2c3D4e5", "AK" + "IA" + "Q".repeat(16), "gh" + "p_" + "a".repeat(36), "xo" + "xb-" + "1234-abcd"]) {
    assert.ok(SECRET_SHAPE.test("key = " + value), value);
  }
  for (const value of ["AK" + "IA" + "Q".repeat(15), "task_live_x"]) assert.equal(SECRET_SHAPE.test("key = " + value), false, value);
});

test("the workflow census does not read inside a quoted base64 value", () => {
  // a signature or a key in base64 is the value of a member "signature" or "public_key", of base64 characters alone, 64
  // or more of them: random bytes, in which a workflow word occurs by chance (a reader vector's ML-DSA-87 signature held
  // "1la" "nE9")
  const run = "Q".repeat(40) + "1la" + "nE9" + "kaRPg/Hn9VVH3lxiuGlF+" + "x".repeat(10);
  for (const line of [`"signature": "${run}"`, `\\"signature\\":\\"${run}==\\",\\"k\\":1`, `"public_key": "${run}="`,
    `{"signature":"${run}"}`]) {
    assert.ok(WORKFLOW.test(line), line);
    assert.equal(WORKFLOW.test(line.replace(WORKFLOW_DROP, "")), false, line);
  }
  // anything else is read: a shorter value, a value with any other character, the same run unquoted, in prose or
  // quoted with other words, and the same run as the value of any other member or in a list
  for (const line of [`"signature": "${run.slice(-50)}"`,
    `"signature": "${run.replace("Q".repeat(40), "Q".repeat(20) + "-" + "Q".repeat(19))}"`,
    `"signature": "${run.replace("Q".repeat(40), "Q".repeat(20) + "." + "Q".repeat(19))}"`, `see ${run} here`,
    `"signature": "${run} and more"`, `"signature": "more ${run}"`, "`" + run + "`", `"${run}"`, `"id": "${run}"`,
    `["${run}=", "${run}"]`]) {
    assert.ok(WORKFLOW.test(line.replace(WORKFLOW_DROP, "")), line);
  }
});

test("the workflow census reads a workflow word in a long value of base64 characters", () => {
  // a value of letters, digits, "+" and "/" alone, 64 or more of them, under any member but a signature or a key: a
  // folder path, a repeated label, a run with a word between "+" signs; each is read
  for (const line of ['"source": "scratch/requisition/review/' + "HAND" + 'BACK/from/the/work/of/this/team/on/the/day/it/ran"',
    '"id": "' + ("la" + "ne5").repeat(14) + '"', '"x": "' + "Q".repeat(40) + "+lan" + "ding+" + "Q".repeat(30) + '"']) {
    assert.ok(/"([^"]*)"$/.exec(line)![1].length >= 64, line);
    assert.ok(WORKFLOW.test(line.replace(WORKFLOW_DROP, "")), line);
  }
});
