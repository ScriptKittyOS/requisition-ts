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
// itself. A failure to list the files FAILS; nothing skips.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { ROOT } from "./support/vectors.ts";

const HOME_PATH = new RegExp(["/ho" + "me/[A-Za-z0-9_.-]+", "/Us" + "ers/[A-Za-z0-9_.-]+"].join("|"));
// a working folder, dated or not, or the project folder holding them
const PRIVATE_FOLDER = new RegExp(["\\.scra" + "tch-", "proj" + "ect-sanction"].join("|"));
// the workflow wording; an internal lane label is "lane" and a digit, in any case, with or without a space, "_" or "-"
// between them and no letter before it, in prose or inside an identifier (a test option, a field, a file name)
const WORKFLOW = new RegExp([
  "coordi" + "nator", "owner's" + " go", "owner" + "-run", "delta[- ]" + "review", "build" + " review",
  "review" + "-r[0-9]", "fix" + " round", "(?<![A-Za-z])[Ll][Aa]" + "[Nn][Ee][ _-]?[0-9]", "PLAN" + "\\.md",
  "HAND" + "BACK", "OWNER" + "-GOS", "RULES" + "\\.md", "\\bW1" + "-[0-9]", "GAP" + "-[A-Z]+-[0-9]",
  "\\bREQ" + "-[0-9]+", "\\bG" + "-[0-9]{3}",
  // this repository's additions
  "\\bR[0-9]" + "\\.[0-9]+\\b", "\\br[0-9]" + "(:| \\()", "--- " + "r[0-9]\\b", "\\bS0" + "[0-9]\\b",
  "\\bLO" + "W [0-9]", "\\brul" + "ing\\b", "R-" + "SDK", "(?<![A-Za-z])[Rr][Ss]" + "[Dd][Kk](?![A-Za-z])", "this lan" + "ding",
  // the monolith's verifier wording census: tracker ids and finding ids
  "\\b(SC" + "R|RE" + "Q|PLA" + "T)-[0-9]+\\b", "\\b[F" + "C]-[0-9]+\\b",
].join("|"));

// Text this repository does not author, so the workflow census does not read it (each with its reason). Empty: the
// byte copies here (the key-rule vectors among them) carry no workflow wording, and are read like any other file.
const WORKFLOW_EXEMPT: Record<string, string> = {};
// the label Requisition signs into every lab record (its "hands" member); the fake reproduces it byte for byte
const SIGNED_LABELS = ["one-person (G" + "-301)"];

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
};
const NAMED_NOT_A_COMMIT = /(?:requisition_aws tree: `|"requisition_aws_tree": "|PINNED_TREE = "|[Ss][Hh][Aa]-?256:? )$/;
const NOT_A_COMMIT_WORDS = new Set(["ed25519"]);
const PROSE = [".md", ".txt"];
const PATH_PIECES = /[/_.\- ]/;

const masked = (line: string) => line.replace(UUID, (m) => " ".repeat(m.length));
const kept = (token: string) => token.slice(0, 8) in PUBLIC_COMMITS || NOT_A_COMMIT_WORDS.has(token);

function refused(name: string, line: string, token: string, start: number): boolean {
  const before = line.slice(0, start);
  const after = line.slice(start + token.length, start + token.length + 1);
  if (kept(token) || NAMED_NOT_A_COMMIT.test(before)) return false;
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

function* texts(): Generator<[string, string]> {
  for (const name of tracked()) {
    const path = join(ROOT, name);
    if (!existsSync(path) || !statSync(path).isFile()) continue;
    const bytes = readFileSync(path);
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      continue; // not UTF-8 text (a U+FFFD the file itself holds, as this line does: �, is text, and is read)
    }
    yield [name, text];
  }
}

function linesMatching(pattern: RegExp, exempt: (name: string) => boolean = () => false, drop: string[] = []): string[] {
  const hits: string[] = [];
  for (const [name, text] of texts()) {
    if (exempt(name)) continue;
    text.split("\n").forEach((line, i) => {
      let matched = line;
      for (const label of drop) matched = matched.split(label).join("");
      if (pattern.test(matched)) hits.push(`${name}:${i + 1}`);
    });
  }
  return hits;
}

test("the census reads the tracked files", () => {
  const names = tracked();
  assert.ok(names.includes("test/no-machine-paths.test.ts") && names.includes("src/gate.ts"), "git ls-files did not list the tree");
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
  assert.deepEqual(linesMatching(WORKFLOW, (name) => name in WORKFLOW_EXEMPT, SIGNED_LABELS), []);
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
  const text = ["tested at `" + FAKE_8 + "`", "  x = 1; // router.ex:121 at " + FAKE_7,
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

test("the commit check reads paths", () => {
  const paths = ["test/fixtures/run_" + FAKE_8 + "/a.txt", "test/" + FAKE_16 + ".json", "test/vectors/python/ed25519.json"];
  assert.deepEqual(commitIdsInPaths(paths), ["test/fixtures/run_" + FAKE_8 + "/a.txt: " + FAKE_8, "test/" + FAKE_16 + ".json: " + FAKE_16]);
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
    "review" + "-r2", "fix" + " round 1", "La" + "ne 2a", "la" + "ne3", "PLAN" + ".md", "HAND" + "BACK.md", "OWNER" + "-GOS",
    "RULES" + ".md", "W1" + "-9", "GAP" + "-XYZ-9", "REQ" + "-901", "G" + "-901", "R9" + ".9", "r3" + ": x", "r2" + " (x)",
    "--- " + "r2 ---", "S0" + "0", "LO" + "W 9", "the rul" + "ing", "R-" + "SDK", "SC" + "R-90001 and F" + "-91", "F" + "-91",
    "C" + "-91", "RE" + "Q-902", "PLA" + "T-901", "rs" + "dk-1-2", "rs" + "dk-gate-", "in this lan" + "ding", "la" + "ne2b", "fake.la" + "ne1b = true", "LA" + "NE3_KEYS", "la" + "ne_4",
  ];
  for (const line of planted) {
    const found = HOME_PATH.test(line) || PRIVATE_FOLDER.test(line) || WORKFLOW.test(line);
    assert.ok(found, `the census does not find ${JSON.stringify(line)}`);
  }
  const label = `"hands": "${SIGNED_LABELS[0]}"`;
  assert.equal(WORKFLOW.test(label.split(SIGNED_LABELS[0]).join("")), false, "the signed label is a value of the record format");
  assert.equal(WORKFLOW.test('"a": "\\ue000\\u20ac\\r2"'), false, "an escaped carriage return followed by a digit is data");
});
