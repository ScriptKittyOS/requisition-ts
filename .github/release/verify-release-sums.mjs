// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Checks the post-quantum signatures on a release: on its tag, on its lists of digests, on the statement by which a
// retired release key vouches for its successor, and on the statement by which the standby key revokes the release
// key, with the ML-DSA verifier this package already depends on (@noble/post-quantum, the exact version in
// package-lock.json). The same checks, in the same order, as verify_release_sums.py in the offline verifier kit
// (Requisition-Offline-Verifier), which states the file formats and the meaning of each status (release, retired,
// standby, test). Offline: opens no network connection (the tag is read with git from a local repository).
//   node verify-release-sums.mjs --keys RELEASE-KEYS.json \
//       [--tag-statement RELEASE-TAG.json --tag-signature RELEASE-TAG.mldsa87.json --tag vV [--repository DIR]
//        [--expect-tag-object OID] [--expect-commit OID] [--expect-tree OID]] \
//       [--sums RELEASE-SHA256SUMS --signature RELEASE-SHA256SUMS.mldsa87.json] \
//       [--transition RELEASE-KEY-TRANSITION.json --transition-signature RELEASE-KEY-TRANSITION.mldsa87.json] \
//       [--revocation RELEASE-KEY-REVOCATION.json --revocation-signature RELEASE-KEY-REVOCATION.mldsa87.json] \
//       [--expect-key KEY_SHA256] [--expect-retired-key KEY_SHA256] [--expect-standby-key KEY_SHA256] \
//       [--allow-test-keys] [--release-key KEY_SHA256]
// At least one of the four pairs is given. The tag is checked first, then the digest list, then the statements.
// The tag statement is derived from the repository's tag refs/tags/vV (replace objects and the caller's GIT_*
// settings are not read) and must be, byte for byte, the one given; a retired or standby key's signature on a tag is
// refused. Its tree_sha384 covers every file of the commit as the repository's git objects hold them (what
// `git checkout` writes), not files edited in the working tree since. A repository that holds a ref under
// refs/replace/ (git would show, and a checkout would write, the replacement), a grafts file (git would walk other
// parents) or a shallow history is refused, as verify-tag.sh refuses it. --release-key is the release workflow's check (its publish job passes the release environment's variable
// RELEASE_MLDSA87_KEY_SHA256, held outside the repository), and needs --tag-statement or --sums: the tag or the digest
// list is signed by that key; the key file lists it with the status release, lists no other release key and no test
// key; and, when the key file lists a retired key, the transition statement is given, signed by a retired key it
// lists, naming that key as the new one. It is a usage error beside --expect-key, --expect-retired-key,
// --expect-standby-key, --allow-test-keys or --revocation.
// --expect-tag-object, --expect-commit and --expect-tree (each 40 lower-case hex digits, each needing --tag-statement)
// tie the tag statement to the objects the caller resolved before any check: the statement's tag_object, commit and
// tree must be those values (the release workflow passes the tag object it resolved once, the commit the run was
// started for and the tree checked out).
// When a tag or a digest list and a transition statement are given together, they must be signed by the key the
// statement names as new, whatever is pinned: a key file can list any key, so the statement is what ties them to the
// key trusted before. A release signed before the transition, by the key now retired, is checked without the
// statement. The revocation verifies only against a key file that lists its signer as standby and the revoked key as
// release; given beside a tag, a digest list or a transition statement, the revoked key's signature (or a statement
// naming it as new) is refused.
// Options are given in full, each value as the next argument (no abbreviation, no --option=value); a value that
// starts with "-" (other than "-" itself or a negative number) is a usage error, as in verify_release_sums.py.
// Exit status: 0 every signature given verifies; 1 one does not (or a file is not of the stated form); 2 usage.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { basename, isAbsolute, join } from "node:path";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const SIG_FORMAT = "requisition-release-sums-signature/v1";
const KEYS_FORMATS = ["requisition-release-keys/v1", "requisition-release-keys/v2"];
const TRANSITION_FORMAT = "requisition-release-key-transition/v1";
const TRANSITION_SIG_FORMAT = "requisition-release-key-transition-signature/v1";
const TAG_FORMAT = "requisition-release-tag/v1";
const TAG_SIG_FORMAT = "requisition-release-tag-signature/v1";
const REVOCATION_FORMAT = "requisition-release-key-revocation/v1";
const REVOCATION_SIG_FORMAT = "requisition-release-key-revocation-signature/v1";
const TAG_MEMBERS = ["format", "tag", "tag_object", "tag_object_sha384", "commit", "tree", "tree_sha384"];
// requisition-tree-sha384/v1, the SHA-384 of a commit's files (the release tag statement's tree_sha384):
//   1. Walk the tagged commit's tree recursively.
//   2. For each entry write one record: the octal mode as ASCII exactly as git prints it (100644, 100755 or 120000),
//      one space, the full path bytes, one NUL byte, then the 48 raw bytes of SHA-384 over the blob's bytes. A
//      symlink's blob is its target bytes.
//   3. Sort the records by full path bytes, byte order.
//   4. A submodule entry (160000) or any other mode is refused.
//   5. digest = SHA-384( "requisition-tree-sha384/v1\n" || all records concatenated ), lower-case hex in the statement.
// The blobs' bytes are read with `git cat-file --batch`, never taken from their ids, so the digest does not rest on
// git's SHA-1.
const TREE_SHA384_DOMAIN = Buffer.from("requisition-tree-sha384/v1\n", "latin1");
const TREE_MODES = new Set(["100644", "100755", "120000"]);
// the most bytes git may give for a commit's files in all (git's own output is read whole)
const TREE_BYTES_MAX = 1 << 30;
const TAG_NAME = /^v[0-9A-Za-z][0-9A-Za-z._+-]{0,126}$/;
const STATUSES = {
  "requisition-release-keys/v1": ["release", "test"],
  "requisition-release-keys/v2": ["release", "retired", "standby", "test"],
};
const DIGEST_LISTS = { "RELEASE-SHA256SUMS": 64, "RELEASE-SHA384SUMS": 96 };
const SIG_MEMBERS = ["format", "algorithm", "context", "signed_file", "signed_sha256", "key_sha256", "signature"];
const KEY_MEMBERS = ["algorithm", "status", "label", "key_sha256", "public_key"];
const PUBLIC_KEY_BYTES = 2592;
const SIGNATURE_BYTES = 4627;
const HEX64 = /^[0-9a-f]{64}$/;

class Refused extends Error {}
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

// a value that looks like an option (as Python's argparse reads it: "-" and a negative number are values)
const optionLike = (value) => value.startsWith("-") && value !== "-" && !/^-\d+$|^-\d*\.\d+$/.test(value) && !value.includes(" ");

function parseArgs(argv) {
  const out = { allowTest: false };
  const names = {
    "--sums": "sums", "--signature": "signature", "--keys": "keys", "--expect-key": "expectKey", "--release-key": "releaseKey",
    "--transition": "transition", "--transition-signature": "transitionSignature", "--expect-retired-key": "expectRetired",
    "--tag-statement": "tagStatement", "--tag-signature": "tagSignature", "--tag": "tag", "--repository": "repository",
    "--revocation": "revocation", "--revocation-signature": "revocationSignature", "--expect-standby-key": "expectStandby",
    "--expect-tag-object": "expectTagObject", "--expect-commit": "expectCommit", "--expect-tree": "expectTree",
  };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--allow-test-keys") out.allowTest = true;
    else if (Object.hasOwn(names, argv[i]) && i + 1 < argv.length && !optionLike(argv[i + 1]) && out[names[argv[i]]] === undefined) out[names[argv[i++]]] = argv[i];
    else return null;
  }
  if (!out.keys) return null;
  for (const [first, second] of [["sums", "signature"], ["transition", "transitionSignature"], ["tagStatement", "tagSignature"], ["revocation", "revocationSignature"]]) {
    if ((out[first] === undefined) !== (out[second] === undefined)) return null;
  }
  if ((out.tagStatement === undefined) !== (out.tag === undefined)) return null;
  if (out.repository !== undefined && out.tag === undefined) return null;
  for (const name of ["expectTagObject", "expectCommit", "expectTree"]) {
    if (out[name] !== undefined && (out.tagStatement === undefined || !/^[0-9a-f]{40}$/.test(out[name]))) return null;
  }
  if (out.sums === undefined && out.transition === undefined && out.tagStatement === undefined && out.revocation === undefined) return null;
  for (const name of ["expectKey", "releaseKey", "expectRetired", "expectStandby"]) {
    if (out[name] !== undefined && !HEX64.test(out[name])) return null;
  }
  if (out.releaseKey !== undefined) {
    if (out.expectKey !== undefined || out.expectRetired !== undefined || out.allowTest) return null;
    if (out.expectStandby !== undefined || out.revocation !== undefined) return null;
    if (out.sums === undefined && out.tagStatement === undefined) return null;
  }
  if (out.expectRetired !== undefined && out.transition === undefined) return null;
  if (out.expectStandby !== undefined && out.revocation === undefined) return null;
  return out;
}

function readJson(path) {
  // the file must be exactly its canonical rendering (two-space indent, one final newline), which also refuses a
  // member name that appears twice: the same rule as verify_release_sums.py. ignoreBOM keeps a byte order mark in the
  // text (the decoder's default drops it), so a file that starts with one is refused, as verify_release_sums.py does
  let text, value;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(readFileSync(path));
    value = JSON.parse(text);
  } catch (error) {
    throw new Refused(`${path}: not a readable JSON file (${error.message})`);
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Refused(`${path}: not a JSON object`);
  if (JSON.stringify(value, null, 2) + "\n" !== text) throw new Refused(`${path}: not in its canonical form`);
  return value;
}

function exactMembers(value, names, where) {
  const have = Object.keys(value).sort();
  const want = [...names].sort();
  if (have.length !== want.length || have.some((n, i) => n !== want[i])) {
    throw new Refused(`${where}: members ${JSON.stringify(have)} are not exactly ${JSON.stringify(want)}`);
  }
}
function hex64(value, where) {
  if (typeof value !== "string" || !HEX64.test(value)) throw new Refused(`${where}: not 64 lower-case hex digits`);
  return value;
}
function hexN(value, size, where) {
  if (typeof value !== "string" || value.length !== size || !/^[0-9a-f]*$/.test(value)) throw new Refused(`${where}: not ${size} lower-case hex digits`);
  return value;
}
function calendarDate(date, where) {
  const match = typeof date === "string" ? /^(\d{4})-(\d{2})-(\d{2})$/.exec(date) : null;
  const day = new Date(0);
  if (match !== null) day.setUTCFullYear(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  if (match === null || Number(match[1]) < 1 || day.getUTCFullYear() !== Number(match[1]) || day.getUTCMonth() !== Number(match[2]) - 1 || day.getUTCDate() !== Number(match[3])) {
    throw new Refused(`${where}: date is not a calendar date YYYY-MM-DD`);
  }
  return date;
}
function b64(value, size, where) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) throw new Refused(`${where}: not base64`);
  const raw = Buffer.from(value, "base64");
  if (raw.length !== size || raw.toString("base64") !== value) throw new Refused(`${where}: not the canonical base64 of ${size} bytes`);
  return new Uint8Array(raw);
}

function digestList(signed, name, where) {
  // the signed bytes must be a digest list of the form its name says
  const width = DIGEST_LISTS[name];
  if (signed.length === 0 || signed[signed.length - 1] !== 0x0a) {
    throw new Refused(`${where}: not a digest list (it is empty or its last line has no newline)`);
  }
  const lines = Buffer.from(signed.subarray(0, signed.length - 1)).toString("latin1").split("\n");
  const names = new Set();
  for (const line of lines) {
    const match = /^([0-9a-f]+) {2}([A-Za-z0-9._+-]+)$/.exec(line);
    if (match === null || match[1].length !== width) {
      throw new Refused(`${where}: a line is not '<${width} lower-case hex digits>  <file name>': ${JSON.stringify(line.slice(0, 120))}`);
    }
    if (names.has(match[2])) throw new Refused(`${where}: names a file twice`);
    names.add(match[2]);
  }
}

function readSignature(sigPath, signedPath, signed, format) {
  const sig = readJson(sigPath);
  exactMembers(sig, SIG_MEMBERS, sigPath);
  if (sig.format !== format || sig.algorithm !== "ML-DSA-87" || sig.context !== "") {
    throw new Refused(`${sigPath}: not a ${format} ML-DSA-87 signature with the empty context`);
  }
  if (sig.signed_file !== basename(signedPath)) throw new Refused(`${sigPath}: signs '${sig.signed_file}', not '${basename(signedPath)}'`);
  const signedSha256 = sha256(signed);
  if (hex64(sig.signed_sha256, `${sigPath}: signed_sha256`) !== signedSha256) {
    throw new Refused(`${sigPath}: names SHA-256 ${sig.signed_sha256}, the file given is ${signedSha256}`);
  }
  const keySha256 = hex64(sig.key_sha256, `${sigPath}: key_sha256`);
  const signature = b64(sig.signature, SIGNATURE_BYTES, `${sigPath}: signature`);
  return { keySha256, signature };
}

function readKeys(keysPath) {
  const keys = readJson(keysPath);
  exactMembers(keys, ["format", "keys"], keysPath);
  if (!KEYS_FORMATS.includes(keys.format) || !Array.isArray(keys.keys) || keys.keys.length === 0) {
    throw new Refused(`${keysPath}: not a ${KEYS_FORMATS.join(" or ")} file with at least one key`);
  }
  const statuses = STATUSES[keys.format];
  const entries = new Map();
  keys.keys.forEach((entry, index) => {
    const where = `${keysPath}: keys[${index}]`;
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) throw new Refused(`${where}: not an object`);
    const status = entry.status;
    if (!statuses.includes(status)) throw new Refused(`${where}: status must be one of ${statuses.join(", ")} in ${keys.format}`);
    exactMembers(entry, status === "retired" ? [...KEY_MEMBERS, "signed_sha256"] : KEY_MEMBERS, where);
    if (entry.algorithm !== "ML-DSA-87") throw new Refused(`${where}: algorithm must be ML-DSA-87`);
    if (typeof entry.label !== "string" || !/^[\x20-\x7e]{1,200}$/.test(entry.label) || /["\\]/.test(entry.label)) {
      throw new Refused(`${where}: label is not 1 to 200 printable ASCII characters without quote or backslash`);
    }
    const raw = b64(entry.public_key, PUBLIC_KEY_BYTES, `${where}: public_key`);
    if (sha256(raw) !== hex64(entry.key_sha256, `${where}: key_sha256`)) throw new Refused(`${where}: key_sha256 is not the SHA-256 of public_key`);
    if (status === "retired") {
      const signed = entry.signed_sha256;
      if (!Array.isArray(signed) || signed.length === 0) throw new Refused(`${where}: signed_sha256 is not a list of at least one SHA-256`);
      signed.forEach((value, n) => hex64(value, `${where}: signed_sha256[${n}]`));
      if (new Set(signed).size !== signed.length) throw new Refused(`${where}: signed_sha256 names a digest list twice`);
    }
    if (entries.has(entry.key_sha256)) throw new Refused(`${keysPath}: the key ${entry.key_sha256} is listed twice`);
    entries.set(entry.key_sha256, { entry, raw });
  });
  return entries;
}

function verify(raw, signature, signed, what) {
  if (ml_dsa87.verify(signature, signed, raw, {}) !== true) throw new Refused(`the ML-DSA-87 signature does not verify over ${what}`);
}

function checkSums(a, entries) {
  const signed = new Uint8Array(readFileSync(a.sums));
  const signedSha256 = sha256(signed);
  const name = basename(a.sums);
  if (!Object.hasOwn(DIGEST_LISTS, name)) throw new Refused(`${a.sums}: a digest list is named ${Object.keys(DIGEST_LISTS).join(" or ")}`);
  const { keySha256, signature } = readSignature(a.signature, a.sums, signed, SIG_FORMAT);
  digestList(signed, name, a.sums);
  if (!entries.has(keySha256)) throw new Refused(`the key file lists no key ${keySha256} (the key the signature names)`);
  const { entry, raw } = entries.get(keySha256);
  const status = entry.status;
  if (status === "test" && !a.allowTest) {
    throw new Refused(`the signing key ${keySha256} is a test key (${entry.label}); a release is never signed by one`);
  }
  if (status === "standby") {
    throw new Refused(`the signing key ${keySha256} has the status standby (${entry.label}); it signs a release only once a key file lists it with the status release`);
  }
  if (status === "retired" && !entry.signed_sha256.includes(signedSha256)) {
    throw new Refused(`the signing key ${keySha256} is retired (${entry.label}) and did not sign this digest list (SHA-256 ${signedSha256}) before it was retired; a retired key signs no new release`);
  }
  if (a.expectKey !== undefined && keySha256 !== a.expectKey) throw new Refused(`the signing key is ${keySha256}, not the expected ${a.expectKey}`);
  if (a.releaseKey !== undefined) {
    if (keySha256 !== a.releaseKey) throw new Refused(`the signing key is ${keySha256}, not the release key ${a.releaseKey}`);
    if (status !== "release") throw new Refused(`the release key ${a.releaseKey} has the status ${status} in the key file, not release`);
    const others = [...entries].filter(([k, { entry: e }]) => ["release", "test"].includes(e.status) && k !== a.releaseKey).map(([k]) => k).sort();
    if (others.length > 0) throw new Refused(`the key file lists another release or test key beside the release key ${a.releaseKey}: ${others.join(", ")}`);
  }
  verify(raw, signature, signed, `${a.sums} (SHA-256 ${signedSha256})`);
  return { line: `PASS: ${a.sums} (SHA-256 ${signedSha256}) is signed with ML-DSA-87 by key ${keySha256} (${status}: ${entry.label})`, signer: keySha256 };
}

function checkTransition(a, entries) {
  const signed = new Uint8Array(readFileSync(a.transition));
  const statement = readJson(a.transition);
  exactMembers(statement, ["format", "algorithm", "retired_key_sha256", "new_key_sha256", "date"], a.transition);
  if (statement.format !== TRANSITION_FORMAT || statement.algorithm !== "ML-DSA-87") {
    throw new Refused(`${a.transition}: not a ${TRANSITION_FORMAT} statement about ML-DSA-87 keys`);
  }
  const retired = hex64(statement.retired_key_sha256, `${a.transition}: retired_key_sha256`);
  const created = hex64(statement.new_key_sha256, `${a.transition}: new_key_sha256`);
  if (retired === created) throw new Refused(`${a.transition}: the retired key and the new key are the same key`);
  const date = calendarDate(statement.date, a.transition);
  const { keySha256, signature } = readSignature(a.transitionSignature, a.transition, signed, TRANSITION_SIG_FORMAT);
  if (keySha256 !== retired) throw new Refused(`${a.transitionSignature}: the statement is signed by ${keySha256}, not by the retired key ${retired} it names`);
  // a v1 key file has no status retired, so it never lists the signer as retired
  if (!entries.has(retired) || entries.get(retired).entry.status !== "retired") {
    throw new Refused(`the key file does not list the statement's signer ${retired} with the status retired`);
  }
  const newStatuses = a.allowTest ? ["release", "test"] : ["release"];
  if (!entries.has(created) || !newStatuses.includes(entries.get(created).entry.status)) {
    throw new Refused(`the key file does not list the statement's new key ${created} with the status release`);
  }
  if (a.expectRetired !== undefined && retired !== a.expectRetired) throw new Refused(`the statement is signed by ${retired}, not the expected retired key ${a.expectRetired}`);
  if (a.expectKey !== undefined && created !== a.expectKey) throw new Refused(`the statement names the new key ${created}, not the expected ${a.expectKey}`);
  if (a.releaseKey !== undefined && created !== a.releaseKey) throw new Refused(`the statement names the new key ${created}, not the release key ${a.releaseKey}`);
  verify(entries.get(retired).raw, signature, signed, a.transition);
  return { line: `PASS: ${a.transition} is signed with ML-DSA-87 by the retired key ${retired}; it names the new release key ${created} (${date})`, created };
}

function git(repository, ...args) {
  return gitWith({}, repository, ...args);
}

function gitWith(options, repository, ...args) {
  // git's output, read without replace objects and without the caller's GIT_* settings
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")));
  const feed = options.input === undefined ? { stdio: ["ignore", "pipe", "pipe"] } : { input: options.input, stdio: ["pipe", "pipe", "pipe"] };
  try {
    return execFileSync("git", ["--no-replace-objects", "-C", repository, ...args], { env, ...feed, maxBuffer: options.maxBuffer ?? 1 << 24 });
  } catch (error) {
    const detail = error.stderr ? error.stderr.toString("utf-8").trim().slice(0, 200) : error.message;
    throw new Refused(`git ${args.join(" ")} failed in ${repository}: ${detail}`);
  }
}

function repositoryRefusal(repository) {
  // refuses a repository in which git would show other objects or another history than its objects hold: a ref under
  // refs/replace/ (any; git shows, and a checkout writes, the replacement), a grafts file (git walks other parents than
  // the commits name; a dangling symbolic link counts) or a shallow history (a clone made with --depth)
  const refs = git(repository, "for-each-ref", "--format=%(refname)", "refs/replace/").toString("utf-8").split(/\s+/).filter((ref) => ref !== "");
  if (refs.length > 0) {
    const names = refs.slice(0, 5).join(", ") + (refs.length > 5 ? " ..." : "");
    throw new Refused(`${repository} holds replace refs (${names}): git would show, and a checkout would write, other objects than the ones checked here; remove them (git replace -d) or check a new clone`);
  }
  // the grafts file is info/grafts in the common git folder; the path is built here, not resolved by git, so that a
  // symbolic link there is seen even when it leads nowhere
  const out = git(repository, "rev-parse", "--path-format=absolute", "--git-common-dir").toString("utf-8");
  const common = out.endsWith("\n") ? out.slice(0, -1) : out;
  if (common === "" || common.includes("\n") || !isAbsolute(common)) throw new Refused(`the git folder of ${repository} could not be read`);
  const grafts = join(common, "info", "grafts");
  let present = true;
  try {
    lstatSync(grafts);
  } catch (error) {
    if (error.code !== "ENOENT" && error.code !== "ENOTDIR") throw new Refused(`the grafts file of ${repository} could not be looked for (${error.code})`);
    present = false;
  }
  if (present) throw new Refused(`${repository} has a grafts file (${grafts}): git would walk other parents than the commits name; remove it or check a new clone`);
  if (git(repository, "rev-parse", "--is-shallow-repository").toString("utf-8") !== "false\n") {
    throw new Refused(`${repository} is a shallow clone (its history is cut): fetch the whole history (git fetch --unshallow) or check a full clone`);
  }
}

function treeSha384(repository, commit) {
  // requisition-tree-sha384/v1 of the commit's tree (TREE_SHA384_DOMAIN above), from the blobs' bytes
  const listing = gitWith({ maxBuffer: TREE_BYTES_MAX }, repository, "ls-tree", "-r", "-z", "--full-tree", "--end-of-options", commit);
  if (listing.length > 0 && listing[listing.length - 1] !== 0) throw new Refused(`git ls-tree of ${commit}: its listing does not end in a NUL byte`);
  const entries = [];
  let at = 0;
  while (at < listing.length) {
    const end = listing.indexOf(0, at);
    const item = listing.subarray(at, end);
    at = end + 1;
    const tab = item.indexOf(9);
    const fields = tab === -1 ? [] : item.subarray(0, tab).toString("latin1").split(" ");
    const path = tab === -1 ? Buffer.alloc(0) : item.subarray(tab + 1);
    if (fields.length !== 3 || path.length === 0 || !/^[0-9a-f]{40}$/.test(fields[2])) {
      throw new Refused(`git ls-tree of ${commit}: an entry of an unknown form: ${JSON.stringify(item.subarray(0, 80).toString("latin1"))}`);
    }
    const [mode, kind, blob] = fields;
    if (!TREE_MODES.has(mode) || kind !== "blob") {
      throw new Refused(`the tree of ${commit} holds ${JSON.stringify(path.toString("utf-8"))} with the mode ${mode}; only 100644, 100755 and 120000 are read (a submodule, mode 160000, is refused)`);
    }
    entries.push({ path, mode, blob });
  }
  entries.sort((x, y) => Buffer.compare(x.path, y.path));
  for (let i = 1; i < entries.length; i++) {
    if (Buffer.compare(entries[i - 1].path, entries[i].path) === 0) throw new Refused(`git ls-tree of ${commit}: a path appears twice`);
  }
  const out = entries.length === 0 ? Buffer.alloc(0)
    : gitWith({ input: entries.map((e) => e.blob + "\n").join(""), maxBuffer: TREE_BYTES_MAX }, repository, "cat-file", "--batch");
  const digest = createHash("sha384").update(TREE_SHA384_DOMAIN);
  let pos = 0;
  for (const { path, mode, blob } of entries) {
    const end = out.indexOf(10, pos);
    const header = end === -1 ? [] : out.subarray(pos, end).toString("latin1").split(" ");
    if (header.length !== 3 || header[0] !== blob || header[1] !== "blob" || !/^[0-9]+$/.test(header[2])) {
      throw new Refused(`git cat-file --batch did not give the blob ${blob} (${JSON.stringify(path.toString("utf-8"))})`);
    }
    const size = Number(header[2]);
    const data = out.subarray(end + 1, end + 1 + size);
    if (data.length !== size || out[end + 1 + size] !== 10) throw new Refused(`git cat-file --batch gave a short blob ${blob} (${JSON.stringify(path.toString("utf-8"))})`);
    pos = end + 2 + size;
    digest.update(Buffer.concat([Buffer.from(`${mode} `, "latin1"), path, Buffer.from([0]), createHash("sha384").update(data).digest()]));
  }
  if (pos !== out.length) throw new Refused(`git cat-file --batch gave more than the blobs of ${commit}`);
  return digest.digest("hex");
}

function tagStatement(repository, tag) {
  // the statement the release key signs for the tag refs/tags/<tag> of the repository, in its canonical form
  if (!TAG_NAME.test(tag) || tag.includes("..")) throw new Refused(`the tag name ${JSON.stringify(tag)} is not v<version>`);
  repositoryRefusal(repository);
  const tagObject = git(repository, "rev-parse", "--verify", "--end-of-options", `refs/tags/${tag}`).toString().trim();
  hexN(tagObject, 40, `refs/tags/${tag}`);
  const kind = git(repository, "cat-file", "-t", tagObject).toString().trim();
  if (kind !== "tag") throw new Refused(`refs/tags/${tag} is a ${kind}, not an annotated tag object`);
  const content = git(repository, "cat-file", "tag", tagObject);
  const id = createHash("sha1").update(Buffer.concat([Buffer.from(`tag ${content.length}\0`), content])).digest("hex");
  if (id !== tagObject) throw new Refused(`the content git gives for the tag object ${tagObject} is not that object's`);
  const end = content.indexOf("\n\n");
  const lines = (end === -1 ? content : content.subarray(0, end)).toString("latin1").split("\n");
  const match = /^object ([0-9a-f]{40})$/.exec(lines[0]);
  if (match === null || lines[1] !== "type commit" || lines[2] !== `tag ${tag}`) {
    throw new Refused(`the tag object ${tagObject} does not name a commit under the name ${tag}`);
  }
  const commit = match[1];
  if (git(repository, "cat-file", "-t", commit).toString().trim() !== "commit") throw new Refused(`the tag object ${tagObject} names ${commit}, which is not a commit`);
  const tree = git(repository, "rev-parse", "--verify", "--end-of-options", `${commit}^{tree}`).toString().trim();
  hexN(tree, 40, `the tree of ${commit}`);
  const statement = { format: TAG_FORMAT, tag, tag_object: tagObject, tag_object_sha384: createHash("sha384").update(content).digest("hex"), commit, tree, tree_sha384: treeSha384(repository, commit) };
  return Buffer.from(JSON.stringify(statement, null, 2) + "\n", "utf-8");
}

function checkTag(a, entries) {
  const signed = new Uint8Array(readFileSync(a.tagStatement));
  const statement = readJson(a.tagStatement);
  exactMembers(statement, TAG_MEMBERS, a.tagStatement);
  if (statement.format !== TAG_FORMAT) throw new Refused(`${a.tagStatement}: not a ${TAG_FORMAT} statement`);
  for (const [name, size] of [["tag_object", 40], ["tag_object_sha384", 96], ["commit", 40], ["tree", 40], ["tree_sha384", 96]]) {
    hexN(statement[name], size, `${a.tagStatement}: ${name}`);
  }
  if (statement.tag !== a.tag) throw new Refused(`${a.tagStatement}: names the tag ${JSON.stringify(statement.tag)}, not ${JSON.stringify(a.tag)}`);
  const repository = a.repository ?? ".";
  const expected = tagStatement(repository, a.tag);
  if (!expected.equals(Buffer.from(signed))) {
    const have = JSON.parse(expected.toString("utf-8"));
    const differ = TAG_MEMBERS.filter((name) => statement[name] !== have[name]).sort();
    throw new Refused(`${a.tagStatement}: does not describe the tag ${a.tag} of ${repository} (it differs in ${differ.join(", ") || "its bytes"})`);
  }
  for (const [name, value] of [["tag_object", a.expectTagObject], ["commit", a.expectCommit], ["tree", a.expectTree]]) {
    if (value !== undefined && statement[name] !== value) {
      throw new Refused(`${a.tagStatement}: names the ${name.replace("_", " ")} ${statement[name]}, not the expected ${value} (the object resolved before the checks)`);
    }
  }
  const { keySha256, signature } = readSignature(a.tagSignature, a.tagStatement, signed, TAG_SIG_FORMAT);
  if (!entries.has(keySha256)) throw new Refused(`the key file lists no key ${keySha256} (the key the tag's signature names)`);
  const { entry, raw } = entries.get(keySha256);
  const status = entry.status;
  if (status === "test" && !a.allowTest) throw new Refused(`the tag's signing key ${keySha256} is a test key (${entry.label}); a release is never signed by one`);
  if (status === "standby" || status === "retired") {
    throw new Refused(`the tag's signing key ${keySha256} has the status ${status} (${entry.label}); a release tag is signed by the release key`);
  }
  if (a.expectKey !== undefined && keySha256 !== a.expectKey) throw new Refused(`the tag's signing key is ${keySha256}, not the expected ${a.expectKey}`);
  if (a.releaseKey !== undefined) {
    if (keySha256 !== a.releaseKey) throw new Refused(`the tag's signing key is ${keySha256}, not the release key ${a.releaseKey}`);
    if (status !== "release") throw new Refused(`the release key ${a.releaseKey} has the status ${status} in the key file, not release`);
    const others = [...entries].filter(([k, { entry: e }]) => ["release", "test"].includes(e.status) && k !== a.releaseKey).map(([k]) => k).sort();
    if (others.length > 0) throw new Refused(`the key file lists another release or test key beside the release key ${a.releaseKey}: ${others.join(", ")}`);
  }
  verify(raw, signature, signed, `${a.tagStatement} (the tag ${a.tag})`);
  return {
    line: `PASS: ${a.tagStatement} (the tag ${a.tag}, tag object ${statement.tag_object}, commit ${statement.commit}, tree ${statement.tree}) is signed with ML-DSA-87 by key ${keySha256} (${status}: ${entry.label})`,
    signer: keySha256,
  };
}

function checkRevocation(a, entries) {
  const signed = new Uint8Array(readFileSync(a.revocation));
  const statement = readJson(a.revocation);
  exactMembers(statement, ["format", "algorithm", "revoked_key_sha256", "standby_key_sha256", "date"], a.revocation);
  if (statement.format !== REVOCATION_FORMAT || statement.algorithm !== "ML-DSA-87") {
    throw new Refused(`${a.revocation}: not a ${REVOCATION_FORMAT} statement about ML-DSA-87 keys`);
  }
  const revoked = hex64(statement.revoked_key_sha256, `${a.revocation}: revoked_key_sha256`);
  const standby = hex64(statement.standby_key_sha256, `${a.revocation}: standby_key_sha256`);
  if (revoked === standby) throw new Refused(`${a.revocation}: the revoked key and the standby key are the same key`);
  const date = calendarDate(statement.date, a.revocation);
  const { keySha256, signature } = readSignature(a.revocationSignature, a.revocation, signed, REVOCATION_SIG_FORMAT);
  if (keySha256 !== standby) throw new Refused(`${a.revocationSignature}: the statement is signed by ${keySha256}, not by the standby key ${standby} it names`);
  if (!entries.has(standby) || entries.get(standby).entry.status !== "standby") {
    throw new Refused(`the key file does not list the statement's signer ${standby} with the status standby`);
  }
  const revokedStatuses = a.allowTest ? ["release", "test"] : ["release"];
  if (!entries.has(revoked) || !revokedStatuses.includes(entries.get(revoked).entry.status)) {
    throw new Refused(`the key file does not list the revoked key ${revoked} with the status release`);
  }
  if (a.expectStandby !== undefined && standby !== a.expectStandby) throw new Refused(`the statement is signed by ${standby}, not the expected standby key ${a.expectStandby}`);
  verify(entries.get(standby).raw, signature, signed, a.revocation);
  return { line: `PASS: ${a.revocation} is signed with ML-DSA-87 by the standby key ${standby}; it revokes the release key ${revoked} (${date})`, revoked };
}

function check(a) {
  const entries = readKeys(a.keys);
  const lines = [];
  const signers = []; // [what, key]: each must be the transition statement's new key, and none the revoked key
  if (a.tagStatement !== undefined) { // the tag first
    const tag = checkTag(a, entries);
    lines.push(tag.line);
    signers.push([a.tagStatement, tag.signer]);
  }
  if (a.sums !== undefined) {
    const sums = checkSums(a, entries);
    lines.push(sums.line);
    signers.push([a.sums, sums.signer]);
  }
  if (a.transition !== undefined) {
    const transition = checkTransition(a, entries);
    // the statement is what ties a tag or a digest list to the key trusted before: their signer must be its new key
    for (const [what, signer] of signers) {
      if (signer !== transition.created) throw new Refused(`${what} is signed by ${signer}, not by the new key ${transition.created} that the transition statement names`);
    }
    lines.push(transition.line);
    signers.push([`${a.transition} (its new key)`, transition.created]);
  } else if (a.releaseKey !== undefined && [...entries.values()].some(({ entry }) => entry.status === "retired")) {
    throw new Refused(`${a.keys}: lists a retired key, and no transition statement is given (--transition): a retired key's signed statement must name the release key ${a.releaseKey}`);
  }
  if (a.revocation !== undefined) {
    const revocation = checkRevocation(a, entries);
    for (const [what, signer] of signers) {
      if (signer === revocation.revoked) throw new Refused(`${what}: its key ${revocation.revoked} is revoked by ${a.revocation}`);
    }
    lines.push(revocation.line);
  }
  return lines.join("\n");
}

const args = parseArgs(process.argv.slice(2));
if (args === null) {
  console.error("usage: verify-release-sums.mjs --keys F [--tag-statement F --tag-signature F --tag vV [--repository DIR] [--expect-tag-object OID] [--expect-commit OID] [--expect-tree OID]] [--sums F --signature F] [--transition F --transition-signature F] [--revocation F --revocation-signature F] [--expect-key HEX] [--expect-retired-key HEX] [--expect-standby-key HEX] [--allow-test-keys] [--release-key HEX]");
  process.exit(2);
}
try {
  console.log(check(args));
} catch (error) {
  if (!(error instanceof Refused) && error?.code === undefined) throw error;
  console.log(`FAIL: ${error.message}`);
  process.exit(1);
}
