// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Checks the post-quantum signature on a release's list of digests, with the ML-DSA verifier this package already
// depends on (@noble/post-quantum, the exact version in package-lock.json). The same checks, in the same order, as
// verify_release_sums.py in the offline verifier kit (Requisition-Offline-Verifier), which states the file formats.
// Offline: opens no network connection.
//   node verify-release-sums.mjs --sums RELEASE-SHA256SUMS --signature RELEASE-SHA256SUMS.mldsa87.json \
//       --keys RELEASE-KEYS.json [--expect-key KEY_SHA256] [--allow-test-keys] [--release-key KEY_SHA256]
// --release-key is the release workflow's check (its publish job passes the release environment's variable
// RELEASE_MLDSA87_KEY_SHA256, held outside the repository): the signature is by that key, and the key file lists exactly
// that one key, with the status "release". It is a usage error beside --expect-key or --allow-test-keys.
// Exit status: 0 the signature verifies; 1 it does not (or a file is not of the stated form); 2 usage.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const SIG_FORMAT = "requisition-release-sums-signature/v1";
const KEYS_FORMAT = "requisition-release-keys/v1";
const PUBLIC_KEY_BYTES = 2592;
const SIGNATURE_BYTES = 4627;

class Refused extends Error {}
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function parseArgs(argv) {
  const out = { allowTest: false };
  const names = { "--sums": "sums", "--signature": "signature", "--keys": "keys", "--expect-key": "expectKey", "--release-key": "releaseKey" };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--allow-test-keys") out.allowTest = true;
    else if (names[argv[i]] && i + 1 < argv.length && out[names[argv[i]]] === undefined) out[names[argv[i++]]] = argv[i];
    else return null;
  }
  if (!out.sums || !out.signature || !out.keys) return null;
  if (out.expectKey !== undefined && !/^[0-9a-f]{64}$/.test(out.expectKey)) return null;
  if (out.releaseKey !== undefined && (!/^[0-9a-f]{64}$/.test(out.releaseKey) || out.expectKey !== undefined || out.allowTest)) return null;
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
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) throw new Refused(`${where}: not 64 lower-case hex digits`);
  return value;
}
function b64(value, size, where) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) throw new Refused(`${where}: not base64`);
  const raw = Buffer.from(value, "base64");
  if (raw.length !== size || raw.toString("base64") !== value) throw new Refused(`${where}: not the canonical base64 of ${size} bytes`);
  return new Uint8Array(raw);
}

function check(a) {
  const signed = new Uint8Array(readFileSync(a.sums));
  const signedSha256 = sha256(signed);
  const sig = readJson(a.signature);
  exactMembers(sig, ["format", "algorithm", "context", "signed_file", "signed_sha256", "key_sha256", "signature"], a.signature);
  if (sig.format !== SIG_FORMAT || sig.algorithm !== "ML-DSA-87" || sig.context !== "") {
    throw new Refused(`${a.signature}: not a ${SIG_FORMAT} ML-DSA-87 signature with the empty context`);
  }
  if (sig.signed_file !== basename(a.sums)) throw new Refused(`${a.signature}: signs '${sig.signed_file}', not '${basename(a.sums)}'`);
  if (hex64(sig.signed_sha256, `${a.signature}: signed_sha256`) !== signedSha256) {
    throw new Refused(`${a.signature}: names SHA-256 ${sig.signed_sha256}, the file given is ${signedSha256}`);
  }
  const keySha256 = hex64(sig.key_sha256, `${a.signature}: key_sha256`);
  const signature = b64(sig.signature, SIGNATURE_BYTES, `${a.signature}: signature`);

  const keys = readJson(a.keys);
  exactMembers(keys, ["format", "keys"], a.keys);
  if (keys.format !== KEYS_FORMAT || !Array.isArray(keys.keys) || keys.keys.length === 0) {
    throw new Refused(`${a.keys}: not a ${KEYS_FORMAT} file with at least one key`);
  }
  let found = null;
  keys.keys.forEach((entry, index) => {
    const where = `${a.keys}: keys[${index}]`;
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) throw new Refused(`${where}: not an object`);
    exactMembers(entry, ["algorithm", "status", "label", "key_sha256", "public_key"], where);
    if (entry.algorithm !== "ML-DSA-87" || !["release", "test"].includes(entry.status)) {
      throw new Refused(`${where}: algorithm must be ML-DSA-87 and status release or test`);
    }
    if (typeof entry.label !== "string" || !/^[\x20-\x7e]{1,200}$/.test(entry.label) || /["\\]/.test(entry.label)) {
      throw new Refused(`${where}: label is not 1 to 200 printable ASCII characters without quote or backslash`);
    }
    const raw = b64(entry.public_key, PUBLIC_KEY_BYTES, `${where}: public_key`);
    if (sha256(raw) !== hex64(entry.key_sha256, `${where}: key_sha256`)) throw new Refused(`${where}: key_sha256 is not the SHA-256 of public_key`);
    if (entry.key_sha256 === keySha256) {
      if (found !== null) throw new Refused(`${a.keys}: the key ${keySha256} is listed twice`);
      found = { entry, raw };
    }
  });
  if (found === null) throw new Refused(`${a.keys}: lists no key ${keySha256} (the key the signature names)`);
  if (found.entry.status === "test" && !a.allowTest) {
    throw new Refused(`the signing key ${keySha256} is a test key (${found.entry.label}); a release is never signed by one`);
  }
  if (a.expectKey !== undefined && keySha256 !== a.expectKey) throw new Refused(`the signing key is ${keySha256}, not the expected ${a.expectKey}`);
  if (a.releaseKey !== undefined) {
    if (keySha256 !== a.releaseKey) throw new Refused(`the signing key is ${keySha256}, not the release key ${a.releaseKey}`);
    // its status is release: a test key was refused above, and --allow-test-keys is refused beside this option
    if (keys.keys.length !== 1) throw new Refused(`${a.keys}: does not list exactly the one release key ${a.releaseKey} (it lists ${keys.keys.length} keys)`);
  }
  if (ml_dsa87.verify(signature, signed, found.raw, {}) !== true) {
    throw new Refused(`the ML-DSA-87 signature does not verify over ${a.sums} (SHA-256 ${signedSha256})`);
  }
  return `PASS: ${a.sums} (SHA-256 ${signedSha256}) is signed with ML-DSA-87 by key ${keySha256} (${found.entry.status}: ${found.entry.label})`;
}

const args = parseArgs(process.argv.slice(2));
if (args === null) {
  console.error("usage: verify-release-sums.mjs --sums F --signature F --keys F [--expect-key HEX] [--allow-test-keys] [--release-key HEX]");
  process.exit(2);
}
try {
  console.log(check(args));
} catch (error) {
  if (!(error instanceof Refused) && error?.code === undefined) throw error;
  console.log(`FAIL: ${error.message}`);
  process.exit(1);
}
