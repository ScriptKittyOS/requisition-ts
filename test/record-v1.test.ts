// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// RECORD VERSION 1 (src/v1.ts, verifyRecord's floor and v1Keys): every case of test/vectors/record_v1_reader_vectors.v1.json
// (a byte copy of the issuing system's vector file, pinned below) is judged by verifyRecord, and its answer is the kit
// verifier's that the case states: a refusal the same first code, a usage answer (no floor, a floor that is neither nss
// nor commercial) an Error thrown before anything is judged, a pass ok. The records are the ones the issuing system's
// lab path wrote (two worlds: the provider signer on the commercial floor, the kms signer on nss); the mutations are
// applied as the vector file's builder states them. Then the binding over the same real records: each record that binds
// the act passes with `expect` (the world's arguments and act type) and fails act_hash_mismatch with other arguments;
// an approval and an enrolment bind none. Then THE FAMILY and THE AUTHORITY GROUP (src/v1.ts): every forged record of the
// vector file (records the issuing system never writes, signed by its keys, and refused by the kit's verifier as well: an
// authority group changed one way, an evidence record given a member of it, a record of another kind, schema or profile)
// is refused with its class's code, lab-verify's; and v1GroupFault gives the issuing system's own answer on every group
// of the file's bank (authority_groups).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { KeyRegistry } from "../src/keys.ts";
import { verifyRecord } from "../src/verify.ts";
import { VECTORS } from "./support/vectors.ts";

const VECTOR_FILE = join(VECTORS, "record_v1_reader_vectors.v1.json");
const doc = JSON.parse(readFileSync(VECTOR_FILE, "utf8"));
const BINDS = ["statement", "decision_allow", "decision_deny", "use", "outcome"];

test("the vector file is the pinned copy", () => {
  assert.equal(createHash("sha256").update(readFileSync(VECTOR_FILE)).digest("hex"), "34b66b927ad1d623ca1a2fa8c03ef0f384f8b4acf07b8a77336a1f415e9b6730");
  assert.equal(doc.cases.length, 509);
  assert.equal(Object.values<any>(doc.worlds).reduce((n, w) => n + Object.keys(w.forged_records).length, 0), 72);
  assert.equal(doc.authority_groups.length, 318);
});

const CLASS_CODE: Record<string, string> = { group: "lab_authority_group_inconsistent", family: "lab_record_family_unsupported" };

test("every forged record, which the kit refuses as well, is refused with its class's code; the real records pass", () => {
  const wrong: string[] = [];
  let seen = 0;
  for (const [name, world] of Object.entries<any>(doc.worlds)) {
    const options = { v1Keys: world.keys, floor: world.floor, at: "2027-01-01T00:00:00Z" };
    for (const [forged, entry] of Object.entries<any>(world.forged_records)) {
      seen += 1;
      const want = CLASS_CODE[forged.split("__")[0]];
      assert.equal(entry.reader.code, want, forged);
      assert.deepEqual(entry.expect, { answer: "refuse", ...entry.reader }, forged);
      const res = verifyRecord({ record: entry.record }, options);
      if (res.ok || JSON.stringify(res.codes) !== JSON.stringify([want])) wrong.push(`${name} ${forged}: ${res.codes.join(",")}`);
      // with the expected act too: the rule is the refusal whatever else is asked
      const bound = verifyRecord({ record: entry.record }, { ...options, expect: { actType: world.act_type, args: world.args } });
      if (bound.ok || !bound.codes.includes(want)) wrong.push(`${name} ${forged} (bound): ${bound.codes.join(",")}`);
    }
  }
  assert.equal(seen, 72);
  assert.deepEqual(wrong, []);
});

test("the authority group's rule gives the issuing system's answer on every group of the bank", async () => {
  const v1: any = await import("../src/v1.ts");
  assert.equal(typeof v1.v1GroupFault, "function");
  const wrong = doc.authority_groups.filter((g: any) => (v1.v1GroupFault(g.group) === null) !== g.consistent).map((g: any) => g.name);
  assert.deepEqual(wrong, []);
  assert.deepEqual([...new Set(doc.authority_groups.map((g: any) => g.consistent))].sort(), [false, true]);
  // the kinds are a closed list of twelve, and every real record is of one
  assert.equal(new Set(v1.V1_KINDS).size, 12);
  for (const world of Object.values<any>(doc.worlds)) {
    for (const record of Object.values<any>(world.records)) assert.ok(v1.V1_KINDS.includes(JSON.parse(record.signed_payload).receipt_type));
  }
});

function walk(value: any, path: (string | number)[]): [any, string | number] {
  for (const step of path.slice(0, -1)) value = value[step];
  return [value, path[path.length - 1]];
}

/** The vector file's MUTATIONS, applied in order to a deep copy. */
export function apply(value: unknown, ops: any[]): any {
  const out: any = structuredClone(value);
  for (const op of ops) {
    const [kind] = op;
    if (kind === "set") {
      const [parent, last] = walk(out, op[1]);
      parent[last] = structuredClone(op[2]);
    } else if (kind === "del") {
      const [parent, last] = walk(out, op[1]);
      if (Array.isArray(parent)) parent.splice(last as number, 1);
      else delete parent[last];
    } else if (kind === "insert") {
      const [parent, last] = walk(out, op[1]);
      parent.splice(last as number, 0, structuredClone(op[2]));
    } else if (kind === "flip") {
      const [parent, last] = walk(out, op[1]);
      const raw = Buffer.from(parent[last], "base64");
      raw[op[2]] ^= 1;
      parent[last] = raw.toString("base64");
    } else if (kind === "trim") {
      const [parent, last] = walk(out, op[1]);
      const raw = Buffer.from(parent[last], "base64");
      parent[last] = raw.subarray(0, raw.length - op[2]).toString("base64");
    } else if (kind === "replace") {
      const [parent, last] = walk(out, op[1]);
      assert.ok(parent[last].includes(op[2]), JSON.stringify(op));
      parent[last] = parent[last].replace(op[2], () => op[3]);
    } else if (kind === "rehash") {
      out.receipt_hash = createHash("sha384").update(Buffer.from(out.signed_payload, "utf8")).digest("hex");
    } else if (kind === "fingerprint") {
      const entry = out.entries[op[1]];
      entry.public_key_fingerprint = createHash("sha384").update(Buffer.from(entry.public_key, "base64")).digest("hex");
    } else throw new Error(`unknown mutation ${kind}`);
  }
  return out;
}

test("every case: verifyRecord answers what the kit's verifier of version 1 answered", () => {
  const wrong: string[] = [];
  for (const c of doc.cases) {
    const world = doc.worlds[c.world];
    const record = apply(world.records[c.record], c.record_ops);
    const v1Keys = apply(world.keys, c.key_ops);
    const options = { v1Keys, at: c.at, ...(c.floor === null ? {} : { floor: c.floor }) };
    if (c.expect.exit === 2) {
      assert.throws(() => verifyRecord({ record }, options), /floor/, c.id);
      continue;
    }
    const res = verifyRecord({ record }, options);
    const got = res.ok ? null : res.codes[0];
    const want = c.expect.code;
    if (got !== want || res.ok !== (c.expect.answer === "pass")) wrong.push(`${c.id}: ${got} (kit: ${want})`);
  }
  assert.deepEqual(wrong, []);
});

test("the real records bind the world's act; an approval and an enrolment bind none", () => {
  for (const [name, world] of Object.entries<any>(doc.worlds)) {
    for (const [kind, record] of Object.entries<any>(world.records)) {
      const options = { v1Keys: world.keys, floor: world.floor, at: "2027-01-01T00:00:00Z" };
      const bound = verifyRecord({ record }, { ...options, expect: { actType: world.act_type, args: world.args } });
      const other = verifyRecord({ record }, { ...options, expect: { actType: world.act_type, args: { ...world.args, session: "another" } } });
      if (BINDS.includes(kind)) {
        assert.equal(bound.ok, true, `${name} ${kind}: ${bound.failures}`);
        assert.equal(bound.binding, "ok");
        assert.equal(bound.pq, "checked");
        assert.equal(bound.lab, false);
        assert.deepEqual(other.codes, ["act_hash_mismatch"], `${name} ${kind}`);
      } else {
        assert.deepEqual(bound.codes, ["act_hash_mismatch", "act_hash_mismatch"].slice(0, bound.codes.length), `${name} ${kind}`);
        assert.equal(bound.ok, false);
      }
      assert.equal(verifyRecord({ record }, options).ok, true, `${name} ${kind}`);
    }
    assert.equal(verifyRecord({ record: world.records.outcome }, { v1Keys: world.keys, floor: world.floor }).outcomeNote !== null, true);
  }
});

test("a record of version 1 needs its floor and its key file; a record of version 0 refuses a floor", () => {
  const world = doc.worlds.commercial;
  assert.throws(() => verifyRecord({ record: world.records.statement }, { floor: "commercial" }), /v1Keys/);
  assert.throws(() => verifyRecord({ record: world.records.statement }, { v1Keys: world.keys, floor: "fips" }), /floor/);
  assert.throws(() => verifyRecord({ record: world.records.statement }, { v1Keys: world.keys, floor: "nss", at: "2027-01-01" }), /at must be/);
  const v0 = world.export.records[0];
  assert.equal("signatures" in v0, false);
  assert.throws(() => verifyRecord({ record: v0 }, { keys: KeyRegistry.fromBytes(JSON.stringify(world.lab_keys), { acceptSigners: null }), floor: "nss" }), /version 0/);
});

test("a co-signature given with a record of version 1 is refused", () => {
  const world = doc.worlds.commercial;
  const record = world.records.statement;
  const cos = { signature: "AAAA", key_id: "k", signed_payload: record.signed_payload, receipt_hash: record.receipt_hash };
  const res = verifyRecord({ record, cosignature: cos }, { v1Keys: world.keys, floor: "commercial" });
  assert.deepEqual(res.codes, ["cosignature_invalid"]);
});

test("ECDSA P-384: the real line verifies; high S is accepted (no low-S rule); r or s out of range is not", async () => {
  const { p384Verify } = await import("../src/v1.ts");
  const world = doc.worlds.commercial;
  const record = world.records.statement;
  const line = record.signatures.find((l: any) => l.algorithm === "ecdsa_p384");
  const entry = world.keys.entries.find((e: any) => e.key_id === line.key_id);
  const sig = Buffer.from(line.signature, "base64"), key = Buffer.from(entry.public_key, "base64");
  const msg = Buffer.from(record.signed_payload, "utf8");
  assert.equal(p384Verify(sig, msg, key), true);
  const n = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
  const s = BigInt("0x" + sig.subarray(48).toString("hex"));
  const high = Buffer.concat([sig.subarray(0, 48), Buffer.from((n - s).toString(16).padStart(96, "0"), "hex")]);
  assert.equal(p384Verify(high, msg, key), true);
  const big = Buffer.concat([sig.subarray(0, 48), Buffer.from((s + n).toString(16).padStart(96, "0").slice(-96), "hex")]);
  assert.equal(p384Verify(big, msg, key), false);
  assert.equal(p384Verify(sig, Buffer.concat([msg, Buffer.from(" ")]), key), false);
});

// THE KEY RULE OF VERSION 1 over two entries that hold one key, each with a fault: the first refusal in the rule's order,
// whichever entry gives it. The answers are the kit verifier's (measured there over the same constructions).
const KEY_FAULTS: Record<string, Record<string, string>> = {
  revoked: { status: "revoked", status_changed_at: "2026-01-01T00:00:00Z" },
  status_unusable: { status: "paused" },
  window_unreadable: { valid_from: "the first of January" },
  not_valid_at_signing: { valid_from: "2030-01-01T00:00:00Z" },
  verification_ended: { verify_until: "2026-06-01T00:00:00Z" },
};
const KIT_ANSWERS: Record<string, string> = {
  "revoked+status_unusable": "key_revoked", "revoked+window_unreadable": "key_revoked",
  "revoked+not_valid_at_signing": "key_revoked", "revoked+verification_ended": "key_revoked",
  "status_unusable+revoked": "key_revoked", "status_unusable+window_unreadable": "key_status_unusable",
  "status_unusable+not_valid_at_signing": "key_status_unusable", "status_unusable+verification_ended": "key_status_unusable",
  "window_unreadable+revoked": "key_revoked", "window_unreadable+status_unusable": "key_status_unusable",
  "window_unreadable+not_valid_at_signing": "key_window_unreadable", "window_unreadable+verification_ended": "key_window_unreadable",
  "not_valid_at_signing+revoked": "key_revoked", "not_valid_at_signing+status_unusable": "key_status_unusable",
  "not_valid_at_signing+window_unreadable": "key_window_unreadable", "not_valid_at_signing+verification_ended": "key_window_unreadable",
  "verification_ended+revoked": "key_revoked", "verification_ended+status_unusable": "key_status_unusable",
  "verification_ended+window_unreadable": "key_window_unreadable", "verification_ended+not_valid_at_signing": "key_window_unreadable",
};

test("the key rule takes the first refusal of a key held by two entries, as the kit does", () => {
  const world = doc.worlds.commercial;
  const wrong: string[] = [];
  for (const [pair, want] of Object.entries(KIT_ANSWERS)) {
    const [first, second] = pair.split("+");
    const keys: any = structuredClone(world.keys);
    const entry = keys.entries.find((e: any) => e.algorithm === "mldsa87");
    const twin = { ...entry, key_id: entry.key_id + "_twin", ...KEY_FAULTS[second] };
    Object.assign(entry, KEY_FAULTS[first]);
    keys.entries.push(twin);
    const res = verifyRecord({ record: world.records.statement }, { v1Keys: keys, floor: world.floor, at: "2027-01-01T00:00:00Z" });
    if (res.codes[0] !== want) wrong.push(`${pair}: ${res.codes.join(",")} (kit: ${want})`);
  }
  assert.deepEqual(wrong, []);
});
