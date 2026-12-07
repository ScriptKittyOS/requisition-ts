// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The caller credential in the server's form only (as requisition-aws's client reads it): Requisition mints
// rqc_<16 lower-case hex>_<64 lower-case hex>_<8 lower-case hex> and reads no other, so a value outside that form (a
// trailing CR or LF from a credential file or a pasted secret, above all) is refused when the Client is built, by one
// fixed text that names the form, never the value. And a header value an HTTP upstream is given at construction is
// refused there when fetch would refuse it (NUL, CR, LF): fetch's own refusal carries the value in its message.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { CREDENTIAL_REFUSED, Client, credentialWellFormed } from "../src/client.ts";
import { HttpUpstream } from "../src/mcp/upstream.ts";
import { syntheticCredential } from "./support/fake-requisition.ts";

const GOOD = syntheticCredential("credential-form-test");

/** GENERATED: values outside the form (each differs from a well-formed one in one way). */
function offForm(good: string): string[] {
  const [, pub, secret, crc] = good.split("_") as [string, string, string, string];
  const out = ["\n", "\r", "\r\n", " ", "\t", "\0", "\v", "\u0085", " "].map((t) => good + t);
  out.push(...["\n", " ", "﻿"].map((l) => l + good));
  out.push(...[4, 21, 50].map((i) => good.slice(0, i) + "\r\n" + good.slice(i)));
  out.push("", "rqc_", "rqc_x", "rqc_test_credential", good.toUpperCase(), "RQC" + good.slice(3), "rqx" + good.slice(3));
  out.push(`rqc_${pub.slice(0, -1)}_${secret}_${crc}`, `rqc_${pub}0_${secret}_${crc}`, `rqc_${pub}_${secret.slice(0, -1)}_${crc}`,
    `rqc_${pub}_${secret}_${crc}0`, `rqc_${pub}-${secret}_${crc}`, `rqc_${pub}_${secret}`);
  for (const at of [4, 25, good.length - 1]) for (const ch of ["g", "A", "٠", "０", "é"]) out.push(good.slice(0, at) + ch + good.slice(at + 1));
  return out;
}

test("the form is the server's and only it (generated values outside it)", () => {
  assert.equal(credentialWellFormed(GOOD), true);
  assert.equal(credentialWellFormed(syntheticCredential("another")), true);
  const bad = offForm(GOOD);
  assert.ok(bad.length > 40);
  for (const v of bad) assert.equal(credentialWellFormed(v), false, JSON.stringify(v));
  for (const v of [null, undefined, 1, Buffer.from(GOOD), [GOOD]]) assert.equal(credentialWellFormed(v), false);
});

test("a Client is never built with a credential outside the form, and the refusal never carries it", () => {
  for (const v of offForm(GOOD)) {
    assert.throws(() => new Client({ baseUrl: "http://127.0.0.1:9", credential: v, principal: "p" }),
      (error: any) => error.message === CREDENTIAL_REFUSED || error.message === "a caller credential is required", JSON.stringify(v));
  }
  new Client({ baseUrl: "http://127.0.0.1:9", credential: GOOD, principal: "p" });
});

test("an HTTP upstream refuses at construction a header value fetch would refuse, naming the header, never the value", () => {
  const secret = "Bearer " + createHash("sha256").update("upstream-secret").digest("hex");
  for (const bad of [secret + "\n", secret.slice(0, 9) + "\r\n" + secret.slice(9), secret + "\0", "\r" + secret]) {
    assert.throws(() => new HttpUpstream("http://127.0.0.1:9/mcp", { headers: { authorization: bad } }),
      (error: any) => error.message.includes("authorization") && !error.message.includes(secret.slice(7, 30)), JSON.stringify(bad));
  }
  new HttpUpstream("http://127.0.0.1:9/mcp", { headers: { authorization: secret, "x-other": "café \t ok" } });
});
