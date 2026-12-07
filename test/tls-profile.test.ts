// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The TLS options of the client's https requests, against local TLS servers with certificates made here by the
// `openssl` command (P-384; any OpenSSL 3 makes them). The client trusts the test CA through its own named setting,
// `caFile`; the process's default store no longer reaches it (test/transport-trust.test.ts).
import { test, before, after, afterEach } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import { Client, RequisitionUnavailable, TLS_GROUPS, tlsGroups, tlsOptions } from "../src/client.ts";
import { TEST_CREDENTIAL } from "./support/fake-requisition.ts";

let dir: string;
let ca: string;
let other: string;
let cert: string;
let key: string;
let otherCert: string;
let otherKey: string;
const defaults = tls.getCACertificates("default");

function openssl(...args: string[]) {
  execFileSync("openssl", args, { stdio: "ignore" });
}

function authority(name: string): void {
  openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "2", "-subj", `/CN=${name}`,
    "-keyout", join(dir, `${name}.key`), "-out", join(dir, `${name}.crt`),
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign");
}

function leaf(issuer: string, name: string): void {
  openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-subj", "/CN=localhost",
    "-keyout", join(dir, `${name}.key`), "-out", join(dir, `${name}.csr`));
  writeFileSync(join(dir, `${name}.ext`), "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n");
  openssl("x509", "-req", "-in", join(dir, `${name}.csr`), "-CA", join(dir, `${issuer}.crt`), "-CAkey", join(dir, `${issuer}.key`),
    "-CAcreateserial", "-days", "2", "-extfile", join(dir, `${name}.ext`), "-out", join(dir, `${name}.crt`));
}

before(() => {
  dir = mkdtempSync(join(tmpdir(), "requisition-ts-tls-"));
  authority("ca");
  authority("other");
  leaf("ca", "leaf");
  leaf("other", "otherleaf");
  ca = readFileSync(join(dir, "ca.crt"), "utf8");
  other = readFileSync(join(dir, "other.crt"), "utf8");
  cert = readFileSync(join(dir, "leaf.crt"), "utf8");
  key = readFileSync(join(dir, "leaf.key"), "utf8");
  otherCert = readFileSync(join(dir, "otherleaf.crt"), "utf8");
  otherKey = readFileSync(join(dir, "otherleaf.key"), "utf8");
  assert.ok(other && ca);
});
after(() => rmSync(dir, { recursive: true, force: true }));
afterEach(() => {
  tls.setDefaultCACertificates(defaults);
  delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
});

// a TLS server offering `groups` (and at most `maxVersion`), answering every request with a key file's bytes
async function serve(groups: string, opts: { maxVersion?: "TLSv1.2" | "TLSv1.3"; cert?: string; key?: string } = {}): Promise<{ server: Server; url: string }> {
  const server = createServer({ cert: opts.cert ?? cert, key: opts.key ?? key, ecdhCurve: groups, minVersion: "TLSv1.2", maxVersion: opts.maxVersion ?? "TLSv1.3" },
    (_req, res) => res.end("{}"));
  server.on("tlsClientError", () => {});
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, url: `https://localhost:${(server.address() as AddressInfo).port}` };
}

async function reaches(groups: string, opts: Parameters<typeof serve>[1] = {}): Promise<true | string> {
  const { server, url } = await serve(groups, opts);
  try {
    await new Client({ baseUrl: url, credential: TEST_CREDENTIAL, principal: "p", timeoutMs: 5000, caFile: join(dir, "ca.crt") }).keys();
    return true;
  } catch (error) {
    assert.ok(error instanceof RequisitionUnavailable, String(error));
    return error.message;
  } finally {
    server.close();
  }
}

const hybrid = tlsGroups().includes("X25519MLKEM768");

test("the offer: TLS 1.3 only, verification on, the hybrids then P-384 as far as this Node has them", () => {
  assert.deepEqual([...TLS_GROUPS], ["X25519MLKEM768", "SecP384r1MLKEM1024", "secp384r1"]);
  assert.deepEqual(tlsGroups(() => true), ["X25519MLKEM768", "SecP384r1MLKEM1024", "secp384r1"]);
  assert.deepEqual(tlsGroups((g) => g === "secp384r1"), ["secp384r1"]);
  assert.deepEqual(tlsGroups((g) => g !== "X25519MLKEM768"), ["SecP384r1MLKEM1024", "secp384r1"]);
  const o = tlsOptions();
  assert.equal(o.minVersion, "TLSv1.3");
  assert.equal(o.rejectUnauthorized, true);
  assert.equal(o.ecdhCurve, tlsGroups().join(":"));
  assert.deepEqual(o.ca, [...tls.rootCertificates]);
  assert.ok(o.ecdhCurve.endsWith("secp384r1"));
});

test("a server that offers only X25519 and P-256 shares no group with the client: refused", async () => {
  assert.match(String(await reaches("X25519:prime256v1")), /Requisition unreachable/);
  assert.equal(await reaches("prime256v1:secp384r1"), true);
});

test("TLS 1.2 is refused", async () => {
  assert.match(String(await reaches("secp384r1", { maxVersion: "TLSv1.2" })), /Requisition unreachable/);
});

test("the certificate is verified, even with NODE_TLS_REJECT_UNAUTHORIZED=0", async () => {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  assert.match(String(await reaches("secp384r1", { cert: otherCert, key: otherKey })), /Requisition unreachable/);
  assert.equal(await reaches("secp384r1"), true);
});

test("a hybrid-only server is reached when this Node has the hybrids", async () => {
  if (hybrid) {
    assert.equal(await reaches("X25519MLKEM768"), true);
    assert.equal(await reaches("SecP384r1MLKEM1024"), true);
  } else {
    assert.deepEqual(tlsGroups(), ["secp384r1"]);
  }
});
