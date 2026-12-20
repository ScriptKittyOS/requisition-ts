// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Who the package trusts on an https hop, which TLS the MCP upstream gets, and where plain http may go.
// - Both https hops (the client to Requisition, the proxy to an MCP upstream) take one TLS options function: TLS 1.3, the
//   certificate and host name verified whatever NODE_TLS_REJECT_UNAUTHORIZED says, the profile's groups.
// - Their trust anchors are the hop's own named setting (`caFile`; requisition.ca_file, upstream.ca_file), or else
//   Node's bundled root store: NODE_EXTRA_CA_CERTS and tls.setDefaultCACertificates change nothing.
// - Plain http follows ONE list, the same bytes as requisition-aws's (test/vectors/plaintext_hosts_vectors.v1.json).
// Servers are local (127.0.0.1); the certificates are made here by the `openssl` command (P-384).
import { test, before, after, afterEach } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import tls from "node:tls";
import { Client, plaintextAllowed } from "../src/client.ts";
import { MEMBERS, proxySettings, upstreamSettings } from "../src/config.ts";
import { HttpUpstream } from "../src/mcp/upstream.ts";
import { FakeRequisition, TEST_CREDENTIAL } from "./support/fake-requisition.ts";
import { ACT_TYPE, SEED_SCHEMA, TOOL, refundArgs } from "./support/clock.ts";
import { call } from "./support/proxy-harness.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const VECTORS = join(ROOT, "test", "vectors", "plaintext_hosts_vectors.v1.json");
const defaults = tls.getCACertificates("default");
// Node 22.18.0 does not have tls.setDefaultCACertificates: the one test about that call says which case this Node is
const setDefaultStore = (tls as { setDefaultCACertificates?: (certs: readonly string[]) => void }).setDefaultCACertificates;
const CALL = { jsonrpc: "2.0", id: "u1", method: "tools/call", params: { name: "t", arguments: {} } };

let dir: string;
let caFile: string;
let cert: string;
let key: string;
let otherCert: string; // a localhost certificate from a CA that caFile does not name
let otherKey: string;

function openssl(...args: string[]) {
  execFileSync("openssl", args, { stdio: "ignore" });
}

before(() => {
  dir = mkdtempSync(join(tmpdir(), "requisition-ts-trust-"));
  openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "2", "-subj", "/CN=trust test CA",
    "-keyout", join(dir, "ca.key"), "-out", join(dir, "ca.crt"), "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign");
  openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-subj", "/CN=localhost",
    "-keyout", join(dir, "leaf.key"), "-out", join(dir, "leaf.csr"));
  writeFileSync(join(dir, "leaf.ext"), "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n");
  openssl("x509", "-req", "-in", join(dir, "leaf.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "2",
    "-extfile", join(dir, "leaf.ext"), "-out", join(dir, "leaf.crt"));
  openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "2", "-subj", "/CN=other CA",
    "-keyout", join(dir, "other-ca.key"), "-out", join(dir, "other-ca.crt"), "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign");
  openssl("x509", "-req", "-in", join(dir, "leaf.csr"), "-CA", join(dir, "other-ca.crt"), "-CAkey", join(dir, "other-ca.key"), "-CAcreateserial", "-days", "2",
    "-extfile", join(dir, "leaf.ext"), "-out", join(dir, "other-leaf.crt"));
  caFile = join(dir, "ca.crt");
  otherCert = readFileSync(join(dir, "other-leaf.crt"), "utf8");
  otherKey = readFileSync(join(dir, "leaf.key"), "utf8");
  cert = readFileSync(join(dir, "leaf.crt"), "utf8");
  key = readFileSync(join(dir, "leaf.key"), "utf8");
  writeFileSync(join(dir, "not-pem.crt"), "not a certificate\n");
});
after(() => rmSync(dir, { recursive: true, force: true }));
afterEach(() => {
  setDefaultStore?.(defaults);
  delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
});

// a TLS server answering every request with a JSON-RPC result (the client reads it as a key file)
async function serve(o: { groups?: string; maxVersion?: "TLSv1.2" | "TLSv1.3" } = {}): Promise<{ server: Server; url: string }> {
  const server = createServer({ cert, key, ecdhCurve: o.groups ?? "secp384r1", minVersion: "TLSv1.2", maxVersion: o.maxVersion ?? "TLSv1.3" },
    (req, res) => { req.resume(); req.on("end", () => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ jsonrpc: "2.0", id: "u1", result: {} })); }); });
  server.on("tlsClientError", () => {});
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, url: `https://localhost:${(server.address() as AddressInfo).port}` };
}

async function outcome(run: () => Promise<unknown>): Promise<string> {
  try {
    await run();
    return "CONNECTED";
  } catch (error: any) {
    return `REFUSED ${error?.message ?? error}`;
  }
}

const client = (url: string, extra: Record<string, unknown> = {}) =>
  new Client({ baseUrl: url, credential: TEST_CREDENTIAL, principal: "p", timeoutMs: 5000, ...extra } as any);
const upstream = (url: string, extra: Record<string, unknown> = {}) => new HttpUpstream(url + "/mcp", { timeoutMs: 5000, ...extra } as any);

test("the shared plain http list: the same bytes as requisition-aws's, and every case holds", () => {
  const bytes = readFileSync(VECTORS);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), "92c88f9f0a64f9578c14280332aa3a64c675daf184722a99c6b8eb16f468b2d5");
  const cases = JSON.parse(bytes.toString("utf8")).cases as { host: string; plain: boolean; private: boolean }[];
  assert.equal(cases.length, 48);
  const wrong = cases.filter((c) => plaintextAllowed(c.host, false) !== c.plain || plaintextAllowed(c.host, true) !== c.private)
    .map((c) => `${c.host}: ${plaintextAllowed(c.host, false)} ${plaintextAllowed(c.host, true)} (want ${c.plain} ${c.private})`);
  assert.deepEqual(wrong, []);
  // a URL host keeps its brackets in URL.hostname: the rule reads it the same way
  assert.equal(plaintextAllowed("[::1]", false), true);
  assert.equal(plaintextAllowed("[fd00::1]", true), true);
  assert.equal(plaintextAllowed("[::ffff:127.0.0.1]", true), false);
});

test("an https MCP upstream takes the profile: TLS 1.2 and an x25519-only server are refused, a P-384 TLS 1.3 server is reached", async () => {
  for (const [o, want] of [[{ maxVersion: "TLSv1.2" }, /^REFUSED/], [{ groups: "X25519" }, /^REFUSED/], [{}, /^CONNECTED$/]] as const) {
    const { server, url } = await serve(o);
    try {
      assert.match(await outcome(() => upstream(url, { caFile }).request(CALL)), want, JSON.stringify(o));
    } finally { server.close(); }
  }
});

test("an https MCP upstream verifies the certificate even with NODE_TLS_REJECT_UNAUTHORIZED=0", async () => {
  const { server, url } = await serve();
  try {
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
    assert.match(await outcome(() => upstream(url).request(CALL)), /^REFUSED/);
  } finally { server.close(); }
});

test(setDefaultStore ? "the default store is not changed by tls.setDefaultCACertificates: the named setting is the only way in"
  : "this Node has no tls.setDefaultCACertificates: the named setting is the only way in", async () => {
  const { server, url } = await serve();
  try {
    if (setDefaultStore) setDefaultStore([readFileSync(caFile, "utf8")]);
    else assert.equal("setDefaultCACertificates" in tls, false, "the call is absent, not only unusable");
    assert.match(await outcome(() => client(url).keys()), /^REFUSED/);
    assert.match(await outcome(() => upstream(url).request(CALL)), /^REFUSED/);
    setDefaultStore?.(defaults);
    assert.equal(await outcome(() => client(url, { caFile }).keys()), "CONNECTED");
    assert.equal(await outcome(() => upstream(url, { caFile }).request(CALL)), "CONNECTED");
  } finally { server.close(); }
});

test("NODE_EXTRA_CA_CERTS does not change whom either hop trusts (a child process: Node reads it at start)", async () => {
  const { server, url } = await serve();
  try {
    const probe = `
      const { Client } = await import(${JSON.stringify(join(ROOT, "src", "client.ts"))});
      const { HttpUpstream } = await import(${JSON.stringify(join(ROOT, "src", "mcp", "upstream.ts"))});
      const run = async (f) => { try { await f(); return "CONNECTED"; } catch (e) { return "REFUSED"; } };
      const c = await run(() => new Client({ baseUrl: ${JSON.stringify(url)}, credential: ${JSON.stringify(TEST_CREDENTIAL)}, principal: "p", timeoutMs: 5000 }).keys());
      const u = await run(() => new HttpUpstream(${JSON.stringify(url + "/mcp")}, { timeoutMs: 5000 }).request(${JSON.stringify(CALL)}));
      console.log(c + " " + u);`;
    const child = spawn(process.execPath, ["--no-warnings", "--input-type=module", "-e", probe],
      { env: { ...process.env, NODE_EXTRA_CA_CERTS: caFile }, stdio: ["ignore", "pipe", "inherit"] });
    let stdout = "";
    child.stdout.on("data", (b) => { stdout += b; });
    await new Promise((resolve) => child.on("close", resolve));
    assert.equal(stdout.trim(), "REFUSED REFUSED");
  } finally { server.close(); }
});

test("a named CA file that cannot be read, or holds no certificate, refuses to build", () => {
  for (const bad of ["", join(dir, "missing.crt"), dir, join(dir, "not-pem.crt")]) {
    assert.throws(() => client("https://localhost:1", { caFile: bad }), /caFile/, bad);
    assert.throws(() => upstream("https://localhost:1", { caFile: bad }), /caFile/, bad);
  }
});

test("the configuration names the trust anchors: requisition.ca_file and upstream.ca_file", () => {
  assert.ok((MEMBERS.requisition as readonly string[]).includes("ca_file"));
  assert.ok((MEMBERS.upstream as readonly string[]).includes("ca_file"));
  const r = { url: "https://requisition.example", ca_file: "/etc/requisition/ca.pem" };
  assert.equal((proxySettings({ requisition: r }) as any).caFile, "/etc/requisition/ca.pem");
  assert.deepEqual(upstreamSettings({ upstream: { url: "https://tools.example/mcp", ca_file: "/etc/upstream/ca.pem" } }),
    { kind: "http", url: "https://tools.example/mcp", caFile: "/etc/upstream/ca.pem" });
  assert.throws(() => upstreamSettings({ upstream: { command: "node", ca_file: "/etc/upstream/ca.pem" } }), /upstream/);
});

test("an http MCP upstream follows the plain http list", () => {
  assert.throws(() => new HttpUpstream("http://tools.example/mcp"), /plain http|https/);
  assert.throws(() => new HttpUpstream("http://[64:ff9b::a00:1]/mcp", { allowPlaintextPrivate: true } as any), /plain http|https/);
  assert.doesNotThrow(() => new HttpUpstream("http://127.0.0.1:9/mcp"));
  assert.doesNotThrow(() => new HttpUpstream("http://10.0.0.5/mcp", { allowPlaintextPrivate: true } as any));
});

test("an MCP upstream's redirect is refused even when it carries a JSON-RPC answer (node:http never follows one)", async () => {
  const { createServer: createPlain } = await import("node:http");
  const answer = JSON.stringify({ jsonrpc: "2.0", id: "u1", result: {} });
  for (const status of [301, 302, 303, 307, 308]) {
    const server = createPlain((req, res) => { req.resume(); req.on("end", () => { res.writeHead(status, { location: "http://127.0.0.1:9/elsewhere", "content-type": "application/json" }); res.end(answer); }); });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;
      assert.match(await outcome(() => new HttpUpstream(url, { timeoutMs: 5000 }).request(CALL)), /^REFUSED the upstream answered a redirect/, String(status));
    } finally { server.close(); }
  }
});

// a TLS server that counts completed handshakes and refused ones (it answers nothing useful: the
// test is who the proxy's two hops agree to talk to)
async function counting(pair: { cert: string; key: string }) {
  const seen = { secure: 0, refused: 0 };
  const server = createServer({ ...pair, ecdhCurve: "secp384r1", minVersion: "TLSv1.3" },
    (req, res) => { req.resume(); req.on("end", () => { res.statusCode = 503; res.end(); }); });
  server.on("secureConnection", () => { seen.secure += 1; });
  server.on("tlsClientError", () => { seen.refused += 1; });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, seen, url: `https://localhost:${(server.address() as AddressInfo).port}` };
}

// The proxy bin, built from a configuration that names ca_file for both hops (requisition.ca_file,
// upstream.ca_file), asked once for the upstream's tool list and once to call a governed tool (a
// call to Requisition). Each hop must reach a server whose certificate the named file's CA signed,
// and must refuse one whose certificate another CA signed: the bin hands each hop its own file.
test("the proxy bin hands requisition.ca_file to the Requisition hop and upstream.ca_file to the upstream hop", async () => {
  const fake = new FakeRequisition({ actTypes: { [ACT_TYPE]: null } });
  await fake.start();
  const work = mkdtempSync(join(tmpdir(), "requisition-ts-bin-trust-"));
  try {
    writeFileSync(join(work, "credential"), fake.credential, { mode: 0o600 });
    writeFileSync(join(work, "keys.json"), fake.keyFileBytes());
    writeFileSync(join(work, "seed.json"), JSON.stringify({ schema: "requisition.lab.seed.v1", act_types: [{ registration: { name: ACT_TYPE, act_hash_derivation: "args_sha384", display_schema: SEED_SCHEMA } }] }));
    for (const [pair, connects] of [[{ cert, key }, true], [{ cert: otherCert, key: otherKey }, false]] as const) {
      const req = await counting(pair);
      const up = await counting(pair);
      try {
        writeFileSync(join(work, "config.json"), JSON.stringify({
          requisition: { url: req.url, credential_file: join(work, "credential"), principal: fake.principal, keys_file: join(work, "keys.json"),
            accept_signers: ["dev"], require_pq: false, approval_base_url: "http://127.0.0.1:4000", ca_file: caFile },
          store: join(work, `store-${connects}.db`), allow_single_instance_store: true, seed: join(work, "seed.json"), tools: { [TOOL]: ACT_TYPE },
          agent: "refund-agent", session: "s-1", proxy_id: "proxy-1", caller_id: "local",
          upstream: { url: up.url + "/mcp", ca_file: caFile },
        }));
        const child = spawn(process.execPath, [join(ROOT, "bin", "requisition-mcp-proxy.ts"), "--config", join(work, "config.json"), "--stdio"],
          { stdio: ["pipe", "pipe", "pipe"] });
        let stderr = "";
        child.stderr.on("data", (b) => { stderr += b; });
        const waiting: Array<(v: unknown) => void> = [];
        createInterface({ input: child.stdout }).on("line", (l) => waiting.shift()?.(JSON.parse(l)));
        const exited = new Promise<number | null>((r) => child.on("close", (code) => r(code)));
        const ask = (msg: unknown) => new Promise((resolve, reject) => {
          waiting.push(resolve);
          child.stdin.write(JSON.stringify(msg) + "\n");
          exited.then((code) => reject(new Error(`proxy exited ${code}: ${stderr}`)));
        });
        await ask({ jsonrpc: "2.0", id: "list", method: "tools/list", params: {} });
        await ask(call(2, refundArgs()));
        child.stdin.end();
        assert.equal(await exited, 0, stderr);
        const want = connects ? "reached" : "refused";
        assert.deepEqual([req.seen.secure > 0 ? "reached" : "refused", up.seen.secure > 0 ? "reached" : "refused"], [want, want],
          `${connects ? "the named CA" : "another CA"}: requisition ${JSON.stringify(req.seen)}, upstream ${JSON.stringify(up.seen)}`);
        if (!connects) assert.ok(req.seen.refused > 0 && up.seen.refused > 0, JSON.stringify([req.seen, up.seen]));
      } finally {
        req.server.close();
        up.server.close();
      }
    }
  } finally {
    await fake.stop();
    rmSync(work, { recursive: true, force: true });
  }
});
