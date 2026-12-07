// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// A client for Requisition's lab /v1 API: a port of requisition-aws requisition_aws/client.py.
// Routes (those of the Requisition version of 2026-10-26) and bodies are client.py's, byte for byte (the canonical
// encoder), including the lookup and outcome routes behind the same feature detection: 404 route_unknown / 405
// method_not_allowed mean "this server predates the route", remembered; idempotency_key is sent only after
// the lookup route answered 200. Every answer is read by the strict JSON reader. The bearer credential is
// sent only in the Authorization header and never shown (toString, toJSON, util.inspect). It is read in the server's form
// only (credentialWellFormed: rqc_<16 hex>_<64 hex>_<8 hex>, lower-case hex, nothing before or after): a value outside it
// is refused when the Client is built, by one fixed text (CREDENTIAL_REFUSED) that names the form, never the value.

import { request as httpRequest, type IncomingMessage } from "node:http";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";
import { createSecureContext, rootCertificates } from "node:tls";
import { ACT_HASH_ALG, actHash, encode } from "./canonical.ts";
import { parseBounded } from "./json.ts";
import { isPlainObject } from "./util.ts";

export const NONCE_FORM = /^[A-Za-z0-9_-]{1,128}$/; // the nonce form Requisition accepts at execute
export const INSTANT_FORM = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/; // Requisition's instant form
export const UUID_FORM = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
export const HEX64 = /^[0-9a-f]{64}$/;
export const HEX96 = /^[0-9a-f]{96}$/;
export const OUTCOMES = ["succeeded", "failed"] as const;
const UNSUPPORTED = new Set(["404 route_unknown", "405 method_not_allowed"]);

/** Base class: every subclass means "do not run the tool". */
export class RequisitionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RequisitionError";
  }
}

/** Unreachable, timed out, a 5xx, or an answer that is not the documented JSON: fail closed. */
export class RequisitionUnavailable extends RequisitionError {
  constructor(message: string) {
    super(message);
    this.name = "RequisitionUnavailable";
  }
}

/** An unsigned step-0 refusal: {"error": code} with a 4xx status. */
export class RequisitionRefused extends RequisitionError {
  readonly code: string;
  readonly status: number;
  readonly body: unknown;
  constructor(code: string, status: number, body: unknown = null) {
    super(`Requisition refused: ${code} (HTTP ${status})`);
    this.name = "RequisitionRefused";
    this.code = code;
    this.status = status;
    this.body = body;
  }
}

/** The spec's instant spelling. */
export function instant(t: Date): string {
  return new Date(Math.floor(t.getTime() / 1000) * 1000).toISOString().replace(".000Z", "Z");
}

export function parseInstant(value: unknown): Date | null {
  if (typeof value !== "string" || !INSTANT_FORM.test(value)) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) || instant(d) !== value ? null : d;
}

/** Plain http may go here always: the name `localhost` and these loopback networks. */
export const PLAINTEXT_LOOPBACK = ["127.0.0.0/8", "::1/128"] as const;
/** ... and, with the private opt-in, to an IP literal in one of these: RFC 1918, IPv4 link-local, unique local
 * (fc00::/7) and IPv6 link-local. The same list as requisition-aws's client.py (test/vectors/plaintext_hosts_vectors.v1.json,
 * one file for both). */
export const PLAINTEXT_PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"] as const;

// One BlockList per family: a BlockList matches an IPv4-mapped IPv6 address against its IPv4 networks (measured on
// Node 22), and a mapped address must match nothing here.
function blockList(networks: readonly string[], family: 4 | 6): BlockList {
  const list = new BlockList();
  for (const net of networks) {
    const [address, prefix] = net.split("/");
    if (isIP(address) === family) list.addSubnet(address, Number(prefix), family === 4 ? "ipv4" : "ipv6");
  }
  return list;
}
const LOOPBACK = { 4: blockList(PLAINTEXT_LOOPBACK, 4), 6: blockList(PLAINTEXT_LOOPBACK, 6) };
const PRIVATE = { 4: blockList(PLAINTEXT_PRIVATE, 4), 6: blockList(PLAINTEXT_PRIVATE, 6) };

/** Plain http carries the credential in the clear: only to loopback (PLAINTEXT_LOOPBACK), or (allowPrivate) to an IP
 * LITERAL in PLAINTEXT_PRIVATE (a name could resolve anywhere). Every other address is refused: the unspecified ones,
 * IPv4-mapped IPv6 (an IPv6 address is matched only against the IPv6 networks), the NAT64 prefixes, and every
 * documentation, shared, reserved or public range. client.py plaintext_allowed. */
export function plaintextAllowed(host: string, allowPrivate: boolean): boolean {
  if (host === "localhost") return true;
  const h = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  const family = isIP(h);
  if (family !== 4 && family !== 6) return false;
  const type = family === 4 ? "ipv4" : "ipv6";
  return LOOPBACK[family].check(h, type) || (allowPrivate && PRIVATE[family].check(h, type));
}

/** The most bytes of one answer the client reads, on every route (the error bodies and the key file included) and
 * over the unix socket alike. The largest legitimate answers measured against this tree's test server: 9,708 bytes (an
 * execute answer with an ML-DSA-87 co-signature), 8,004 bytes (ML-DSA-87 signed records), 4,106 bytes (the key file
 * with an ML-DSA-87 key); the Python adapter measured 15,711 bytes at most. 1 MiB is more than sixty times the
 * largest of these, and over a hundred times the largest here. An answer past it is
 * refused unread (RequisitionUnavailable: fail closed); nothing of it is parsed or stored. */
export const MAX_ANSWER_BYTES = 1024 * 1024;

/** The key-exchange groups an https request offers, in order: the post-quantum hybrids of RFC 10024
 * first, then P-384. A group this Node's OpenSSL does not know is left out; P-384 is always there. */
export const TLS_GROUPS = ["X25519MLKEM768", "SecP384r1MLKEM1024", "secp384r1"] as const;

/** The groups of TLS_GROUPS that `knows` (by default: this Node's OpenSSL) accepts, in order. */
export function tlsGroups(knows: (group: string) => boolean = nodeKnowsGroup): string[] {
  return TLS_GROUPS.filter((group) => knows(group));
}

function nodeKnowsGroup(group: string): boolean {
  try {
    createSecureContext({ ecdhCurve: group });
    return true;
  } catch {
    return false;
  }
}

let offeredGroups: string | undefined;

/** The trust anchors of an https hop: the PEM certificates of `caFile` (the hop's own named setting) when it is given,
 * otherwise Node's bundled root store (`tls.rootCertificates`), never the process's default store, which
 * NODE_EXTRA_CA_CERTS, --use-system-ca, --use-openssl-ca and tls.setDefaultCACertificates change. A `caFile` that cannot
 * be read, holds no PEM certificate, or holds one that does not parse, throws (the hop refuses to build); text between
 * the certificates (a bundle's comments) is ignored. */
export function trustAnchors(caFile?: string): string[] {
  if (caFile === undefined) return [...rootCertificates];
  const refuse = () => new Error("caFile (ca_file) must name a readable file of PEM certificates, the hop's trust anchors");
  let text: string;
  try {
    text = readFileSync(caFile, "utf8");
  } catch {
    throw refuse();
  }
  const pems = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  if (pems.length === 0) throw refuse();
  try {
    for (const pem of pems) new X509Certificate(pem);
  } catch {
    throw refuse();
  }
  return pems;
}

export type TlsOptions = { minVersion: "TLSv1.3"; rejectUnauthorized: true; ecdhCurve: string; ca: string[] };

/** The TLS options of every https request of this package (the client's to Requisition, the MCP proxy's to an
 * upstream): TLS 1.3 only; the certificate and host name are verified whatever NODE_TLS_REJECT_UNAUTHORIZED says; the
 * groups of tlsGroups(); the trust anchors of trustAnchors(caFile). */
export function tlsOptions(ca: string[] = [...rootCertificates]): TlsOptions {
  offeredGroups ??= tlsGroups().join(":");
  return { minVersion: "TLSv1.3", rejectUnauthorized: true, ecdhCurve: offeredGroups, ca };
}

// The form Requisition mints a caller credential in (its CallerCredentials) and the only one it reads.
const CREDENTIAL_FORM = /^rqc_[0-9a-f]{16}_[0-9a-f]{64}_[0-9a-f]{8}$/;

/** True when `value` is a text in the server's caller credential form, whole (no character before or after it). */
export function credentialWellFormed(value: unknown): value is string {
  return typeof value === "string" && CREDENTIAL_FORM.test(value);
}

export const CREDENTIAL_REFUSED = "the caller credential is not in Requisition's form (rqc_<16 hex>_<64 hex>_<8 hex>, lower-case, "
  + "nothing before or after it: a trailing newline or space included); refused before anything is sent";

export type ClientOptions = {
  baseUrl: string;
  credential: string;
  principal: string;
  timeoutMs?: number;
  unixSocket?: string;
  allowPlaintextPrivate?: boolean;
  /** A file of PEM certificates, the only trust anchors of an https baseUrl (requisition.ca_file). Absent: Node's
   * bundled root store. */
  caFile?: string;
};

export type Json = Record<string, any>;

export class Client {
  readonly principal: string;
  readonly baseUrl: string;
  readonly features: Record<string, boolean> = {};
  readonly #credential: string;
  readonly #url: URL;
  readonly #timeoutMs: number;
  readonly #unixSocket: string | undefined;
  readonly #ca: string[];

  constructor(o: ClientOptions) {
    let url: URL;
    try {
      url = new URL(o.baseUrl);
    } catch {
      throw new Error("base_url must be http(s)://host[:port]");
    }
    if ((url.protocol !== "http:" && url.protocol !== "https:") || !url.hostname) throw new Error("base_url must be http(s)://host[:port]");
    if (url.protocol === "http:" && !o.unixSocket && !plaintextAllowed(url.hostname, !!o.allowPlaintextPrivate)) {
      throw new Error("base_url must be https unless the host is loopback (or a private IP literal with "
        + "REQUISITION_ALLOW_PLAINTEXT_PRIVATE=1): plain http carries the credential");
    }
    if (typeof o.credential !== "string" || !o.credential) throw new Error("a caller credential is required");
    if (!credentialWellFormed(o.credential)) throw new Error(CREDENTIAL_REFUSED); // names the form, never the value
    if (typeof o.principal !== "string" || !o.principal) throw new Error("a principal id is required");
    if (o.caFile !== undefined && (typeof o.caFile !== "string" || o.caFile === "")) throw new Error("caFile (ca_file) must name a readable file of PEM certificates, the hop's trust anchors");
    this.#ca = trustAnchors(o.caFile);
    this.#url = url;
    this.#credential = o.credential;
    this.#timeoutMs = o.timeoutMs ?? 10_000;
    this.#unixSocket = o.unixSocket;
    this.baseUrl = o.baseUrl;
    this.principal = o.principal;
  }

  toString(): string {
    return `Client(base_url=${JSON.stringify(this.baseUrl)}, principal=${JSON.stringify(this.principal)}, credential=<elided>)`;
  }
  toJSON(): Json {
    return { baseUrl: this.baseUrl, principal: this.principal, credential: "<elided>" };
  }
  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return this.toString();
  }

  // --- transport ---------------------------------------------------------------------------------

  private request(method: string, path: string, body: Buffer | null, auth = true): Promise<{ status: number; raw: Buffer }> {
    const headers: Record<string, string> = { accept: "application/json" };
    if (auth) headers["authorization"] = "Bearer " + this.#credential;
    if (body !== null) {
      headers["content-type"] = "application/json";
      headers["content-length"] = String(body.length);
    }
    const prefix = this.#url.pathname.replace(/\/+$/, "");
    const tls = this.#url.protocol === "https:" && !this.#unixSocket;
    const options = {
      method, path: prefix + path, headers, agent: false as const, timeout: this.#timeoutMs,
      ...(this.#unixSocket ? { socketPath: this.#unixSocket } : { hostname: this.#url.hostname.replace(/^\[|\]$/g, ""), port: this.#url.port || undefined }),
      ...(tls ? tlsOptions(this.#ca) : {}),
    };
    const send = tls ? httpsRequest : httpRequest;
    return new Promise((resolve, reject) => {
      let settled = false;
      const refuse = (error: RequisitionUnavailable) => { if (!settled) { settled = true; reject(error); } };
      const fail = (error: unknown) => refuse(new RequisitionUnavailable(`Requisition unreachable: ${(error as any)?.code ?? (error as any)?.name ?? "error"}`));
      const req = send(options, (res: IncomingMessage) => {
        const tooLarge = () => {
          refuse(new RequisitionUnavailable(`Requisition answered more than ${MAX_ANSWER_BYTES} bytes; refused unread`));
          res.destroy();
          req.destroy();
        };
        const declared = Number(res.headers["content-length"]);
        if (Number.isFinite(declared) && declared > MAX_ANSWER_BYTES) return tooLarge();
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          if (settled) return;
          size += c.length;
          if (size > MAX_ANSWER_BYTES) return tooLarge(); // never more than the bound is kept
          chunks.push(c);
        });
        res.on("end", () => { if (!settled) { settled = true; resolve({ status: res.statusCode ?? 0, raw: Buffer.concat(chunks) }); } });
        res.on("error", fail);
        res.on("aborted", () => fail(new Error("aborted")));
      });
      req.on("timeout", () => req.destroy(Object.assign(new Error("timeout"), { code: "ETIMEDOUT" })));
      req.on("error", fail);
      req.end(body ?? undefined);
    });
  }

  private parse(status: number, raw: Buffer): Json {
    let parsed: unknown;
    try {
      parsed = parseBounded(raw);
    } catch {
      throw new RequisitionUnavailable(`Requisition answered HTTP ${status} with no JSON object`);
    }
    if (!isPlainObject(parsed)) throw new RequisitionUnavailable(`Requisition answered HTTP ${status} with no JSON object`);
    return parsed;
  }

  private async json(method: string, path: string, body: Buffer | null, ok: number): Promise<Json> {
    const { status, raw } = await this.request(method, path, body);
    const parsed = this.parse(status, raw);
    if (status === ok) return parsed;
    const code = typeof parsed.error === "string" ? parsed.error : "unknown";
    if (status >= 500) throw new RequisitionUnavailable(`Requisition unavailable: ${code} (HTTP ${status})`);
    throw new RequisitionRefused(code, status, parsed);
  }

  // --- the routes --------------------------------------------------------------------------------

  proposeBody(actType: string, args: unknown, o: { class?: string; idempotencyKey?: string } = {}): Buffer {
    const body: Json = { principal: this.principal, act_type: actType, act_hash: actHash(actType, args), act_hash_alg: ACT_HASH_ALG, display: args };
    if (o.class !== undefined) body.class = o.class;
    if (o.idempotencyKey !== undefined) {
      if (!HEX64.test(o.idempotencyKey)) throw new Error("idempotency_key must be 64 lower-case hex");
      body.idempotency_key = o.idempotencyKey;
    }
    return encode(body);
  }

  async propose(actType: string, args: unknown, o: { class?: string; idempotencyKey?: string } = {}): Promise<Json> {
    const key = this.features.lookup ? o.idempotencyKey : undefined; // a server without the lookup route refuses the member
    const answer = await this.json("POST", "/v1/sanction-requests", this.proposeBody(actType, args, { class: o.class, idempotencyKey: key }), 201);
    if (typeof answer.request_id !== "string" || !UUID_FORM.test(answer.request_id) || answer.status !== "pending") {
      throw new RequisitionUnavailable("propose answered without a request id");
    }
    return answer;
  }

  async getRequest(requestId: string): Promise<Json> {
    if (typeof requestId !== "string" || !UUID_FORM.test(requestId)) throw new Error("request_id is not a UUID");
    const answer = await this.json("GET", "/v1/sanction-requests/" + requestId, null, 200);
    if (!["pending", "sanctioned", "refused"].includes(answer.status)) throw new RequisitionUnavailable("sanction request answered an unknown status");
    return answer;
  }

  executeBody(actType: string, args: unknown, statementId: string, nonce: string, notAfter: string): Buffer {
    if (!NONCE_FORM.test(nonce ?? "")) throw new Error("nonce must match [A-Za-z0-9_-]{1,128}");
    if (parseInstant(notAfter) === null) throw new Error("not_after must be YYYY-MM-DDTHH:MM:SSZ");
    return encode({ principal: this.principal, act_type: actType, act_hash: actHash(actType, args), act_hash_alg: ACT_HASH_ALG,
      display_projection: args, statement_id: statementId, nonce, not_after: notAfter });
  }

  async execute(body: Buffer): Promise<Json> {
    const answer = await this.json("POST", "/v1/execute", body, 200);
    if (!["allow", "deny"].includes(answer.verdict) || !isPlainObject(answer.decision)) throw new RequisitionUnavailable("execute answered without a signed decision");
    return answer;
  }

  // --- the lookup and outcome routes, behind the feature check ---------------------------------------------------------

  private async optional(feature: string, method: string, path: string, body: Buffer | null, ok: number[]): Promise<Json | null> {
    if (this.features[feature] === false) return null;
    const { status, raw } = await this.request(method, path, body);
    const parsed = this.parse(status, raw);
    const code = typeof parsed.error === "string" ? parsed.error : "unknown";
    if (UNSUPPORTED.has(`${status} ${code}`)) {
      this.features[feature] = false;
      return null;
    }
    if (ok.includes(status)) {
      this.features[feature] = true;
      return parsed;
    }
    if (status >= 500) throw new RequisitionUnavailable(`Requisition unavailable: ${code} (HTTP ${status})`);
    throw new RequisitionRefused(code, status, parsed);
  }

  async findByActHash(actHashHex: string): Promise<Json[] | null> {
    if (typeof actHashHex !== "string" || !HEX96.test(actHashHex)) throw new Error("act_hash is not 96 lower-case hex (sha384)");
    const answer = await this.optional("lookup", "GET", "/v1/sanction-requests?act_hash=" + actHashHex, null, [200]);
    if (answer === null) return null;
    const rows = "requests" in answer ? answer.requests : [answer];
    if (!Array.isArray(rows)) throw new RequisitionUnavailable("the act_hash lookup answered without a requests list");
    for (const row of rows) {
      if (!isPlainObject(row) || typeof row.request_id !== "string" || !UUID_FORM.test(row.request_id)
          || !["pending", "sanctioned", "refused"].includes(row.status)) {
        throw new RequisitionUnavailable("the act_hash lookup answered a malformed request");
      }
    }
    return rows;
  }

  outcomeBody(statementId: string, receiptHash: string, outcome: string, resultDigest: string, detailCode?: string): Buffer {
    if (!(OUTCOMES as readonly string[]).includes(outcome)) throw new Error("outcome must be succeeded or failed");
    if (!HEX64.test(resultDigest ?? "") || !HEX64.test(receiptHash ?? "")) throw new Error("result_digest and receipt_hash are 64 lower-case hex");
    const body: Json = { principal: this.principal, statement_id: statementId, decision_receipt_hash: receiptHash, outcome, result_digest: resultDigest };
    if (detailCode !== undefined) {
      if (!/^[a-z][a-z0-9_]{0,63}$/.test(detailCode)) throw new Error("detail_code must be a short snake_case code");
      body.detail_code = detailCode;
    }
    return encode(body);
  }

  async reportOutcome(statementId: string, receiptHash: string, outcome: string, resultDigest: string, detailCode?: string): Promise<Json | null> {
    return this.optional("outcomes", "POST", "/v1/outcomes", this.outcomeBody(statementId, receiptHash, outcome, resultDigest, detailCode), [200, 201]);
  }

  /** GET /v1/keys: the lab key file's bytes. No credential is sent. */
  async keys(): Promise<Buffer> {
    const { status, raw } = await this.request("GET", "/v1/keys", null, false);
    if (status !== 200) throw new RequisitionUnavailable(`GET /v1/keys answered HTTP ${status}`);
    return raw;
  }
}
