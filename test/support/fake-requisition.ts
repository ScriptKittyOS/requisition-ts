// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// An in-process stand-in for Requisition's lab /v1 API, for tests only. Not Requisition.
// A port of requisition-aws tests/fake_requisition.py (its rules are cited there, to
// the Requisition version of 2026-10-26); it uses test/support/canonical-copy.ts, never the code under test.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createHash, generateKeyPairSync, randomUUID, sign as edSign, type KeyObject } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ACT_HASH_ALG, actHash, displayDigest, encode, sha256hex } from "./canonical-copy.ts";

export const KEY_ID = "requisition_lab_dev_ed25519_v0";
export const MLDSA_KEY_ID = "requisition_lab_dev_mldsa87_v0";
const LABELS = { profile: "lab", signer: "dev", n6_profile: "not_followed", hands: "one-person" };
const PROPOSE_MEMBERS = new Set(["principal", "act_type", "act_hash", "act_hash_alg", "display", "class", "exp", "arm_statement_id"]);
const EXECUTE_MEMBERS = new Set(["principal", "act_type", "act_hash", "act_hash_alg", "display_projection", "statement_id", "nonce", "not_after"]);

export type Envelope = { signature: string; key_id: string; signed_payload: string; receipt_hash: string };
type Json = Record<string, any>;
type Reply = [number, Json | null, Buffer | null];

/** A number the request wrote with a fraction or an exponent (1.0, -0.0, 1e5): a float, which JSON.parse alone would
 * turn into an integer. The fake's own reading, not the code under test's. */
class FloatLexeme {
  readonly source: string;
  constructor(source: string) {
    this.source = source;
  }
}

function readBody(text: string): Json {
  return JSON.parse(text, (_key, value, context?: { source?: string }) =>
    typeof value === "number" && /[.eE]/.test(context?.source ?? "") ? new FloatLexeme(context!.source!) : value);
}

function holdsFloat(value: unknown): boolean {
  if (value instanceof FloatLexeme || (typeof value === "number" && !Number.isInteger(value))) return true;
  if (Array.isArray(value)) return value.some(holdsFloat);
  if (value !== null && typeof value === "object") return Object.values(value).some(holdsFloat);
  return false;
}

export function instant(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}
export function parseInstant(v: unknown): Date | null {
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v)) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

export type FakeOptions = {
  credential?: string;
  principal?: string;
  actTypes?: Record<string, ((display: unknown) => string | null) | null>;
  now?: () => Date;
  mldsa87Kinds?: string[]; // "statement" | "decision" | "outcome": signed by the ML-DSA-87 seat instead
  newerRoutes?: boolean; // the newer routes: the outcome record, the act_hash lookup, the propose idempotency key
  cosign?: null | "signed" | "seat_absent" | "signed_bytes_over_bound";
};

/** A caller credential in the server's form (rqc_<16 hex>_<64 hex>_<8 hex>), derived from `tag`: no secret, anyone can
 *  derive it; tests that need a credential the client accepts take one from here. */
export function syntheticCredential(tag: string): string {
  const h = createHash("sha256").update(tag).digest("hex") + createHash("sha256").update(tag + "/2").digest("hex");
  return `rqc_${h.slice(0, 16)}_${h.slice(16, 80)}_${h.slice(80, 88)}`;
}

export const TEST_CREDENTIAL = syntheticCredential("fake-requisition");

export class FakeRequisition {
  credential: string;
  principal: string;
  callerId = "rqcl_" + "1".repeat(32);
  actTypes: Record<string, ((display: unknown) => string | null) | null>;
  now: () => Date;
  mldsa87Kinds: Set<string>;
  newerRoutes: boolean;
  cosign: FakeOptions["cosign"];
  registry: { entries: Json[] };
  requests = new Map<string, Json>();
  statements = new Map<string, { record: Envelope; row: Json }>();
  claims = new Map<string, { id: string; digest: string; response: Json }>();
  spent = new Set<string>();
  outcomes: Json[] = [];
  idempotency = new Map<string, string>();
  cosigs = new Map<string, Envelope>();
  sequence = 0;
  down = false;
  forceDeny: string | null = null;
  statusOverride: number | null = null;
  failPaths = new Set<string>();
  loseAnswerOnce = new Set<string>(); // the request to this path is handled, then the connection is cut: the answer is lost
  calls: Array<{ method: string; path: string; body: Buffer; headers: Record<string, string | string[] | undefined> }> = [];
  autoApproveAfter: number | null = null;
  corruptSignatures = false;
  cosignTamper: ((c: Envelope) => Envelope) | null = null;
  cosignWith: "ed25519" | null = null;
  responseTamper: ((a: Json) => Json) | null = null;
  // change a record's metadata BEFORE it is signed (a validly signed record that binds something else)
  metadataTamper: ((kind: string, md: Json) => Json) | null = null;
  rawResponse: { path: string; status: number; body: string } | null = null; // a raw answer (duplicates, junk)
  private gets = new Map<string, number>();
  private key: KeyObject;
  private mldsa: { publicKey: Uint8Array; secretKey: Uint8Array } | null = null;
  private server: Server | null = null;
  baseUrl = "";

  constructor(o: FakeOptions = {}) {
    this.credential = o.credential ?? TEST_CREDENTIAL;
    this.principal = o.principal ?? "rqp_" + "0".repeat(32);
    this.actTypes = o.actTypes ?? {};
    this.now = o.now ?? (() => new Date(Math.floor(Date.now() / 1000) * 1000));
    this.mldsa87Kinds = new Set(o.mldsa87Kinds ?? []);
    this.newerRoutes = o.newerRoutes ?? false;
    this.cosign = o.cosign ?? null;
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    this.key = privateKey;
    const raw = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");
    this.registry = {
      entries: [{
        key_id: KEY_ID, algorithm: "ed25519", public_key: raw.toString("base64"),
        public_key_fingerprint: sha256hex(raw), valid_from: "2026-01-01T00:00:00Z", valid_to: null,
        status: "active", profile: "lab", signer: "dev",
      }],
    };
    if (this.mldsa87Kinds.size || this.cosign) {
      this.mldsa = ml_dsa87.keygen();
      const rawMl = Buffer.from(this.mldsa.publicKey);
      this.registry.entries.push({
        key_id: MLDSA_KEY_ID, algorithm: "mldsa87", public_key: rawMl.toString("base64"),
        public_key_fingerprint: sha256hex(rawMl), valid_from: "2026-01-01T00:00:00Z", valid_to: null,
        status: "active", status_changed_at: "2026-01-01T00:00:00Z", profile: "lab", signer: "dev",
      });
    }
  }

  keyFileBytes(): Buffer {
    return Buffer.from(JSON.stringify(this.registry));
  }

  // --- test controls ---------------------------------------------------------------------------
  approve(rid: string) { this.requests.get(rid)!.approved = true; }
  revoke(rid: string) { this.requests.get(rid)!.revoked = true; }
  refuse(rid: string) { this.requests.get(rid)!.refused = "approval_expired_at_execution"; }

  async start(unixPath?: string): Promise<string> {
    this.server = createServer((req, res) => this.handle(req, res));
    await new Promise<void>((resolve) => (unixPath ? this.server!.listen(unixPath, resolve) : this.server!.listen(0, "127.0.0.1", resolve)));
    if (unixPath) return (this.baseUrl = "http://localhost");
    const addr = this.server.address() as { port: number };
    return (this.baseUrl = `http://127.0.0.1:${addr.port}`);
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    this.server.closeAllConnections();
    await new Promise<void>((r) => this.server!.close(() => r()));
  }

  private handle(req: IncomingMessage, res: ServerResponse) {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const method = req.method ?? "GET";
      const path = req.url ?? "/";
      this.calls.push({ method, path, body, headers: req.headers });
      if (this.down) { req.socket.destroy(); return; }
      const send = (status: number, obj: Json | null, raw: Buffer | null) => {
        const data = raw ?? Buffer.from(JSON.stringify(obj));
        res.writeHead(status, { "content-type": "application/json", "content-length": String(data.length) });
        res.end(data);
      };
      if (this.rawResponse && this.rawResponse.path === path) return send(this.rawResponse.status, null, Buffer.from(this.rawResponse.body));
      if (this.statusOverride || this.failPaths.has(path)) return send(this.statusOverride ?? 503, { error: "service_unavailable" }, null);
      const [status, obj, raw] = this.dispatch(method, path, req.headers, body);
      if (this.loseAnswerOnce.delete(path)) { req.socket.destroy(); return; }
      send(status, obj, raw);
    });
  }

  private record(receiptType: string, subjectType: string, subjectId: string, metadata: Json, kind: string): Envelope {
    this.sequence += 1;
    if (this.metadataTamper) metadata = this.metadataTamper(kind, { ...metadata });
    const pq = this.mldsa87Kinds.has(kind);
    const keyId = pq ? MLDSA_KEY_ID : KEY_ID;
    if (this.cosign && !pq) {
      metadata = { ...metadata, cosign: { algorithm: "mldsa87", status: this.cosign,
        key_id: this.cosign === "signed" ? (this.cosignWith === "ed25519" ? KEY_ID : MLDSA_KEY_ID) : null } };
    }
    const fields = {
      chain_scope: "account:test", sequence: this.sequence, receipt_type: receiptType, subject_type: subjectType,
      subject_id: subjectId, status: "recorded", payload_hash: null, previous_hash: null,
      occurred_at: instant(this.now()), metadata: { ...metadata, ...LABELS, key_id: keyId },
      schema_version: pq ? "agent_receipt.v1" : 1,
    };
    const payload = encode(fields).toString("utf8");
    const bytes = Buffer.from(payload, "utf8");
    const sig = pq ? Buffer.from(ml_dsa87.sign(bytes, this.mldsa!.secretKey)) : edSign(null, bytes, this.key);
    const record: Envelope = { signature: sig.toString("base64"), key_id: keyId, signed_payload: payload, receipt_hash: sha256hex(bytes) };
    if (this.cosign === "signed" && !pq) {
      const cosig = this.cosignWith === "ed25519" ? edSign(null, bytes, this.key) : Buffer.from(ml_dsa87.sign(bytes, this.mldsa!.secretKey));
      this.cosigs.set(record.receipt_hash, { signature: cosig.toString("base64"), key_id: this.cosignWith === "ed25519" ? KEY_ID : MLDSA_KEY_ID,
        signed_payload: payload, receipt_hash: record.receipt_hash });
    }
    if (this.corruptSignatures) record.signature = Buffer.alloc(sig.length).toString("base64");
    return record;
  }

  private withCosignature(answer: Json, record: Envelope): Json {
    const cos = this.cosigs.get(record.receipt_hash);
    if (cos) answer.cosignature = this.cosignTamper ? this.cosignTamper({ ...cos }) : { ...cos };
    return answer;
  }

  dispatch(method: string, path: string, headers: Record<string, any>, body: Buffer): Reply {
    if (method === "GET" && path === "/v1/keys") return [200, null, this.keyFileBytes()];
    if (headers["authorization"] !== "Bearer " + this.credential) return [401, { error: "caller_unauthenticated" }, null];
    let parsed: Json = {};
    try { parsed = body.length ? readBody(body.toString("utf8")) : {}; } catch { return [400, { error: "malformed_request" }, null]; }
    if (method === "POST" && path === "/v1/sanction-requests") return this.propose(parsed);
    if (path.startsWith("/v1/sanction-requests?")) {
      if (!(this.newerRoutes && method === "GET")) return [405, { error: "method_not_allowed" }, null];
      return this.lookup(path.split("?", 2)[1]);
    }
    if (method === "POST" && path === "/v1/outcomes" && this.newerRoutes) return this.outcome(parsed);
    if (method === "GET" && path.startsWith("/v1/sanction-requests/")) return this.fetch(path.slice(path.lastIndexOf("/") + 1));
    if (method === "POST" && path === "/v1/execute") return this.execute(parsed);
    return [404, { error: "route_unknown" }, null];
  }

  private propose(body: Json): Reply {
    const allowed = new Set([...PROPOSE_MEMBERS, ...(this.newerRoutes ? ["idempotency_key"] : [])]);
    if (Object.keys(body).some((k) => !allowed.has(k))) return [400, { error: "member_out_of_schema" }, null];
    const key = body.idempotency_key;
    delete body.idempotency_key;
    if (key !== undefined && this.idempotency.has(key)) return [201, { request_id: this.idempotency.get(key), status: "pending" }, null];
    for (const m of ["principal", "act_type", "act_hash", "act_hash_alg", "display"]) if (!(m in body)) return [400, { error: "missing_member" }, null];
    if (body.principal !== this.principal) return [403, { error: "caller_grant_principal_not_covered" }, null];
    if (!(body.act_type in this.actTypes)) return [400, { error: "act_type_unknown" }, null];
    if (body.act_hash_alg !== ACT_HASH_ALG) return [400, { error: "act_hash_alg_unknown" }, null];
    if (holdsFloat(body.display)) return [400, { error: "float_refused" }, null]; // as Requisition's execute API is specified to answer
    const validate = this.actTypes[body.act_type];
    const refused = validate ? validate(body.display) : null;
    if (refused) return [400, { error: refused }, null];
    if (actHash(body.act_type, body.display) !== body.act_hash) return [400, { error: "act_hash_derived_mismatch" }, null];
    const rid = randomUUID();
    this.requests.set(rid, { body, approval_id: randomUUID(), approved: false, refused: null, statement: null });
    if (key !== undefined) this.idempotency.set(key, rid);
    return [201, { request_id: rid, status: "pending" }, null];
  }

  private lookup(query: string): Reply {
    const q = new URLSearchParams(query);
    for (const k of q.keys()) if (k !== "act_hash" && k !== "include_spent") return [400, { error: "member_out_of_schema" }, null];
    const ah = q.get("act_hash");
    if (!ah) return [400, { error: "missing_member" }, null];
    const includeSpent = q.get("include_spent") === "true";
    const found: Json[] = [];
    for (const [rid, row] of [...this.requests.entries()].reverse()) {
      if (row.body.act_hash !== ah || row.body.principal !== this.principal) continue;
      const status = row.refused ? "refused" : row.statement ? "sanctioned" : "pending";
      const spent = !!row.statement && this.spent.has(row.statement.receipt_hash);
      if (spent && !includeSpent) continue;
      const entry: Json = { request_id: rid, status, spent };
      if (row.statement) entry.statement_id = row.statement.receipt_hash;
      if (row.refused) entry.refused_code = row.refused;
      found.push(entry);
    }
    return [200, { requests: found.slice(0, 20) }, null];
  }

  private outcome(body: Json): Reply {
    const required = ["principal", "statement_id", "decision_receipt_hash", "outcome", "result_digest"];
    if (Object.keys(body).some((k) => !required.includes(k) && k !== "detail_code")) return [400, { error: "member_out_of_schema" }, null];
    if (!required.every((k) => k in body)) return [400, { error: "missing_member" }, null];
    if (body.outcome !== "succeeded" && body.outcome !== "failed") return [400, { error: "malformed_member" }, null];
    const allow = [...this.claims.values()].map((c) => c.response).find((r) => r.receipt_hash === body.decision_receipt_hash
      && r.verdict === "allow" && r.statement_id === body.statement_id && body.principal === this.principal);
    if (!allow) return [404, { error: "outcome_decision_unknown" }, null];
    const digest = sha256hex(encode(body));
    const prior = this.outcomes.find((o) => o.statement_id === body.statement_id);
    if (prior) {
      if (prior.digest !== digest) return [409, { error: "outcome_already_recorded" }, null];
      return [200, this.withCosignature({ record: prior.record }, prior.record), null];
    }
    const signed = JSON.parse(allow.decision.signed_payload).metadata;
    const md: Json = { evidence: "caller_report", statement_id: body.statement_id, statement_id_label: "lab-v0",
      decision_receipt_hash: body.decision_receipt_hash, caller_id: this.callerId, principal: body.principal,
      act_type: signed.act_type, act_hash: signed.act_hash, act_hash_alg: signed.act_hash_alg, outcome: body.outcome,
      result_digest: body.result_digest, result_digest_alg: "sha256", reported_at: instant(this.now()) };
    if ("detail_code" in body) md.detail_code = body.detail_code;
    const record = this.record("requisition.lab.outcome.v0", "requisition.lab.outcome_claim", randomUUID(), md, "outcome");
    this.outcomes.push({ ...body, digest, record });
    return [200, this.withCosignature({ record }, record), null];
  }

  private fetch(rid: string): Reply {
    const row = this.requests.get(rid);
    if (!row) return [404, { error: "sanction_request_unknown" }, null];
    if (this.autoApproveAfter !== null) {
      this.gets.set(rid, (this.gets.get(rid) ?? 0) + 1);
      if (this.gets.get(rid)! >= this.autoApproveAfter) row.approved = true;
    }
    if (row.statement) {
      const st = row.statement as Envelope;
      return [200, this.withCosignature({ status: "sanctioned", statement_id: st.receipt_hash, statement_id_label: "lab-v0", statement: st }, st), null];
    }
    if (row.refused) return [200, { status: "refused", refused_code: row.refused }, null];
    if (!row.approved) return [200, { status: "pending" }, null];
    const body = row.body;
    const now = this.now();
    const record = this.record("requisition.lab.statement.v0", "requisition.lab.sanction_request", rid, {
      statement_id_label: "lab-v0", request_id: rid, approval_request_id: row.approval_id, caller_id: this.callerId,
      grant_id: "g", principal: body.principal, act_type: body.act_type, act_hash: body.act_hash,
      act_hash_alg: body.act_hash_alg, class: "high", display_digest: displayDigest(body.display),
      display_schema_digest: "d", registry_digest: "r", sanctioners: ["u1", "u2"], iat: instant(now), nbf: instant(now),
      exp: instant(new Date(now.getTime() + 300_000)),
    }, "statement");
    row.statement = record;
    this.statements.set(record.receipt_hash, { record, row });
    return this.fetch(rid);
  }

  private execute(body: Json): Reply {
    if (Object.keys(body).some((k) => !EXECUTE_MEMBERS.has(k))) return [400, { error: "member_out_of_schema" }, null];
    if (!("statement_id" in body)) return [400, { error: "statement_id_required" }, null];
    if (![...EXECUTE_MEMBERS].every((k) => k in body)) return [400, { error: "missing_member" }, null];
    const notAfter = parseInstant(body.not_after);
    const now = this.now();
    if (!notAfter) return [400, { error: "malformed_member" }, null];
    if (!(now < notAfter && notAfter.getTime() - now.getTime() <= 300_000)) return [400, { error: "not_after_out_of_window" }, null];
    if (holdsFloat(body.display_projection)) return [400, { error: "float_refused" }, null];
    const digest = sha256hex(encode(body));
    const claimKey = JSON.stringify([this.callerId, body.nonce]);
    const claim = this.claims.get(claimKey);
    if (claim) {
      if (claim.digest !== digest) return [409, { error: "nonce_reused_with_different_body" }, null];
      const stored = claim.response;
      if (stored.verdict === "allow") {
        const found = this.statements.get(body.statement_id);
        const exp = found ? parseInstant(JSON.parse(found.record.signed_payload).metadata.exp) : null;
        if (this.forceDeny || !found || found.row.revoked || !exp || now >= exp) return [409, { error: "decision_superseded" }, null];
      }
      return [200, this.tampered(this.release(this.withCosignature({ ...stored }, stored.decision), claim.id, true)), null];
    }
    let verdict = "allow";
    let code: string | null = null;
    const found = this.statements.get(body.statement_id);
    if (this.forceDeny) { verdict = "deny"; code = this.forceDeny; }
    else if (!found) { verdict = "deny"; code = "statement_unknown"; }
    else {
      const signed = JSON.parse(found.record.signed_payload).metadata;
      if (["principal", "act_type", "act_hash", "act_hash_alg"].some((k) => body[k] !== signed[k])) { verdict = "deny"; code = "act_binding_mismatch"; }
      else if (displayDigest(body.display_projection) !== signed.display_digest) { verdict = "deny"; code = "display_projection_mismatch"; }
      else if (found.row.revoked) { verdict = "deny"; code = "approval_revoked"; }
      else if (this.spent.has(body.statement_id)) { verdict = "deny"; code = "statement_spent"; }
      else this.spent.add(body.statement_id);
    }
    const md: Json = { verdict, statement_id: body.statement_id, statement_id_label: "lab-v0", caller_id: this.callerId,
      principal: body.principal, act_type: body.act_type, act_hash: body.act_hash, act_hash_alg: body.act_hash_alg,
      display_projection_digest: displayDigest(body.display_projection), nonce: body.nonce, not_after: body.not_after,
      decided_at: instant(now) };
    if (code) md.code = code;
    if (verdict === "allow") md.exec_not_after = instant(new Date(Math.min(notAfter.getTime(), now.getTime() + 60_000)));
    const claimId = randomUUID(); // the nonce claim: unique on (caller_id, nonce); the signed decision's subject_id
    const record = this.record("requisition.lab.decision.v0", "requisition.lab.nonce_claim", claimId, md, "decision");
    const response: Json = { verdict, code, decision: record, decision_receipt_id: randomUUID(), receipt_hash: record.receipt_hash,
      statement_id: body.statement_id, statement_id_label: "lab-v0", exec_not_after: md.exec_not_after ?? null };
    this.claims.set(claimKey, { id: claimId, digest, response });
    return [200, this.tampered(this.release(this.withCosignature({ ...response }, record), claimId, false)), null];
  }

  /** As Requisition's execute route answers: every answer of an execute (allow or deny) names the nonce claim it belongs
   * to (`release_id`, the signed decision's subject_id) and says whether it is the answer that created the claim
   * (`replayed: false`) or a later answer of it, an exact retry (`replayed: true`). Both members are unsigned wrapper
   * members; the signed decision is byte-identical on every answer. */
  private release(answer: Json, claimId: string, replayed: boolean): Json {
    return { ...answer, release_id: claimId, replayed };
  }

  private tampered(answer: Json): Json {
    return this.responseTamper ? this.responseTamper({ ...answer }) : answer;
  }
}
