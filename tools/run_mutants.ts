// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// Targeted mutants on the fence (store admit), claim-before-forward (the proxy) and the verifiers
// (verify.ts, gate.ts checks, keys.ts, pq.ts). Each mutant: a fresh copy of the tree (node_modules
// symlinked), ONE exact text substitution (it must occur exactly once), then the named test files; the
// mutant is KILLED when they fail. Usage: node tools/run_mutants.ts <scratch dir> [report file] [ids,comma,separated]
import { cpSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
type Mutant = { id: string; file: string; find: string; replace: string; tests: string[]; why: string };

const STORE = ["test/store.test.ts"];
const PROXY = ["test/mcp-proxy.test.ts", "test/mcp-transports.test.ts"];
const G2T = ["test/catalog.test.ts", "test/mcp-proxy-g2.test.ts", "test/canonical.test.ts", "test/json.test.ts"];
const VERIFY = ["test/pq-keys-verify.test.ts", "test/gate.test.ts", "test/bound-parity.test.ts", "test/mcp-proxy.test.ts"];
const V3T = ["test/canonical-v3-terms.test.ts"];
const CORPUS_T = ["test/verifier-classes.test.ts", "test/conformance.test.ts", "test/pq-keys-verify.test.ts", "test/key-rule.test.ts"];

const MUTANTS: Mutant[] = [
  // --- admit (F1) ---
  { id: "A1", file: "src/store.ts", find: "if (held !== null && held.receipt_hash !== record.receipt_hash) {", replace: "if (false) {", tests: STORE, why: "equivocation never detected" },
  { id: "A2", file: "src/store.ts", find: 'if (this.read("approvals", approval) !== null) return', replace: "if (false) return", tests: STORE, why: "a spent approval admitted again" },
  { id: "A3", file: "src/store.ts", find: 'if (this.read("ran", statementId) !== null) return', replace: "if (false) return", tests: STORE, why: "a run statement admitted again" },
  { id: "A4", file: "src/store.ts", find: "if (!approval) return { code: APPROVAL_UNKNOWN", replace: "if (false) return { code: APPROVAL_UNKNOWN", tests: STORE, why: "an unknown approval admitted" },
  { id: "A5", file: "src/store.ts", find: 'this.write("approvals", approval,', replace: 'void (approval as unknown), ((..._: unknown[]) => {})("approvals", approval,', tests: STORE, why: "the approval spend not written" },
  { id: "A6", file: "src/store.ts", find: "if (!known) this.write(\"positions\"", replace: "if (!known && !o.spend) this.write(\"positions\"", tests: STORE, why: "the position not kept with a spend" },
  { id: "A7", file: "src/store.ts", find: 'this.db.exec("PRAGMA synchronous=FULL");', replace: 'this.db.exec("PRAGMA synchronous=NORMAL");', tests: STORE, why: "no fsync on commit" },
  { id: "A8", file: "src/store.ts", find: 'this.db.exec("BEGIN IMMEDIATE");', replace: 'this.db.exec("BEGIN DEFERRED");', tests: STORE, why: "no write lock at transaction start" },
  { id: "A9", file: "src/store.ts", find: "this.write(\"statement_approvals\", record.receipt_hash, md.approval_request_id);", replace: "void 0;", tests: STORE, why: "the statement's approval not remembered" },
  { id: "A10", file: "src/store.ts", find: "closeSync(openSync(this.path, FS.O_CREAT | FS.O_EXCL | FS.O_WRONLY, 0o600));", replace: "closeSync(openSync(this.path, FS.O_CREAT | FS.O_EXCL | FS.O_WRONLY, 0o644));", tests: STORE, why: "the store file world-readable" },
  { id: "A11", file: "src/store.ts", find: 'try { this.db.exec("ROLLBACK"); } catch { /* nothing to roll back */ }\n      throw error;', replace: 'try { this.db.exec("COMMIT"); } catch { /* nothing to roll back */ }\n      throw error;', tests: STORE, why: "a failed transaction committed" },
  // --- claim before forward (the proxy) ---
  { id: "C1", file: "src/mcp/proxy.ts", find: 'gate.claim(decision, null, { tool: name, key, form: "mcp-proxy" });', replace: "void 0;", tests: PROXY, why: "no single-use claim" },
  { id: "C2", file: "src/mcp/proxy.ts", find: 'gate.claim(decision, null, { tool: name, key, form: "mcp-proxy" });', replace: 'try { gate.claim(decision, null, { tool: name, key, form: "mcp-proxy" }); } catch { /* swallowed */ }', tests: PROXY, why: "a refused claim forwarded anyway" },
  { id: "C3", file: "src/gate.ts", find: "return Gate.releasedAllow(decision) && until !== null && this.now().getTime() < until.getTime();", replace: "return Gate.releasedAllow(decision) && until !== null;", tests: PROXY, why: "an allow past exec_not_after forwarded (Gate.runnable, read by every check: the proxy checks it before the listings and again before the claim, and the claim itself; a mutant of one of those three sites alone survives, the other two still refusing)" },
  { id: "C4", file: "src/mcp/proxy.ts", find: "if (!decision.allowed) {", replace: "if (false) {", tests: PROXY, why: "a signed deny forwarded" },
  { id: "C5", file: "src/mcp/proxy.ts", find: "if (done !== null) return this.answerDone(key, done, meta);", replace: "void done;", tests: PROXY, why: "a retry not answered from the stored result" },
  { id: "C6", file: "src/mcp/proxy.ts", find: "if (until !== null && this.o.gate.now().getTime() < until.getTime()) {", replace: "if (true) {", tests: PROXY, why: "replay never bounded" },
  { id: "C7", file: "src/mcp/proxy.ts", find: "if (flight.cancelled) {", replace: "if (false) {", tests: PROXY, why: "a cancelled call answered" },
  { id: "C8", file: "src/mcp/proxy.ts", find: 'store.createIfAbsent("target_results", key, { state: "forwarding", statement_id: decision.statementId });', replace: "void 0;", tests: PROXY, why: "no forwarding mark: an unknown outcome is forwarded again" },
  { id: "C9", file: "src/mcp/proxy.ts", find: "forwardedArgs = JSON.parse(encode(approved).toString(\"utf8\"));", replace: "forwardedArgs = { ...(approved as Record<string, Json>), amount_minor: 1 };", tests: PROXY, why: "forwarded arguments differ from the approved ones" },
  { id: "C10", file: "src/mcp/proxy.ts", find: "if (definition !== null && definition.params === null) {", replace: "if (false) {", tests: PROXY, why: "an invalid x-mcp-header tool called" },
  // --- verify ---
  { id: "V1", file: "src/verify.ts", find: 'if (status === "signed") {\n      res.pqWhy = "stripped";', replace: 'if (false) {\n      res.pqWhy = "stripped";', tests: VERIFY, why: "verifyRecord: a stripped co-signature passes" },
  { id: "V2", file: "src/verify.ts", find: "if (!met && (o.requirePq || (!o.allowClassicalOnly && o.keys.pqExpected()))) {", replace: "if (!met && (!o.allowClassicalOnly && o.keys.pqExpected())) {", tests: [...VERIFY, ...CORPUS_T], why: "verifyRecord: require-PQ ignored" },
  { id: "V3", file: "src/verify.ts", find: "} else if (cos.signed_payload !== record.signed_payload || cos.receipt_hash !== record.receipt_hash) {", replace: "} else if (false) {", tests: VERIFY, why: "verifyRecord: a co-signature over other bytes" },
  { id: "V4", file: "src/verify.ts", find: "!== record.receipt_hash) fail(\"receipt_hash_mismatch\"", replace: "!== record.receipt_hash && false) fail(\"receipt_hash_mismatch\"", tests: [...VERIFY, ...CORPUS_T], why: "verifyRecord: receipt_hash unchecked" },
  { id: "V5", file: "src/verify.ts", find: "    res.binding = wrong.length || absent ? \"mismatch\" : \"ok\";\n    if (wrong.length) fail(", replace: "    res.binding = \"ok\";\n    if (false) fail(", tests: VERIFY, why: "verifyRecord: binding unchecked" },
  { id: "V6", file: "src/gate.ts", find: "const wrong: string[] = DECISION_BOUND.filter((k) => md[k] !== sent[k]);", replace: "const wrong: string[] = [];", tests: VERIFY, why: "gate: decision bound members unchecked" },
  { id: "V7", file: "src/gate.ts", find: "const wrong = Object.keys(expected).filter((k) => md[k] !== expected[k]);", replace: "const wrong: string[] = [];", tests: VERIFY, why: "gate: statement bound members unchecked" },
  { id: "V8", file: "src/gate.ts", find: "if (statementReason !== null) throw new RecordInvalid(`statement signature", replace: "if (false) throw new RecordInvalid(`statement signature", tests: VERIFY, why: "gate: statement signature unchecked" },
  { id: "V9", file: "src/gate.ts", find: "if (decisionReason !== null) throw new RecordInvalid(`decision signature", replace: "if (false) throw new RecordInvalid(`decision signature", tests: VERIFY, why: "gate: decision signature unchecked" },
  { id: "V10", file: "src/gate.ts", find: "if (status === \"signed\") throw new RecordInvalid(\"the record says it is co-signed", replace: "if (false) throw new RecordInvalid(\"the record says it is co-signed", tests: VERIFY, why: "gate: a stripped co-signature passes" },
  { id: "V11", file: "src/gate.ts", find: "if (!primaryPq && (this.requirePq || this.pqByPolicy())) {", replace: "if (!primaryPq && (this.pqByPolicy())) {", tests: VERIFY, why: "gate: require-PQ ignored" },
  { id: "V12", file: "src/gate.ts", find: "if (md.exec_not_after !== response.exec_not_after || parseInstant(md.exec_not_after) === null) throw", replace: "if (false) throw", tests: VERIFY, why: "gate: an allow without exec_not_after" },
  { id: "V13", file: "src/gate.ts", find: "if (md.verdict !== response.verdict || (md.code ?? null) !== (response.code ?? null)) throw", replace: "if (false) throw", tests: VERIFY, why: "gate: an unsigned verdict trusted" },
  { id: "V14", file: "src/keys.ts", find: "    return !point.is0() && point.isTorsionFree();\n  } catch {\n    return false;", replace: "    return true;\n  } catch {\n    return true;", tests: VERIFY, why: "keys: small-order and non-canonical keys accepted" },
  { id: "V15", file: "src/keys.ts", find: "|| sha256hex(raw) !== entry.public_key_fingerprint) return", replace: ") return", tests: [...VERIFY, ...CORPUS_T], why: "keys: fingerprint unchecked" },
  { id: "V16", file: "src/keys.ts", find: "if ((status !== \"active\" && status !== \"retired\") || (status === \"retired\" && validTo === null)) return \"key_status_unusable\";", replace: "if (false) return \"key_status_unusable\";", tests: CORPUS_T, why: "keys: an entry of an unusable status (or retired with no valid_to) accepted" },
  { id: "V17", file: "src/pq.ts", find: "if (got !== pinned) throw new PinnedTreeChanged", replace: "if (false) throw new PinnedTreeChanged", tests: VERIFY, why: "pq: another noble tree trusted" },
  { id: "V18", file: "src/pq.ts", find: "  } catch {\n    return false;\n  }", replace: "  } catch (e) {\n    throw e;\n  }", tests: VERIFY, why: "pq: a noble throw escapes instead of false" },
  // --- store file mode and settings, the pinned tree, transports ---
  { id: "R1", file: "src/store.ts", find: "if (mode & 0o077) throw new StoreError", replace: "if (false) throw new StoreError", tests: STORE, why: "a store file wider than 0600 opened" },
  { id: "R2", file: "src/store.ts", find: "      checkPragmas(this.pragmas());\n", replace: "      void 0;\n", tests: STORE, why: "settings never read back" },
  { id: "R3", file: "src/store.ts", find: 'if (p.journal_mode !== "wal") throw', replace: "if (false) throw", tests: STORE, why: "a non-WAL journal accepted" },
  { id: "R4", file: "src/keys.ts", find: "  ensureTree(); // @noble/curves", replace: "  // @noble/curves", tests: VERIFY, why: "keys screened before the tree check" },
  { id: "R5", file: "src/pq.ts", find: "return NOBLE_PACKAGES.map((pkg) => dirname(fileURLToPath(import.meta.resolve(`${pkg}/utils.js`))));", replace: "return NOBLE_PACKAGES.map(() => dirname(fileURLToPath(import.meta.resolve(\"@noble/hashes/utils.js\"))));", tests: VERIFY, why: "the digest over the wrong directories" },
  { id: "R6", file: "src/mcp/upstream.ts", find: 'if (nl === buffer.length - 1 && buffer[nl] === "\\r") break;', replace: "void 0;", tests: PROXY, why: "a CRLF split across chunks dispatches early" },
  { id: "R7", file: "src/mcp/http.ts", find: 'if ("id" in msg && o.signal) {', replace: "if (false) {", tests: PROXY, why: "an HTTP disconnect is not a cancellation" },
  { id: "R8", file: "src/mcp/stdio.ts", find: "    const written: Promise<void> = answer.then(", replace: "    await answer;\n    const written: Promise<void> = answer.then(", tests: PROXY, why: "stdio answers held in input order" },
  // --- G2: the digest, the drift refusal, recompute-now, the marks ---
  { id: "G1", file: "src/catalog.ts", find: 'export const MEMBERS = ["name", "title", "description", "inputSchema", "outputSchema", "annotations"] as const;', replace: 'export const MEMBERS = ["name", "title", "inputSchema", "outputSchema", "annotations"] as const;', tests: G2T, why: "digest: the description not covered" },
  { id: "G2", file: "src/catalog.ts", find: 'return createHash("sha384").update(encoded).digest("hex");', replace: 'return createHash("sha256").update(encoded).digest("hex");', tests: G2T, why: "digest: another hash" },
  { id: "G3", file: "src/catalog.ts", find: "for (const k of MEMBERS) if (Object.prototype.hasOwnProperty.call(definition, k)) view[k] = definition[k];", replace: "for (const k of Object.keys(definition)) view[k] = definition[k];", tests: G2T, why: "digest: every member, not the six" },
  { id: "G4", file: "src/mcp/proxy.ts", find: 'return toolDigest(definition) === pin ? null : "catalog_drift";', replace: "return toolDigest(definition) === pin ? null : null;", tests: G2T, why: "drift: a different digest accepted" },
  { id: "G5", file: "src/mcp/proxy.ts", find: "const refused = await this.catalogRefusal(binding, true);", replace: "const refused: string | null = null;", tests: G2T, why: "drift: no check before propose" },
  { id: "G6", file: "src/mcp/proxy.ts", find: "const drift = binding ? await this.catalogRefusal(binding, true) : null;", replace: "const drift: string | null = null;", tests: G2T, why: "recompute: no check before forwarding" },
  { id: "G7", file: "src/mcp/proxy.ts", find: "const drift = binding ? await this.catalogRefusal(binding, true) : null;", replace: "const drift = binding ? await this.catalogRefusal(binding, false) : null;", tests: G2T, why: "recompute: the cached definition, not the current one" },
  { id: "G8", file: "src/mcp/proxy.ts", find: "if (mark && code !== \"catalog_pin_absent\") this.mark(binding.toolName, binding.pin, code);", replace: "void 0;", tests: G2T, why: "marks: a drifted listing not marked" },
  { id: "G9", file: "src/mcp/proxy.ts", find: "const marked = this.marked(binding.toolName, binding.pin);", replace: "const marked: string | null = null;", tests: G2T, why: "marks: a marked tool called" },
  { id: "G10", file: "src/mcp/proxy.ts", find: "argumentsObject(this.o.agentName, this.o.session, binding.actType, toolArgs, binding.pin)", replace: "argumentsObject(this.o.agentName, this.o.session, binding.actType, toolArgs)", tests: G2T, why: "the pin not in the approved act" },
  { id: "G11", file: "src/json.ts", find: "if (!Number.isFinite(Number(lexeme))) {", replace: "if (false) {", tests: G2T, why: "1e400 accepted at parse" },
  { id: "G12", file: "src/mcp/proxy.ts", find: 'return idempotencyKey("requisition-ts/catalog-mark", this.o.proxyId, toolName, pin);', replace: 'return idempotencyKey("requisition-ts/catalog-mark", this.o.proxyId, toolName);', tests: G2T, why: "marks: not keyed by pin (a re-pin blocked)" },
  { id: "G13", file: "src/mcp/proxy.ts", find: "const refused = await this.catalogRefusal(binding, true);", replace: "const refused = await this.catalogRefusal(binding, false);", tests: G2T, why: "the call checks a cached listing, not the current one" },
  { id: "G14", file: "src/mcp/proxy.ts", find: "if (!isPlainObject(mark) || mark.proxy_id !== proxyId || mark.tool !== tool) continue;", replace: "if (!isPlainObject(mark)) continue;", tests: G2T, why: "clear: another proxy's marks cleared" },
  // --- canonical v3: terms that are not plain JSON data, and integers a number cannot hold ---
  { id: "T1", file: "src/canonical.ts", find: 'return "[" + denseItems(value, path).map((v, i) => enc(v, [...path, i])).join(",") + "]";', replace: 'return "[" + value.map((v, i) => enc(v, [...path, i])).join(",") + "]";', tests: V3T, why: "v3: an array read with map, which skips holes" },
  { id: "T2", file: "src/canonical.ts", find: 'if (Reflect.ownKeys(value).length !== value.length + 1) throw new CanonicalRefusal("unencodable", path);', replace: "void 0;", tests: V3T, why: "v3: an array's extra own property ignored" },
  { id: "T3", file: "src/canonical.ts", find: 'if (Object.getPrototypeOf(value) !== Array.prototype) throw new CanonicalRefusal("unencodable", path);', replace: "void 0;", tests: V3T, why: "v3: an Array subclass written as an array" },
  { id: "T4", file: "src/canonical.ts", find: 'if (Object.getOwnPropertySymbols(value).length > 0) throw new CanonicalRefusal("unencodable", path);\n    const keys = Object.keys(value);\n    for (const k of keys) encString(k, [...path, k]);', replace: "const keys = Object.keys(value);\n    for (const k of keys) encString(k, [...path, k]);", tests: V3T, why: "v3: a symbol key ignored" },
  { id: "T5", file: "src/canonical.ts", find: 'encString(k, path) + ":" + enc(readOwn(value, k, [...path, k]), [...path, k])', replace: 'encString(k, path) + ":" + enc(value[k], [...path, k])', tests: V3T, why: "v3: a getter's own error leaves the encoder" },
  { id: "T6", file: "src/canonical.ts", find: 'if (Object.getOwnPropertySymbols(args).length > 0) throw new CanonicalRefusal("unencodable", []);', replace: "void 0;", tests: V3T, why: "act hash: a symbol key on the arguments dropped by the copy" },
  { id: "T7", file: "src/canonical.ts", find: "withType[k] = readOwn(args, k, [k]);", replace: "withType[k] = args[k];", tests: V3T, why: "act hash: a getter on the arguments read outside the encoder" },
  { id: "T8", file: "src/canonical.ts", find: 'if (typeof value === "bigint") return value.toString();', replace: 'if (typeof value === "bigint") return String(Number(value));', tests: V3T, why: "v3: a bigint written through a double" },
  { id: "T9", file: "src/canonical.ts", find: 'if (typeof value === "bigint") return value.toString();', replace: "void 0;", tests: V3T, why: "v3: a bigint refused, not written" },
  { id: "T10", file: "src/canonical.ts", find: 'if (typeof value === "bigint") return value.toString();', replace: 'if (typeof value === "bigint" && (value > 9007199254740991n || value < -9007199254740991n)) return value.toString();', tests: V3T, why: "v3: a bigint inside the safe range refused" },
  { id: "T11", file: "src/canonical.ts", find: 'if (!Number.isSafeInteger(value)) throw new CanonicalRefusal("integer_out_of_range", path);\n    return value === 0 ? "0" : String(value);\n  }\n  // Requisition\'s version 3 encoder', replace: 'return value === 0 ? "0" : String(value);\n  }\n  // Requisition\'s version 3 encoder', tests: V3T, why: "v3: a number beyond 2^53 - 1 written with the digits it no longer holds" },
  // --- the offline verifier's shared rules (the conformance corpus): the reading rule, displayed members, codes,
  // canonical base64 and the key entry form, the key file form and the post-quantum expectation, the expected act ---
  { id: "Q1", file: "src/json.ts", find: "if (!v.isWellFormed()) throw new JsonRefusal(\"unpaired_surrogate\", \"a string holds an unpaired surrogate\");", replace: "void 0;", tests: CORPUS_T, why: "parseBounded: a lone surrogate in a string read" },
  { id: "Q2", file: "src/json.ts", find: "if (!name.isWellFormed()) throw new JsonRefusal(\"unpaired_surrogate\", \"a member name holds an unpaired surrogate\");", replace: "void 0;", tests: CORPUS_T, why: "parseBounded: a lone surrogate in a member name read" },
  { id: "Q3", file: "src/json.ts", find: "if (/^-0[eE]/.test(v.text)) throw", replace: "if (false) throw", tests: CORPUS_T, why: "parseBounded: -0e5 read" },
  { id: "Q4", file: "src/json.ts", find: "if (/^-0[eE]/.test(v.text)) throw", replace: "if (/^-0e/.test(v.text)) throw", tests: CORPUS_T, why: "parseBounded: -0E5 read" },
  { id: "Q5", file: "src/json.ts", find: "for (const item of v) stack.push(item);", replace: "void v;", tests: CORPUS_T, why: "parseBounded: array items not walked" },
  { id: "Q6", file: "src/verify.ts", find: "if (!record.signed_payload.isWellFormed()) fail(", replace: "if (false) fail(", tests: CORPUS_T, why: "verifyRecord: a lone surrogate in signed_payload hashed as U+FFFD" },
  { id: "Q7", file: "src/keys.ts", find: "if (!envelope.signed_payload.isWellFormed()) return \"signed_payload_unreadable\";", replace: "void 0;", tests: CORPUS_T, why: "keys.check: a lone surrogate in signed_payload verified as U+FFFD" },
  { id: "Q8", file: "src/gate.ts", find: "if (!envelope.signed_payload.isWellFormed()) throw new RecordInvalid(", replace: "if (false) throw new RecordInvalid(", tests: CORPUS_T, why: "gate signedOf: a lone surrogate in signed_payload read" },
  { id: "Q9", file: "src/verify.ts", find: "for (const name of displayedMismatches(record, signed)) fail(", replace: "for (const name of [] as string[]) fail(", tests: CORPUS_T, why: "verifyRecord: displayed members not compared" },
  { id: "Q10", file: "src/gate.ts", find: "if (shown.length) throw new RecordInvalid(", replace: "if (false) throw new RecordInvalid(", tests: CORPUS_T, why: "gate signedOf: displayed members not compared" },
  { id: "Q11", file: "src/verify.ts", find: "if (v instanceof NumberLexeme) return /[.eE]/.test(v.text) ? \"float\" : \"int\";", replace: "if (v instanceof NumberLexeme) return \"int\";", tests: CORPUS_T, why: "sameValue: a float lexeme taken for an integer" },
  { id: "Q12", file: "src/verify.ts", find: "if (typeof v === \"number\") return Number.isInteger(v) ? \"int\" : \"float\";", replace: "if (typeof v === \"number\") return \"float\";", tests: CORPUS_T, why: "sameValue: an integer taken for a float" },
  { id: "Q13", file: "src/verify.ts", find: "case \"float\": return Object.is(", replace: "case \"float\": return ((x: unknown, y: unknown) => x == y)(", tests: CORPUS_T, why: "sameValue: -0.0 equal to 0.0" },
  { id: "Q14", file: "src/verify.ts", find: "return names.length === Object.keys(y).length && names.every(", replace: "return names.every(", tests: CORPUS_T, why: "sameValue: an extra member ignored" },
  { id: "Q15", file: "src/verify.ts", find: "return x.length === y.length && x.every(", replace: "return x.every(", tests: CORPUS_T, why: "sameValue: a longer list equal" },
  { id: "Q16", file: "src/verify.ts", find: "&& name !== \"public_key\" && own(signed, name)", replace: "&& own(signed, name)", tests: CORPUS_T, why: "displayed: public_key compared" },
  { id: "Q17", file: "src/verify.ts", find: "&& name !== \"public_key\" && own(signed, name)", replace: "&& name !== \"public_key\"", tests: CORPUS_T, why: "displayed: a member the signed bytes lack compared" },
  { id: "Q18", file: "src/verify.ts", find: "case \"bool\": case \"str\": return a === b;", replace: "case \"bool\": case \"str\": return true;", tests: CORPUS_T, why: "sameValue: strings never compared" },
  { id: "Q19", file: "src/keys.ts", find: "if (signature === null || signature.length !== (mlRaw !== undefined ? MLDSA87_SIGNATURE_BYTES : 64)) return \"signature_malformed\";", replace: "if (signature === null) return \"signature_malformed\";", tests: CORPUS_T, why: "keys.check: a signature of the wrong length is invalid, not malformed" },
  { id: "Q20", file: "src/keys.ts", find: "if (raw === null || typeof entry.public_key_fingerprint !== \"string\" || sha256hex(raw) !== entry.public_key_fingerprint) return { reason: \"key_fingerprint_mismatch\" };", replace: "if (raw === null) return { reason: \"key_fingerprint_mismatch\" };", tests: CORPUS_T, why: "key entry form: fingerprint unchecked" },
  { id: "Q21", file: "src/keys.ts", find: "const raw = b64strict(entry.public_key);", replace: "const raw = typeof entry.public_key === \"string\" ? Buffer.from(entry.public_key, \"base64\") : null;", tests: CORPUS_T, why: "key entry form: a non-canonical public_key read" },
  { id: "Q22", file: "src/keys.ts", find: "return this.refused.get(envelope.key_id) ?? \"registry_missing_key\";", replace: "return \"registry_missing_key\";", tests: CORPUS_T, why: "keys.check: an entry of the wrong form answered as an unknown key" },
  { id: "Q23", file: "src/keys.ts", find: "if (ed.has(keyId) || ml.has(keyId) || refused.has(keyId)) throw", replace: "if (ed.has(keyId) || ml.has(keyId)) throw", tests: CORPUS_T, why: "key file: a key id twice, one refused, not an error" },
  { id: "Q24", file: "src/verify.ts", find: "fail(why === \"signature_malformed\" ? \"cosignature_malformed\" : \"cosignature_invalid\",", replace: "fail(\"cosignature_invalid\",", tests: CORPUS_T, why: "verifyRecord: a co-signature with no canonical bytes not malformed" },
  { id: "Q25", file: "src/verify.ts", find: "    res.codes.push(code);\n", replace: "    res.codes.unshift(code);\n", tests: CORPUS_T, why: "verifyRecord: codes not in the order of failures" },
  { id: "Q26", file: "src/verify.ts", find: "    fail(reason, `signature invalid under the key rule: ${reason}`);", replace: "    fail(\"signature_invalid\", `signature invalid under the key rule: ${reason}`);", tests: CORPUS_T, why: "verifyRecord: the key check's reason not the code" },
  { id: "Q27", file: "src/keys.ts", find: "    if (isPlainObject(entry) && entry.algorithm !== ED25519 && entry.algorithm !== MLDSA87) {", replace: "    if (false) {", tests: CORPUS_T, why: "key file form: an entry of another algorithm skipped" },
  { id: "Q28", file: "src/keys.ts", find: "const pqDeclared = entries.some((entry) => isPlainObject(entry) && entry.algorithm === MLDSA87);", replace: "const pqDeclared = false;", tests: CORPUS_T, why: "pqExpected: an ML-DSA-87 entry expects nothing" },
  { id: "Q29", file: "src/keys.ts", find: "const pqDeclared = entries.some((entry) => isPlainObject(entry) && entry.algorithm === MLDSA87);", replace: "const pqDeclared = entries.some((entry) => isPlainObject(entry) && entry.algorithm === MLDSA87 && entry.status === \"active\");", tests: CORPUS_T, why: "pqExpected: only an active ML-DSA-87 entry expects post-quantum" },
  { id: "Q30", file: "src/verify.ts", find: "if (!met && (o.requirePq || (!o.allowClassicalOnly && o.keys.pqExpected()))) {", replace: "if (!met && !o.allowClassicalOnly && (o.requirePq || o.keys.pqExpected())) {", tests: CORPUS_T, why: "verifyRecord: allowClassicalOnly wins over requirePq" },
  { id: "Q31", file: "src/verify.ts", find: "      res.pq = \"checked\";\n      met = true;", replace: "      res.pq = \"checked\";", tests: CORPUS_T, why: "verifyRecord: a valid co-signature does not meet the expectation" },
  { id: "Q32", file: "src/gate.ts", find: "return this.keys !== null && !this.allowClassicalOnly && this.keys.pqExpected();", replace: "return false;", tests: CORPUS_T, why: "gate: the key file's expectation ignored" },
  { id: "Q33", file: "src/keys.ts", find: "throw new KeyFileError(`key file names ${JSON.stringify(keyId)} twice`, \"registry_duplicate_key\");", replace: "throw new KeyFileError(`key file names ${JSON.stringify(keyId)} twice`);", tests: CORPUS_T, why: "KeyFileError: a duplicate key id without its code" },
  { id: "Q34", file: "src/verify.ts", find: "  const expected = o.expect === undefined ? null\n", replace: "  const expected = o.expect === undefined || 1 ? null\n", tests: CORPUS_T, why: "verifyRecord: the expected act derived only after the record is read" },
];

const only = process.argv[4] ? new Set(process.argv[4].split(",")) : null;
const scratch = process.argv[2];
if (!scratch) { console.error("usage: node tools/run_mutants.ts <scratch dir> [report]"); process.exit(2); }
mkdirSync(scratch, { recursive: true });
const lines: string[] = [];
let killed = 0;
for (const m of MUTANTS.filter((x) => !only || only.has(x.id))) {
  const dir = join(scratch, m.id);
  if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
  cpSync(ROOT, dir, { recursive: true, filter: (src) => !src.includes("/node_modules") && !src.includes("/.git") });
  symlinkSync(join(ROOT, "node_modules"), join(dir, "node_modules"));
  const path = join(dir, m.file);
  const text = readFileSync(path, "utf8");
  const n = text.split(m.find).length - 1;
  if (n !== 1) { lines.push(`${m.id} INVALID (the text occurs ${n} times) ${m.why}`); continue; }
  writeFileSync(path, text.replace(m.find, m.replace));
  const r = spawnSync(process.execPath, ["--test", "--test-timeout=30000", "--test-reporter=tap", ...m.tests], { cwd: dir, encoding: "utf8", timeout: 300_000 });
  const dead = r.status !== 0;
  if (dead) killed++;
  const out = r.stdout + r.stderr;
  const failing = out.match(/^# fail (\d+)/m)?.[1] ?? "?";
  // name the tests that killed it (leaf failures only, not the file-level summaries)
  const names = [...out.matchAll(/^\s*not ok \d+ - (.+)$/gm)].map((x) => x[1]).filter((n) => !n.startsWith("test/") && !n.endsWith(".ts"));
  lines.push(`${m.id} ${dead ? "KILLED" : "SURVIVED"} (${failing} failing) ${m.file}: ${m.why}` + (names.length ? `\n    by: ${names.slice(0, 4).join(" | ")}` : ""));
  console.log(lines.at(-1));
  rmSync(dir, { recursive: true, force: true });
}
const ran = MUTANTS.filter((x) => !only || only.has(x.id)).length;
lines.push(`${killed}/${ran} killed`);
console.log(lines.at(-1));
if (process.argv[3]) writeFileSync(process.argv[3], lines.join("\n") + "\n");
process.exit(killed === ran ? 0 : 1);
