// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
// The public surface of requisition-ts (package.json "exports": only this file). Nothing test-only is exported
// (test/pq-keys-verify.test.ts enumerates every src module's exports to prove it).
export { ACT_HASH_ALG, ACT_HASH_ALGS, ArgsSchema, CanonicalRefusal, IntakeRefusal, actHash, canonicalizeV4, checkArguments, displayDigest, encode, encodeV4, preimage } from "./canonical.ts";
export { CREDENTIAL_REFUSED, Client, RequisitionError, RequisitionRefused, RequisitionUnavailable, credentialWellFormed, type ClientOptions } from "./client.ts";
export { ADOPT_WARNING, AllowExpired, FenceRefused, Gate, RecordInvalid, ReleaseRefused, StaleExecute, argumentsObject, resultDigest, type Decision, type GateOptions, type Sanction } from "./gate.ts";
export { JsonRefusal, NumberLexeme, parseBounded, parseStrict } from "./json.ts";
export { KeyFileError, KeyRegistry, keyStanding, keysFromConfig, type Envelope } from "./keys.ts";
export { PinnedTreeChanged } from "./pq.ts";
export { ToolRegistry } from "./registry.ts";
export { Store, StoreError, idempotencyKey } from "./store.ts";
export { CosignatureAmbiguous, PASS_NOTICE, RecordFormAmbiguous, cosignatureOf, readRecordFile, verifyRecord, verifyRecordFile, type VerifyOptions, type VerifyResult } from "./verify.ts";
export { FLOORS, isRecordV1, judgeV1, type V1Verdict } from "./v1.ts";
export { McpProxy, type Upstream } from "./mcp/proxy.ts";
export { startHttp } from "./mcp/http.ts";
export { serveStdio } from "./mcp/stdio.ts";
export { HttpUpstream, StdioUpstream } from "./mcp/upstream.ts";
