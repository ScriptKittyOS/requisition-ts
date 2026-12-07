# Changelog

## 0.4.0

The record check answers the conformance corpus: its 594 `record` rows run through `verifyRecord`, 27 more than in
0.3.0, the earlier rows' expected answers unchanged (`test/vectors/conformance/`, the byte copy of the offline verifier
kit's corpus). Changes a caller can see:

- `Store`: the store's folder and file are this account's alone (`src/safefile.ts`). The folder is made with mode
  0700; a folder that is a link, that another account owns, or that another account may write (every account without
  the sticky bit, or a group other than the process's own) is refused (`StoreError`). The file is created new
  (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0600) or opened without following a link, and one another account owns, or
  that others may read or write, is refused. Where the platform has no account ids, the owner checks are not made.
- `Client` over https: every request offers TLS 1.3 only, the key-exchange groups X25519MLKEM768, SecP384r1MLKEM1024,
  then secp384r1 (those this Node's OpenSSL knows; P-384 always), and verifies the certificate and host name even when
  `NODE_TLS_REJECT_UNAUTHORIZED=0`. A server that offers TLS 1.2 only, or only X25519 and P-256, is refused
  (`RequisitionUnavailable`). Plain http (loopback) and the unix socket are unchanged.
- `KeyRegistry.pqExpected()`: holding an ML-DSA-87 key is enough on every construction path. A registry built with the
  constructor (not read from a key file) that holds an ML-DSA-87 key now expects a post-quantum signature, whatever flag
  it was given.
- Records of version 1 (`--floor nss|commercial`) and the cutover instant (`--pq-required-from`) are read by the offline
  verifier kit's receipt verifier 0.4.0 (`verifier/verify_receipt.py` and the Hex package); `verifyRecord` does not read
  them in this release.
- RELEASE CHECKS (`.github/release/verify-tag.sh`, the offline verifier kit's file, and
  `.github/release/verify-release-sums.mjs`). The release tag carries an ML-DSA-87 signature of its tag statement
  (`RELEASE-TAG.json`, a git note; the statement binds the tag object, the commit, the tree and `tree_sha384`, the
  SHA-384 of every file's bytes), checked before its OpenPGP signature. The release key file is of version 2 (release,
  retired, standby and test keys: a retired key verifies only the digest lists it signed, a standby key signs nothing);
  `RELEASE-SHA384SUMS` beside `RELEASE-SHA256SUMS`; a key transition statement signed by the retired key names the new
  one. The OpenPGP check reads ECDSA P-384 keys beside Ed25519, key sets, expiry and several retired tag keys, and
  refuses a NUL byte in `RELEASE-SIGNERS` or the transition statement. Both tag checks refuse a repository with a ref
  under `refs/replace/`, a grafts file or a shallow history. verify-tag.sh refuses a signed tag object whose own `tag`
  header names another tag than the ref it is checked under, and `--tag-object OID` binds the ref to the object the
  caller resolved; the checker's `--expect-tag-object`, `--expect-commit` and `--expect-tree` tie the tag statement to
  the objects the caller resolved.
- RELEASE WORKFLOW. The publish job runs only copies of the files `.github/release/CHECKERS.sha256` lists, each checked
  against it, and the manifest against `RELEASE_CHECKERS_SHA256`, a value of the release environment held outside the
  repository; each job resolves the tag once, to its tag object, and both gates and every later step use that object;
  Gate 1 requires the tag statement to name the run's commit and the tree checked out; before anything is written, the
  tag on origin must still name the object the gates checked. The checker's `@noble/post-quantum` and its dependencies
  are installed from the checker's own lock (`.github/release/checker-deps/`, pinned by the same manifest) in a folder
  outside the checkout, with empty npm configuration files, no git dependency allowed and without the job's OIDC
  request variables in npm's own environment (the step's shell keeps them, and a program started from that shell can
  read them; no program of the tag runs before the gates), then checked against the manifest: no file of the tag
  decides what npm runs before the gates. npm is published to by trusted publishing, with no
  secret.
  SECURITY.md's steps take the checker from outside the release (step 0, by SHA-256) and check the tag's OpenPGP
  signature in a throwaway keyring.
- The pinned `@noble` tree covers exactly the code that loads and runs. No module of the package imports a noble
  package at load any more. At the first verification or key load, `src/pq.ts` finds the four noble package folders by
  Node's folder lookup (a package folder, or the `@noble` folder holding it, that is a symbolic link is refused), reads every entry of
  each once and checks the tree digest; the noble modules then load from those very bytes, and every import a noble
  module makes is answered from the hashed tree alone (a relative path inside its package, or `@noble/<name>/<path>`
  through that package's hashed `exports` map, to a file of the tree), never by Node's resolution or a second read of
  the disk. Before, the packages were imported first and hashed at the first verification, so a changed `ml-dsa.js`
  could run, make every signature verify, and hide its own bytes from the hash; and a digest over the folders resolved
  from `src/pq.ts` did not cover what a noble module then resolved from its own path (a linked package folder, an
  `exports` map pointing into a subfolder, a nested `node_modules`). `package.json`, nested `node_modules` folders and
  symbolic links inside the tree are part of the digest. Importing the package no longer loads `@noble/curves` or
  `@noble/post-quantum`. A noble package installed as a symbolic link (pnpm's default layout) is now refused
  (`PinnedTreeChanged`): install with npm, or with pnpm's `node-linker=hoisted`.
- One record, one answer, in the library: `verifyRecord`, the gate and the new `verifyRecordFile` / `readRecordFile`
  read a record's co-signature by one function, `cosignatureOf` (exported). Verdict changes: a co-signature beside the
  four fields of the record's own envelope (a bare record, or inside the `decision` of a `/v1` answer) is now the
  record's co-signature (it was ignored, so such a record answered `cosignature_stripped` or `pq_missing`); one there
  and a different one beside it are now not read (`verifyRecord` throws `CosignatureAmbiguous`, the gate refuses with
  `RecordInvalid`; a pass before); a co-signature that is not a four-field envelope of text members (`false`, `""`,
  `[]`, `{}`, a partial envelope) is now no co-signature, as every Python verifier reads it (it was
  `cosignature_malformed`; a record that announces a co-signature still answers `cosignature_stripped`). The
  conformance harness now gives the record file's bytes to `verifyRecordFile` and reads none of it itself.
- The conformance corpus (`test/vectors/conformance/`, the offline verifier kit's) has 18 rows of class Q on the
  `record` surface for a member `cosignature` that is no co-signature (null, false, `""`, `{}`, `[]`, a text, a
  number, a partial envelope) beside a record that announces none, in a `/v1` answer's form and beside the bare
  envelope; each passes as with no member.
- The caller credential is read in Requisition's form only: `new Client(...)` refuses a credential that is not
  `rqc_<16 hex>_<64 hex>_<8 hex>` (lower-case hex, nothing before or after it, so a trailing newline from a credential
  file is refused rather than sent), with one fixed message that names the form and never the value
  (`CREDENTIAL_REFUSED`; `credentialWellFormed` is exported). The proxy trims its credential file as before.
  `HttpUpstream` refuses at construction a header value with NUL, CR or LF (naming the header): `fetch`'s own refusal
  of such a value carries the value in its message.
- The MCP proxy's https upstream (`HttpUpstream`) takes the same TLS options as `Client` (TLS 1.3 only, the profile's
  groups, the certificate verified even when `NODE_TLS_REJECT_UNAUTHORIZED=0`): it is sent with `node:https`, no longer
  the global `fetch`. An upstream that offers TLS 1.2 only, or shares no group with the profile, is refused, and the
  proxy says the call's outcome is unknown. A redirect is still refused, never followed.
- Trust: both https hops trust only their own named CA file (`caFile`; `requisition.ca_file`, `upstream.ca_file`, new
  configuration members) or else Node's bundled root store. `NODE_EXTRA_CA_CERTS` and `tls.setDefaultCACertificates`
  no longer change whom they trust; a deployment that relied on either for a private CA sets `ca_file` instead. A
  `ca_file` that cannot be read, or holds no PEM certificate, refuses to start.
- Plain http: one explicit list, the same as requisition-aws's (`test/vectors/plaintext_hosts_vectors.v1.json`):
  loopback always; with `allow_plaintext_private` 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16,
  fc00::/7 and fe80::/10 IP literals. The long forms of `::1` are now loopback, and `fc::1` and `fe8::1` (which are not
  in fc00::/7 or fe80::/10) are no longer read as private. `HttpUpstream` applies the list itself too.

## 0.3.0

The record check answers one set of rules shared with every public verifier of Requisition's records (the Python
and Elixir receipt verifiers, lab-verify, requisition-aws's verifiers), and a conformance corpus pins it: its 567
`record` rows run through `verifyRecord` (`test/vectors/conformance/`, with `codes.json`, the one table of every code).
Changes a caller can see:

- API change (0.3.0, before 1.0): ONE DEFAULT ACCEPT SET. `KeyRegistry.fromBytes`, `KeyRegistry.fromFile` and the
  constructor accept the signer `kms` alone unless given `acceptSigners` (their default was every signer;
  `keysFromConfig` already read `["kms"]`): a development key's record fails `signer_not_accepted`. Pass
  `acceptSigners: ["dev"]` (or `null`, explicitly, for every signer) to accept more. A pass is a KMS pass only when
  the record's signed signer is `kms` and every entry of the key file that holds its public key says signer `kms`; any
  other pass is a lab pass: `VerifyResult.lab` is `true`, as are the gate's `Decision.lab` and `Sanction.lab`;
  `KeyRegistry.judge(envelope)` answers `{ reason, lab }`, `isLabRecord(envelope)` says it of a record and
  `isLabKey(keyId)` of a key.
- Releases: before it writes anything, the release workflow's publish job checks the tag's OpenPGP signer and the
  ML-DSA-87 key that signed `RELEASE-SHA256SUMS` against values held outside the repository (the variables
  `RELEASE_OPENPGP_FPRS` and `RELEASE_MLDSA87_KEY_SHA256` of its `release` environment), and requires
  `RELEASE-SIGNERS` and `RELEASE-KEYS.json` to list exactly those keys: `.github/release/verify-tag.sh
  --release-signers` and `verify-release-sums.mjs --release-key` (new options; the existing arguments are unchanged).
  `SECURITY.md`'s steps are run as written by `.github/release/test-release-scripts.sh`. `verify-release-sums.mjs`
  refuses a key or signature file that starts with a byte order mark, as `verify_release_sums.py` does. The workflow
  installs Node.js from nodejs.org's tarball checked by its SHA-256 (`.github/release/install-node.sh`).
- README: it lists the record check's and the key file's codes as `codes.json` has them, and
  `test/readme-codes.test.ts` checks it.
- `VerifyResult` gains `codes`: one code per failure, in the order of `failures`, each a row of the code table. A key
  id the key file does not name has the code `registry_missing_key` (the key check's reason; `signature` stays
  `unknown_key`).
- A key file whose entry names an algorithm other than `ed25519` or `mldsa87` is not read (`KeyFileError`, code
  `key_algorithm_unknown`); `KeyFileError` carries `code` (`key_file_unreadable`, `key_algorithm_unknown`,
  `registry_duplicate_key`, `key_config_invalid`). A key entry needs `public_key_fingerprint`, the SHA-256 of its
  canonical key bytes.
- Post-quantum is expected from the pinned key file and the options alone (`requirePq`, `allowClassicalOnly`), never
  from the record's own claims; the gate's `pqByPolicy` follows the same rule.
- Members displayed beside the envelope are compared with the signed members of the same name
  (`displayed_field_mismatch`), in `verifyRecord` and in the gate.
- `parseBounded` (now exported) refuses an unpaired surrogate escape and `-0e5`; signed bytes holding an unpaired
  surrogate are `signed_payload_unreadable`.
- An empty expected act type is an argument error, judged before the record is read.
- One public key, one standing; the key id bound. `KeyRegistry.check` (the record check and the gate) applies the key
  rule to every held entry of the key file that holds the record's public key, and answers the first refusal in the
  rule's order: one public key under two key ids takes the strictest standing of its entries. The key file is one
  trust root (default deny): once the record's own entry is held, a key file with another entry that fails its own
  form (not an object; no `key_id` that is text; no `public_key` that is canonical base64 of its algorithm's length; a
  fingerprint that is not the SHA-256 of those bytes; a `valid_from` that is not an instant, or a `valid_to` that is
  neither null nor one) is refused `key_file_malformed`: such an entry, which was not held, is never dropped from its
  key's standing.
- A co-signature that is not a four-field envelope of text members (null, `""`, `{}`, a list, a number) is no
  co-signature: a record whose signed `cosign.status` is `signed` and that carries such a value is
  `cosignature_stripped` (it was `cosignature_malformed` for every value but null), as one that carries none. Such a
  value beside a record that announces no co-signature is still `cosignature_malformed`. Where the signed
  metadata names a `key_id`, the envelope's key_id must be that text (`key_id_mismatch`); `check(cos, { cosignature:
  true })` and `verify(cos, { cosignature: true })` judge a co-signature, whose key is bound to the signed
  `cosign.key_id` by its caller.
- The key rule asks for a real date and time: a signed `occurred_at` or an end of the key's window of the form
  `YYYY-MM-DDTHH:MM:SSZ` that names none (31 November, 29 February 2027, hour 24, minute 60, a leap second) is
  refused, `signed_instant_unreadable` or `key_window_unreadable`; before, the rule checked the form alone and
  compared such a text as an instant.

## 0.2.1

Published to npm. Changes against 0.2.0, as its README and `package.json` state them:

- `propose` takes `caller`: proposals are kept per caller and act hash, and a `propose` for another caller never finds
  this one. Without `caller`, a `propose` files its own request unless the `Gate` is built with
  `adoptOpenRequests: true`, which says so once when it is built; the proxy refuses such a `Gate`.
- `execute` returns an allow only when this store holds its release (`release_id` and the decision's receipt hash),
  written only from an answer that says `replayed: false`; any other allow throws `ReleaseRefused`
  (`release_replayed`, `release_unreadable`, `release_mismatch`). `decision.released` is `true` on an allow that was
  returned; `runnable` requires it. `claim` throws `AllowExpired` for an allow whose `exec_not_after` has passed.
- The proxy: `allow_single_instance_store: true` is required; `proxy_id` is required; two tool names bound to one act
  type refuse to start; `upstream` is exactly `{command, args, env, pass_env}` or `{url}`, the child gets an
  allow-listed environment and no value holding the credential, a redirect from `url` is refused, and at most 1 MiB of
  one answer is read; a member the configuration table does not name refuses to start; `--port` takes 0 to 65535.
- The proxy forwards what was approved: an approval belongs to the caller who asked for it, the tool forwarded is the
  one the approval was asked for through, and the forwarded call, `initialize`, `tools/list`, `ping` and
  `server/discover` are built by the proxy, not copied from the client. A request pending, or an execute call stored,
  by 0.2.0 is not used after the upgrade: the call asks for approval again.
- `npm test` also runs the slow tests (`test/**/*.slow-test.ts`).

## 0.2.0

Published to npm. Against the repository's main branch of 2026-11-20 (version 0.1.0) its source differs in the version
(`package.json`, `package-lock.json`) and in the README's install line, which became
`npm install --save-exact requisition-ts@0.2.0` (a test of the package's layout checks it).
