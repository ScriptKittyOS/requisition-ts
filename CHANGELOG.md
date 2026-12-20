# Changelog

## 0.5.1

The conformance corpus is corrected: its `needs` marks (`test/vectors/conformance/`, the byte copy of the offline
verifier kit's release 0.5.1). Release 0.5.0 marked
219 rows `needs: ["mldsa87"]` by hand. Run without ML-DSA-87, the kit's Python receipt verifier answers 166 of them usage,
`mldsa87_unavailable_in_runtime`, and the other 53 as their rows say (42 rows of class `V1D` and 11 of class `LK`);
those 53 marks are removed, none was added, so 166 rows carry the mark now. The mark says that the reference verifier reaches the row's expected answer only after its ML-DSA-87 step: of the 166 rows, 52 expect a pass and 114 a refusal (66 `lab_authority_group_inconsistent`, 22 `lab_record_family_unsupported`, 6 `signature_invalid`, 4 `checkpoint_key_fork`, 4 `checkpoint_no_trusted_signature`, 4 `checkpoint_transition_unendorsed`, 3 `signature_malformed`, 2 `key_revoked`, 1 `line_algorithm_unknown`, 1 `pq_missing` and 1 `required_line_missing`), and most of these refusals are not about the ML-DSA-87 signature itself; a verifier without ML-DSA-87 must answer usage, `mldsa87_unavailable_in_runtime`, on all 166, so the order of the checks is part of the rule. The `note` of 14 rows of the corpus no longer begins with an internal label (the corpus is the kit's); no id, input or expected answer changed. Comments, tests and docs of this repository no longer carry the labels of the review that found a case, and the tests that scan the tracked files refuse such a label and read a file that is not UTF-8 instead of skipping it. One thing keeps one, unchanged in this release: the name of the test file `test/mcp-proxy-g2.test.ts`, with the list `G2T` of `tools/run_mutants.ts`, which names that file. In the corpus's `codes.json`, the meaning of `signed_payload_unreadable` named the wrong code for the receipt verifiers and lab-verify in 0.5.0 (`signed_instant_unreadable`; on a record signed with Ed25519 whose signed bytes the reading rule does not read, they answer `signed_occurred_at_unreadable`); it is corrected, and no row and no answer changed. The conformance corpus still holds 2,744 cases. No expected answer of a row changed.
No check, no answer and no code path of the package changed: compiled with its comments removed, its code differs in
one string only, the refusal of `src/gate.ts` when no key file is pinned, which now reads `no pinned key file: an
unverified record is never remembered; refused` (a label in parentheses after "remembered" is removed). Comments were
reworded the same way. The conformance runner of the offline verifier kit (`conformance_run.py`, release 0.5.1), told
`--without mldsa87`, expects the held-state file of every marked row that has a held-state input as the relying party
started with it, whether or not the row names `held_after`. This package has no copy of that runner: its conformance
test judges the 594 `record` rows of the conformance corpus, none of which carries a `needs` mark or a held-state
input, so the corrected corpus changes only this in that test (`test/conformance.test.ts`): three pinned digests, of the
corpus's `MANIFEST.sha256`, `README.md` and `tools/build.py`, and its manifest check, which now also requires
`needs.json` to be listed in `MANIFEST.sha256` (and the comment that describes that check). A correction to the 0.5.0 entry below: of the 2,369 rows of 0.4.0, two did change
(compared by script: none removed, 375 added, 2 changed): `c10-offline-pass-writes` and `c10-receipt-pass-writes` now
also expect the held log keys (`log_keys`) in `held_after`; the other 2,367 are unchanged.
A correction to the 0.3.0 entry below: it says the record check answers one set of rules shared with every public
verifier of Requisition's records; that set is the rules of the offline verifier kit's verifiers and of the
`requisition-aws` and `requisition-ts` packages, which the conformance corpus pins, and `README.md` now says so of the
code table.

The tests of release 0.5.0 have these faults, corrected here; the package's own code has none of them:

- They fail on Node 22.18.0, the lowest version the package allows. Two test files called
  `tls.setDefaultCACertificates`, which that version does not have. `test/tls-profile.test.ts` did not need the call and
  no longer makes it; `test/transport-trust.test.ts` uses it where it exists, and where it does not, the one test about it
  checks that it is absent, and that only a named CA file is trusted.
- They accepted one Unicode version only, 17.0, and Node 22.18.0 has 16.0. The character pairs that Node composes and
  Python's Unicode data of version 15.0.0 does not are now pinned for each of the two versions (20 pairs, the same in
  both), and on any other version the test fails with a message that says what to do.
- They fail on Node 24.24.0 and 26.15.1. One test said that Node and Python's `cryptography` 41.0.7 give the same answer
  on seven crafted Ed25519 cases. That holds on Node 22.18.0 and 22.23.2. Node 24.24.0 and 26.15.1 refuse three
  signatures, made under keys of small order or not in canonical form, that Python accepts. The package uses no such key on
  any version. The test now checks that, and that Node never accepts a case that Python refuses.
- Six of the 159 mutants of `tools/run_mutants.ts` were not made: the text each one replaces had changed in `src/`. They
  name the present text now, and the tests catch all 159.
- `.github/release/test-release-scripts.sh` failed in a checkout that holds the tag of its own version, because it made a
  test tag of the same name in a clone; those clones now take no tags.

`RELEASING.md` of release 0.5.0 has this fault, corrected here: the commands that copy the release tools out of the tree
failed in a clean checkout, because they copied files of npm packages that nothing had installed. Now the files of the
repository are copied and checked first; then the packages are installed in a folder of their own, never in the checkout,
and checked.

The test suite passes with Node 22.18.0, 22.23.2, 24.24.0 and 26.15.1 on Linux x86-64.

## 0.5.0

The record check answers the conformance corpus: its 594 `record` rows, unchanged. The corpus copy
(`test/vectors/conformance/`) is the offline verifier kit's of 2,744 cases, with its rows over records of version 1
the issuing system itself wrote and signed (its README, "Minted records"); `test/minted-records.test.ts` runs those of
classes `V1D`, `V1F` and `V1W` through `verifyRecord`, `readRecordFile` and `verifyRecordFile`. A signature line of a record of version 1 is closed: a member besides `key_id`, `algorithm` and `signature`, or two lines of one `key_id` and `algorithm`, is `envelope_malformed` in `verifyRecord`, as in the offline verifier kit's verifier. Changes a caller can
see:

- THE ENVELOPE OF VERSION 1 IS CLOSED. `verifyRecord` refuses a record of version 1 with any member beside
  `signed_payload`, `receipt_hash` and `signatures` (`envelope_malformed`). Before, a member such as a displayed
  `verdict` rode beside a pass.
- A VERDICT IS SIGNED BY ITS KIND ONLY. A decision signs `allow` or `deny`, a refusal `refuse`, and no other kind a
  verdict; a record that signs another is `lab_authority_group_inconsistent`. Before, a refusal or an outcome that
  signed `allow` passed.
- ONE RECORD FILE, ONE RECORD. `readRecordFile` throws `RecordFormAmbiguous` (`code` `record_form_ambiguous`) for a
  file that is itself a record (a four-field envelope, one whose receipt_hash is not text, an AgentReceipt form, a
  record of version 1) and also holds a record form under `decision`, `statement`, `record` or `receipt`, and for a
  file that holds two. Before, such a file was read as one of them. The code table's row `record_form_ambiguous`
  names `ts_lib`.

- `redactText` (and so `wouldRedact` and the intake checks of display values) now redacts a run of 65 or more key characters (letters, digits, `_`, `-`) that holds
  `secret` or `SECRET`, whatever follows the run (`.` or `/` included) and whatever the case of its letters. Before, such
  a run was left when a `.` or `/` followed it or when its letters were of mixed case. A run of 64 or fewer characters is
  answered as before. Every step of the redactor now takes time linear in the length of its text (a long run of `-`, a
  long run of `secret-`, or a long run of scheme-like text used to take time quadratic in its length).
- `readRecordFile` (and so `verifyRecordFile`) takes the record forms requisition-aws's `bin/verify_offline.py` takes,
  so one record file gets one answer: a file that is a four-field envelope is the record, whatever members ride beside
  its fields; otherwise the record is the envelope under `decision`, `statement` or `record`, and a member under one
  of those names that is not an envelope holds no record. A file holding two records (two of those names, or one
  beside an AgentReceipt form under `receipt`) is not read (it throws). Before, it read only `decision`: a file under
  `statement` or `record` was refused `record_malformed`, and a file holding a record under both `decision` and
  `statement` was judged by its `decision`.
- The package has keywords.
- RELEASING.md: the AWS sign-in and the release key are checked before the tag is made.
- Records of version 1 are read (the record format, chapters 6a and 7.5): `verifyRecord` judges a record with a member
  `signatures` as the offline verifier kit's verifier of version 1 judges it (`src/v1.ts`: an in-file port of its
  order, ECDSA P-384 by a copy of its arithmetic in BigInt, ML-DSA-87 by the pinned `@noble/post-quantum` through
  `src/pq.ts`), under two new options, `floor` and `v1Keys`, both required for such a record; `floor` with a record of
  version 0 throws. A record whose signatures verify is then held to the two rules every reader of a record of version
  1 holds alike, under `bin/lab-verify`'s codes: the family of version 1 (the signed `schema_version`, a `receipt_type`
  of the closed list of its twelve kinds, the profile `production`; else `lab_record_family_unsupported`) and the
  authority group of the record format (else `lab_authority_group_inconsistent`). With `expect`, the binding is checked
  as for version 0 (an approval and an enrolment record bind no act: `act_hash_mismatch`). The index exports `judgeV1`,
  `isRecordV1`, `FLOORS` and the types `VerifyOptions` and `V1Verdict`. No verdict on a record of version 0 changed.
- What a pass says: a statement of record version 1 (signed `receipt_type` `requisition.statement.v1`, with `exp` and no
  `verdict`) is reported as a statement, "This statement was valid until" its `exp`, as a lab statement is (`verify.ts`,
  the same rule as the Requisition verifiers).
- `test/vectors/record_v1_reader_vectors.v1.json`: records of version 1 the issuing system's lab path wrote, generated
  cases over them, each with the kit's answer, forged records signed by the issuing system's keys, each with the code
  every reader refuses it with, and a bank of authority groups with the issuing system's answer on each;
  `test/record-v1.test.ts` holds `verifyRecord` to it. The conformance corpus's code table names `ts_lib` beside the
  kit's codes of version 1 it now prints and the two codes of the family and the authority group (the corpus's cases
  are unchanged), and `test/code-table.test.ts` reads `src/v1.ts` too.

- Plain http no longer goes to the name `localhost`: a name resolves where a resolver or a hosts file says, and the
  bearer credential would follow it in clear text. Loopback by IP literal (127.0.0.0/8, `::1`) is unchanged; use
  `http://127.0.0.1` or `https`.

- Every key of the conformance corpus's key files is one that `test/vectors/conformance/tools/build.py` derives from the corpus's published seed: the records of the 375 rows over records of version 1 and a log are the issuing system's output signed under the development keys the seed gives (`lab-dev-ed25519`, `lab-dev-mldsa87`) and under fresh log keys, and `test/vectors/conformance/tools/check_lab_keys.py` refuses a key file with any other entry (over the corpus's 3 key files, 6 entries, 0 not derived). The rows keep their ids and their expected answers; only the held states the log rows write changed, as the log key's digest did. The corpus here is the offline verifier kit's, byte for byte.

- Community documents: `SECURITY.md` gains the section "Reporting a vulnerability" (a private report, what to include, the time to a first answer, which versions get fixes), and the repository gains `CONTRIBUTING.md` and `GOVERNANCE.md`.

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
  retired, standby and test keys: a retired key verifies only the digest lists it signed, a standby key signs only a revocation of the release key);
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
