# Changelog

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
