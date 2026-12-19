# Third-party files

This repository is licensed under the Apache License 2.0 (`LICENSE`, `NOTICE`). The files below are not its own
work. Each keeps its own licence. None of them is in the npm package.

| file | what it is | licence | licence text |
|---|---|---|---|
| `test/vectors/mldsa87/wycheproof_mldsa_87_verify_test.json` | C2SP Wycheproof test vectors at commit `d17cc89f`, byte for byte (`test/vectors/mldsa87/PROVENANCE.md`) | Apache-2.0 | `test/vectors/mldsa87/LICENSE.wycheproof` |
| `test/vectors/mldsa87/acvp_sigver_mldsa87_pure_external.json` | NIST ACVP-Server v1.1.0.43 test vectors, a subset (`test/vectors/mldsa87/PROVENANCE.md`) | NIST-developed software notice | `test/vectors/mldsa87/LICENSE.nist-acvp-server` |
| `test/vectors/canonical_v4/vectors.jsonl` | 8 rows copied from probityai/agent-evidence-vectors at commit `13247ea5` (`test/vectors/canonical_v4/PROVENANCE.md`), re-encoded into the file's row shape | Apache-2.0 | `LICENSE` (the same licence text) |
| `test/vectors/canonical_v4/vectors.jsonl` | 66 rows made from the samples of RFC 8785 (`test/vectors/canonical_v4/PROVENANCE.md`) | IETF Trust Legal Provisions | none shipped |

The package's runtime dependencies (`@noble/curves`, `@noble/post-quantum`, and through them `@noble/hashes` and
`@noble/ciphers`) are installed by npm from the registry, not copied here; each is MIT-licensed according to
`package-lock.json`.
