# The Ed25519 public keys of the evaluation environment's lab

`ed25519-public-keys.json` holds the two genuine Ed25519 public keys of Requisition's evaluation environment as of
2026-11-10, each with its signer label:

- `dev`: the lab's dev key, the Ed25519 entry of the lab instance's key file that requisition-aws commits as
  `tests/fixtures/real_lab_chain/aws-instance/instance-lab-keys.json`;
- `kms`: the Ed25519 public key an AWS KMS key of the evaluation environment returned through `GetPublicKey`, which
  requisition-aws commits as `tests/fixtures/kms_lab_key/ed25519-public-key.json`.

Key ids, notes, fingerprints and the ARN of the evaluation environment's KMS key are left out (the ARN names a real
AWS account). A public key is
published by design. The two keys are the Ed25519 keys of the two key files the evaluation environment's deployments
wrote on 2026-11-09 and 2026-11-10 (compared 2026-11-16: the same set of two). `test/key-rule.test.ts` checks both
against the prime-order rule and pins this file:

```
0d62945287b3f3ec3e33e0ef3b9dd5e8f48325e1331f78c831f9073e474ed7cb  ed25519-public-keys.json
```
