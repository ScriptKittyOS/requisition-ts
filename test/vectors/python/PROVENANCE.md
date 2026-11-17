# Vectors generated from the Python reference (requisition-aws)

The seven `.json` files here are written by `tools/gen_python_vectors.py`, run over a requisition-aws clone whose
`requisition_aws/` folder is the git tree below (`git rev-parse HEAD:requisition_aws`). Each file's `meta` names that
tree. `intake.json` is also committed in requisition-aws, byte for byte, as `tests/vectors/intake/intake.json`, and both
repositories replay it against their own intake.

requisition_aws tree: `d7c9330bbdf5d28edfa97d30f93647c94cfcfcf5`
generated with: `python3 -I tools/gen_python_vectors.py <requisition-aws clone> test/vectors/python` (Python 3.12.3,
unicodedata 15.0.0, cryptography 41.0.7)

| file | SHA-256 |
|---|---|
| `bound.json` | `470f06664d5f6096d0b35425d497f8678c615c4ada091b8c70baae706a39dce9` |
| `canonical.json` | `6b3a060698917c5b36203ce891c2722a09d1b323e48f626faa980bb5482e5fb9` |
| `catalog.json` | `e39f1ec33f192591f2896d52f98a7e2b28330b67739ade1c8400bea079489988` |
| `ed25519.json` | `5b71b9f70641fdb4307875fbd18b9a2645955ca4f29709c371f04a28936e3c5d` |
| `intake.json` | `bd6888a77c5624057bdd21269eae9ebb6e22ef4670b90bea93e39c2b537e2418` |
| `refund-scenario.json` | `e840038c72a54257ca0a1fc7ca6b943f53cd07d1186d527b60b32e82d0a4dba6` |
| `unicode.json` | `39ab2abb7304e15e3790ffdabc463915b94df3e00b96c96be2369aa0b39417be` |

Never edit these by hand. This package's tests check each file's SHA-256 against this table and its `meta` against the
tree. That the files are what the Python reference produces is checked where both repositories exist:
`python3 -I tools/gen_python_vectors.py --check <requisition-aws clone> test/vectors/python` regenerates them in memory
and compares them byte for byte (it writes nothing).
