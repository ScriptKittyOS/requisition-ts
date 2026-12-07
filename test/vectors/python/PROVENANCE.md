# Vectors generated from the Python reference (requisition-aws)

The seven `.json` files here are written by `tools/gen_python_vectors.py`, run over a requisition-aws clone whose
`requisition_aws/` folder is the git tree below (`git rev-parse HEAD:requisition_aws`). Each file's `meta` names that
tree. `intake.json` is also committed in requisition-aws, byte for byte, as `tests/vectors/intake/intake.json`, and both
repositories replay it against their own intake.

requisition_aws tree: `4987b7c9b43d88c7e4c231029ce75f99be3fdbb4`
generated with: `python3 -I tools/gen_python_vectors.py <requisition-aws clone> test/vectors/python` (Python 3.12.3,
unicodedata 15.0.0, cryptography 41.0.7)

| file | SHA-256 |
|---|---|
| `bound.json` | `7c43ccb77ce01111dd23f96ddae663df550160479cb1074301da7923324e6ac6` |
| `canonical.json` | `9022805db4b11bac556b4f04eecf7a07ac78735bd74547a8d06a7173647e69b8` |
| `catalog.json` | `4d9da8ecc908c8869f43a825be3ae242b62073b7cabb1e035d3c24c2772751bd` |
| `ed25519.json` | `5350c2e1572740d69dc9526e3645084f062ab43eca9fe99356286f7cd7172510` |
| `intake.json` | `ae3e306182d01c95b24355a7c2902ec7588598a70eeb4ee30a290f5c874bd75c` |
| `refund-scenario.json` | `ad432d1cd02d2eb2786479b31994c7af919aa9570fa481658293c323703c43bb` |
| `unicode.json` | `781273988c8ae7f09d137a7f6c68e7e17b7ba6276afd8b22587a65e8f11f9739` |

Never edit these by hand. This package's tests check each file's SHA-256 against this table and its `meta` against the
tree. That the files are what the Python reference produces is checked where both repositories exist:
`python3 -I tools/gen_python_vectors.py --check <requisition-aws clone> test/vectors/python` regenerates them in memory
and compares them byte for byte (it writes nothing).
