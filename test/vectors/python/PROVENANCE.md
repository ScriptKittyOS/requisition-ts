# Vectors generated from the Python reference (requisition-aws)

The seven `.json` files here are written by `tools/gen_python_vectors.py`, run over a requisition-aws clone whose
`requisition_aws/` folder is the git tree below (`git rev-parse HEAD:requisition_aws`). Each file's `meta` names that
tree. `intake.json` is also committed in requisition-aws, byte for byte, as `tests/vectors/intake/intake.json`, and both
repositories replay it against their own intake.

requisition_aws tree: `a398ba8bd5cadbb35c3b8aa360fbee532e23a17b`
generated with: `python3 -I tools/gen_python_vectors.py <requisition-aws clone> test/vectors/python` (Python 3.12.3,
unicodedata 15.0.0, cryptography 41.0.7)

| file | SHA-256 |
|---|---|
| `bound.json` | `a134b661ee150b63159ac408adb46013202b2948ad4472e63dca274b4f7e1bd0` |
| `canonical.json` | `53023bd1f1af86d2f7d9cc18b01ca6a5b87dbc356bdd0554ece257fa4241c268` |
| `catalog.json` | `f20a42bf069861444de900f73c06e379e86c92850887b27f7c630dc776de5a03` |
| `ed25519.json` | `50d89b8fa12d080bf129a3fe9d2b3e7b1b23f461046af4ee4ee6dc90b9f01c71` |
| `intake.json` | `f21c007a8e5b84ce4a40f5aa3cbd9672f2e0a27c851f5a0cb44b96e2d1225969` |
| `refund-scenario.json` | `f04320b10fae125a6b3d8df607db77ad9b3fc9a3c453da586904a641b6a9e24b` |
| `unicode.json` | `7892a412a534787e417a1deb7238d3633285b39ba73aa640fbf9280bc413197c` |

Never edit these by hand. This package's tests check each file's SHA-256 against this table and its `meta` against the
tree. That the files are what the Python reference produces is checked where both repositories exist:
`python3 -I tools/gen_python_vectors.py --check <requisition-aws clone> test/vectors/python` regenerates them in memory
and compares them byte for byte (it writes nothing).
