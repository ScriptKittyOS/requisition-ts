# Vectors generated from the Python reference (requisition-aws)

The seven `.json` files here are written by `tools/gen_python_vectors.py`, run over a requisition-aws clone whose
`requisition_aws/` folder is the git tree below (`git rev-parse HEAD:requisition_aws`). Each file's `meta` names that
tree. `intake.json` is also committed in requisition-aws, byte for byte, as `tests/vectors/intake/intake.json`, and both
repositories replay it against their own intake.

requisition_aws tree: `addb5b6ca3c7a2e0c8b3ee6137dc6823028f2cc2`
generated with: `python3 -I tools/gen_python_vectors.py <requisition-aws clone> test/vectors/python` (Python 3.12.3,
unicodedata 15.0.0, cryptography 41.0.7)

| file | SHA-256 |
|---|---|
| `bound.json` | `64721044feb20af4e9a3e0173066acb0c49a75dde81e8b03c3cc4d1ba3f813be` |
| `canonical.json` | `0664945fdba29eb879e211efd3db65c2ea9adfcfa38a995789c09cb9fae14ea6` |
| `catalog.json` | `81c530ec483bb29c1d80092ab56b49201b0be7912c12b03df9e895d9c66137f3` |
| `ed25519.json` | `ded088fa1ce765a38707b1f059f947e27ac161d468d53b489c1cd444a9b63029` |
| `intake.json` | `ccb28ce3fe2bd5a3c50eb001c49968783cba52937fff0ceb8deb991ec1cf4472` |
| `refund-scenario.json` | `e1a22642ca88b72380c2e1f64abe16b3040eea68476522cc250ac8558fa46ce1` |
| `unicode.json` | `98399c72e8c431ae396ac73e14ec68ed8fcba416bd56ea67278d1ec6b2d7b0c5` |

Never edit these by hand. This package's tests check each file's SHA-256 against this table and its `meta` against the
tree. That the files are what the Python reference produces is checked where both repositories exist:
`python3 -I tools/gen_python_vectors.py --check <requisition-aws clone> test/vectors/python` regenerates them in memory
and compares them byte for byte (it writes nothing).
