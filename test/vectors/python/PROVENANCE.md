# Vectors generated from the Python reference (requisition-aws)

The seven `.json` files here are written by `tools/gen_python_vectors.py`, run over a requisition-aws clone whose
`requisition_aws/` folder is the git tree below (`git rev-parse HEAD:requisition_aws`). Each file's `meta` names that
tree. `intake.json` is also committed in requisition-aws, byte for byte, as `tests/vectors/intake/intake.json`, and both
repositories replay it against their own intake.

requisition_aws tree: `9006aacc2210a0470fed1cc53503f47ff843522b`
generated with: `python3 -I tools/gen_python_vectors.py <requisition-aws clone> test/vectors/python` (Python 3.12.3,
unicodedata 15.0.0, cryptography 41.0.7)

| file | SHA-256 |
|---|---|
| `bound.json` | `6fca731aa58923bad8d8fbf7500d855dbebb92fd742352b2b08a091e1541d6ec` |
| `canonical.json` | `a42797e8ce3c71d478bcd49f1d282a1ad2971a046025986adb99f533e681a4c9` |
| `catalog.json` | `726e5c75d5c59010a1122cb7ad00bdbda2db3039443a4a701b8eb1e417d3e931` |
| `ed25519.json` | `db4529375006604af865d21b4748d920194fb99ab77ca6015b3a920043d703c1` |
| `intake.json` | `5905a2bc1c446da041b97c3eba378fe9f7887cb218f574db58cc8419241b9b1f` |
| `refund-scenario.json` | `3c55b619d710dfda199e08f161d2bad7b14d6b53df76e4adc70eabd78059af31` |
| `unicode.json` | `2e38ae0886b4e2b1b72f00de267395ea40db77d76235a0e6791fe08812854c59` |

Never edit these by hand. This package's tests check each file's SHA-256 against this table and its `meta` against the
tree. That the files are what the Python reference produces is checked where both repositories exist:
`python3 -I tools/gen_python_vectors.py --check <requisition-aws clone> test/vectors/python` regenerates them in memory
and compares them byte for byte (it writes nothing).
