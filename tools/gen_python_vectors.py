# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Generate the shared test vectors from the Python reference (requisition-aws), so the TypeScript
port is pinned to what the Python adapters actually emit, byte for byte.

Usage (stdlib only; nothing is written outside OUT_DIR; no network):

    python3 -I tools/gen_python_vectors.py <requisition-aws clone> <OUT_DIR>
    python3 -I tools/gen_python_vectors.py --check <requisition-aws clone> test/vectors/python

The clone's requisition_aws/ folder must be the pinned tree, with no local changes (checked below): the pin
is the git tree of the code the vectors come from, so it holds for any commit that carries that code. The
script imports the reference's own modules (canonical, client, store, gate); it never edits them. --check
writes nothing: it generates the files in memory and compares them, byte for byte, with the ones in the folder
(exit 0 when every file is equal, 1 otherwise). It needs both repositories, so it is run where both exist;
test/vectors/python/PROVENANCE.md records the pin and each file's sha256, and this package's tests check those. Every
value is written as JSON with ensure_ascii=True, so lone surrogates and non-BMP characters survive
the trip into JavaScript's JSON.parse unchanged.

The output is deterministic (a fixed random seed and fixed instants): re-running it over the same
commit gives the same bytes, which test/refund-parity.test.ts checks when REQUISITION_AWS_REF is set.

Also bound.json (gate.py's bound members, read with ast), ed25519.json (seven
crafted cases verified by Python `cryptography`; needs it importable under -I) and unicode.json (Python's
Cc/Cf/Zl/Zp code points, canonical composition pairs and NFC-changing code points).
"""

import base64
import json
import os
import random
import subprocess
import sys

# the git tree of requisition-aws's requisition_aws/ folder (`git rev-parse HEAD:requisition_aws`)
PINNED_TREE = "a398ba8bd5cadbb35c3b8aa360fbee532e23a17b"
SEED = 20261110


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def main(argv):
    check = len(argv) == 4 and argv[1] == "--check"
    if check:
        argv = argv[:1] + argv[2:]
    if len(argv) != 3:
        print(__doc__)
        return 2
    ref, out = os.path.abspath(argv[1]), os.path.abspath(argv[2])
    tree = subprocess.run(["git", "-C", ref, "rev-parse", "HEAD:requisition_aws"], capture_output=True, text=True,
                          check=True).stdout.strip()
    if tree != PINNED_TREE:
        print(f"refusing: {ref}'s requisition_aws/ is tree {tree}, not the pinned {PINNED_TREE}", file=sys.stderr)
        return 2
    dirty = subprocess.run(["git", "-C", ref, "status", "--porcelain", "--", "requisition_aws"],
                           capture_output=True, text=True, check=True).stdout.strip()
    if dirty:
        print(f"refusing: {ref}/requisition_aws has local changes", file=sys.stderr)
        return 2
    sys.path.insert(0, ref)
    from requisition_aws import canonical  # noqa: E402
    from requisition_aws.client import Client, loads_strict, loads_tool_call  # noqa: E402
    from requisition_aws.gate import arguments_object, idempotency_key_for, result_digest  # noqa: E402
    from requisition_aws.store import idempotency_key  # noqa: E402

    rng = random.Random(SEED)

    # --- 1. the encoder over random float-free terms (JS-hostile keys included) ------------------
    alphabet = ["a", "b", "1", "10", "2", "_", "é", "😂", " ", "\u0001", "\u007f", "\r", "\n", "\"", "\\",
                "/", "€", "דּ", "﻿", " ", "__proto__", "constructor", "toString", "\u0080", "퟿", ""]

    def word():
        return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 4)))

    def term(depth):
        kind = rng.randint(0, 7 if depth < 4 else 4)
        if kind == 0:
            return None
        if kind == 1:
            return rng.choice([True, False])
        if kind == 2:
            return rng.choice([0, 1, -1, 9007199254740991, -9007199254740991, rng.randint(-2**53 + 1, 2**53 - 1)])
        if kind in (3, 4):
            return word()
        if kind == 5:
            return [term(depth + 1) for _ in range(rng.randint(0, 3))]
        return {word(): term(depth + 1) for _ in range(rng.randint(0, 4))}

    encode_cases = []
    for _ in range(600):
        value = term(0)
        encode_cases.append({"value": value, "bytes_b64": b64(canonical.encode(value))})
    for value in ({"__proto__": {"x": 1}}, {"10": 1, "2": 2, "1": 3, "a": 4}, {"😂": 1, "￿": 2},
                  "  ", {"": ""}, [], {}):
        encode_cases.append({"value": value, "bytes_b64": b64(canonical.encode(value))})

    refusals = []
    for value, where in (("\ud800", "lone high surrogate"), ({"k\udc00": 1}, "lone low surrogate in a key")):
        try:
            canonical.encode(value)
            raise SystemExit(f"expected a refusal: {where}")
        except canonical.CanonicalRefusal as refusal:
            refusals.append({"value": value, "code": refusal.code, "what": where})

    # --- 2. act hash, display digest, preimage ------------------------------------------------------
    hashes = []
    for _ in range(200):
        args = {word() or "k": term(1) for _ in range(rng.randint(1, 4))}
        args.pop("act_type", None)
        act_type = rng.choice(["payments.refund_send", "lab.echo", "x"])
        hashes.append({"act_type": act_type, "args": args,
                       "preimage_b64": b64(canonical.preimage(act_type, args)),
                       "act_hash": canonical.act_hash(act_type, args),
                       "display_digest": canonical.display_digest(args)})
    preimage_refusals = []
    for act_type, args in (("x", {"act_type": "y"}), ("", {"a": 1}), ("x", [1])):
        try:
            canonical.preimage(act_type, args)
            raise SystemExit("expected a preimage refusal")
        except canonical.CanonicalRefusal as refusal:
            preimage_refusals.append({"act_type": act_type, "args": args, "code": refusal.code})

    # --- 3. intake: raw JSON text -> loads_tool_call (the tool-call body reader) -> check_arguments -> the code
    raw_cases = [
        '{"a":1}', '{"a":1.0}', '{"a":1e2}', '{"a":-0}', '{"a":9007199254740991}', '{"a":9007199254740992}',
        '{"a":-9007199254740992}', '{"a":null}', '{"a":[1,null]}', '{"a":"x\\u0000"}', '{"a":"\\u200b"}',
        '{"a":"e\\u0301"}', '{"a":"\\u00e9"}', '{"a":"sk-abc"}', '{"a":"Bearer abc"}', '{"a":"\\u2028"}',
        '{"act_type":"x"}', '{"members":[]}', '{"a":{"b":{"c":"ok"}}}', '{"a":{"b":{"c":1.5}}}',
        '{"a":1,"a":2}', '[1]', '"s"', '{"__proto__":{"polluted":true}}', '{"k\\u200b":1}',
        '{"a":"line\\nbreak"}', '{"a":"tab\\there"}', '{"a":"password=hunter2"}', '{"a":true,"b":false}',
        # NaN/Infinity: Python refuses them at parse, as TS does
        '{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}', '{"a":"\\ud800"}', '{"a":1e23}',
        '{"a":100000000000000000000000}', '{"a":-100000000000000000000000}',
        # a lexeme that is not a finite double (loads_strict parse_float refuses it)
        '{"a":1e400}', '{"a":-1e400}',
        # a float member is float_refused with its path, before any other check; a non-object stays malformed_member
        '{"a":1.5}', '{"a":-0.0}', '{"a":0.0}', '{"a":1e5}', '{"a":1E5}', '{"a":1e-7}', '{"a":-2.5e+3}',
        '{"a":[1,2.5]}', '{"a":{"b":[0,{"c":-1.25}]}}', '{"a":"x\\u0000","b":1.5}', '{"a":"\\u200b","b":0.5}',
        '{"a":null,"b":0.5}', '{"act_type":1.5}', '{"b":1.5,"a":2.5}', '{"members":[0.5]}', '1.5', '[1.5]',
        # an integer outside +-(2^53-1) reaches intake (malformed_member); one that is not a finite double is refused
        '{"a":{"b":[0,-9007199254740993]}}', '{"a":1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000}', '{"a":10000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000}',
    ]
    intake = []
    for text in raw_cases:
        entry = {"text": text}
        try:
            value = loads_tool_call(text)
        except ValueError:
            entry["parse"] = "refused"
            intake.append(entry)
            continue
        try:
            canonical.check_arguments(value)
            entry["code"] = None
            entry["bytes_b64"] = b64(canonical.encode(value))
        except canonical.IntakeRefusal as refusal:
            entry["code"], entry["path"] = refusal.code, refusal.path
        intake.append(entry)

    # --- 4. the argument schema (the refund act type's seed display_schema) ------------------------
    schema_entries = [
        {"path": "agent", "type": "s", "required": True, "min_length": 1, "max_length": 64},
        {"path": "session", "type": "s", "required": True, "min_length": 1, "max_length": 64},
        {"path": "tool", "type": "enum", "required": True, "values": ["payments.refund_send"]},
        {"path": "args", "type": "obj", "required": True},
        {"path": "args.amount_minor", "type": "i", "required": True, "min": 1, "max": 100000000},
        {"path": "args.currency", "type": "enum", "required": True, "values": ["USD", "EUR", "GBP"]},
        {"path": "args.account", "type": "s", "required": True, "min_length": 1, "max_length": 64},
        {"path": "args.reason", "type": "s", "required": True, "min_length": 1, "max_length": 200},
    ]
    schema = canonical.ArgsSchema(schema_entries)
    good = arguments_object("refund-agent", "s-1", "payments.refund_send",
                            {"amount_minor": 1250, "currency": "USD", "account": "acct-7781", "reason": "duplicate charge"})
    mutations = [
        ("amount zero", ["args", "amount_minor"], 0), ("amount over", ["args", "amount_minor"], 100000001),
        ("amount string", ["args", "amount_minor"], "10"), ("amount bool", ["args", "amount_minor"], True),
        ("currency JPY", ["args", "currency"], "JPY"), ("extra arg", ["args", "cc"], "someone"),
        ("reason long", ["args", "reason"], "x" * 201), ("reason 200", ["args", "reason"], "x" * 200),
        ("tool other", ["tool"], "other.tool"), ("top extra", ["extra"], 1),
        ("redactable account", ["args", "account"], "sk-live"), ("agent empty", ["agent"], ""),
        ("args not object", ["args"], [1]), ("reason non-BMP 200", ["args", "reason"], "😂" * 200),
        ("reason non-BMP 201", ["args", "reason"], "😂" * 201),
        ("amount float", ["args", "amount_minor"], 12.5), ("amount -0.0", ["args", "amount_minor"], -0.0),
        ("amount integral float", ["args", "amount_minor"], 1250.0), ("account float", ["args", "account"], 1.5),
        ("tool float", ["tool"], 1.0), ("extra float arg", ["args", "cc"], 0.5),
    ]
    schema_cases = [{"what": "good", "args": good, "code": None}]
    for what, path, value in mutations:
        args = json.loads(json.dumps(good))
        target = args
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        entry = {"what": what, "args": args}
        try:
            schema.validate(args)
            entry["code"] = None
        except canonical.IntakeRefusal as refusal:
            entry["code"], entry["path"] = refusal.code, refusal.path
        schema_cases.append(entry)
    missing = json.loads(json.dumps(good))
    del missing["args"]["reason"]
    try:
        schema.validate(missing)
    except canonical.IntakeRefusal as refusal:
        schema_cases.append({"what": "reason missing", "args": missing, "code": refusal.code, "path": refusal.path})

    # --- 5. THE REFUND SCENARIO: every body the Python adapter sends, byte for byte ----------------
    principal = "rqp_" + "0" * 32
    # bodies only: nothing is sent; the credential is in the server's form, the only one the client takes
    client = Client("http://127.0.0.1:1", "rqc_" + "0" * 16 + "_" + "0" * 64 + "_" + "0" * 8, principal)
    act_type = "payments.refund_send"
    act_hash = canonical.act_hash(act_type, good)
    token = "0123456789abcdef"
    propose_key = idempotency_key_for(act_hash, token)
    statement_id = "5" * 64
    nonce = idempotency_key("agentcore-mcp-target", "target-1", "", 7, act_hash)
    not_after = "2026-11-09T12:02:00Z"
    result_text = "refund sent: 1250 USD to acct-7781"
    scenario = {
        "principal": principal,
        "act_type": act_type,
        "tool_args": good["args"],
        "arguments_object": good,
        "act_hash_alg": canonical.ACT_HASH_ALG,
        "act_hash": act_hash,
        "display_digest": canonical.display_digest(good),
        "preimage_b64": b64(canonical.preimage(act_type, good)),
        "propose_body_b64": b64(client.propose_body(act_type, good)),
        "propose_token": token,
        "propose_idempotency_key": propose_key,
        "propose_body_with_key_b64": b64(client.propose_body(act_type, good, idempotency_key=propose_key)),
        "statement_id": statement_id,
        "nonce_parts": ["agentcore-mcp-target", "target-1", "", 7, act_hash],
        "nonce": nonce,
        "not_after": not_after,
        "execute_body_b64": b64(client.execute_body(act_type, good, statement_id, nonce, not_after)),
        "result_text": result_text,
        "result_digest": result_digest(result_text),
        "result_digest_of_object": result_digest({"ok": True, "id": "r-1"}),
        "decision_receipt_hash": "6" * 64,
        "outcome_body_b64": b64(client.outcome_body(statement_id, "6" * 64, "succeeded", result_digest(result_text))),
        "outcome_body_failed_b64": b64(client.outcome_body(statement_id, "6" * 64, "failed", result_digest(result_text),
                                                           "tool_error")),
    }
    keys = []
    for parts in (["a", 1], ["a", "1"], [1, "a"], ["gw", "sess", 7, "h"], ["gw", "sess", "7", "h"], []):
        keys.append({"parts": parts, "key": idempotency_key(*parts)})

    # --- 6. bound members (gate.py, read with ast), Ed25519 parity, Unicode tables ------------
    import ast
    import unicodedata
    tree = ast.parse(open(os.path.join(ref, "requisition_aws", "gate.py"), encoding="utf-8").read())
    funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}

    def assigned(fn, name):
        for node in ast.walk(funcs[fn]):
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                return node.value
        raise SystemExit(f"gate.py {fn} has no {name}")

    def constants(fn):
        return sorted({n.value for n in ast.walk(funcs[fn]) if isinstance(n, ast.Constant) and isinstance(n.value, str)})

    bound = {
        "statement_bound": [k.value for k in assigned("_read", "expected").keys],
        "decision_bound": [e.value for e in assigned("_check_decision", "bound").elts],
        "decision_also_checked": [c for c in ("display_projection_digest", "exec_not_after")
                                  if c in constants("_check_decision")],
    }

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

    P = 2**255 - 19
    L = 2**252 + 27742317777372353535851937790883648493
    message = b"requisition ed25519 parity"
    baseline_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    from cryptography.hazmat.primitives import serialization
    baseline_pk = baseline_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    baseline_sig = baseline_key.sign(message)
    identity = b"\x01" + b"\x00" * 31
    zero_sig = identity + b"\x00" * 32
    s_plus_l = (int.from_bytes(baseline_sig[32:], "little") + L).to_bytes(32, "little")
    cases = [
        ("valid baseline", baseline_pk, baseline_sig, False),
        ("identity key, R=identity, S=0", identity, zero_sig, True),
        ("order-8 key, R=identity, S=0", bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), zero_sig, True),
        ("non-canonical key y=p+1, R=identity, S=0", (P + 1).to_bytes(32, "little"), zero_sig, True),
        ("identity with the sign bit (x=0), R=identity, S=0", b"\x01" + b"\x00" * 30 + b"\x80", zero_sig, True),
        ("valid key, S+L", baseline_pk, baseline_sig[:32] + s_plus_l, False),
        ("valid key, non-canonical R (y=p+1)", baseline_pk, (P + 1).to_bytes(32, "little") + baseline_sig[32:], False),
    ]
    ed_cases = []
    for what, pk, sig, key_refused_ts in cases:
        try:
            Ed25519PublicKey.from_public_bytes(pk).verify(sig, message)
            verdict = "accept"
        except InvalidSignature:
            verdict = "reject"
        except ValueError:
            verdict = "key_load_error"
        ed_cases.append({"what": what, "public_key_hex": pk.hex(), "signature_hex": sig.hex(), "message_hex": message.hex(),
                         "python": verdict, "ts_key_refused": key_refused_ts})
    import cryptography
    from requisition_aws import keys as rkeys  # ed25519_key_acceptable
    for c in ed_cases:
        c["python_key_acceptable"] = rkeys.ed25519_key_acceptable(bytes.fromhex(c["public_key_hex"]))
    encodings = []
    for y in list(range(0, 20)) + [P - k for k in range(1, 20)] + [P + k for k in range(0, 19)]:
        for sign in (0, 1):
            raw = bytearray(y.to_bytes(32, "little"))
            raw[31] |= sign << 7
            encodings.append(bytes(raw))
    encodings += [bytes.fromhex(h) for h in (  # libsodium's small-order blocklist (canonical and not)
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")]
    for i in range(12):
        k = Ed25519PrivateKey.from_private_bytes(bytes([i + 1]) * 32)
        encodings.append(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    key_acceptable = [{"public_key_hex": e.hex(), "python": rkeys.ed25519_key_acceptable(e)} for e in encodings]
    ed25519 = {"cryptography": cryptography.__version__, "cases": ed_cases, "key_acceptable": key_acceptable}

    # --- 7. the tool digest (catalog.py): tool digests, pinned digests, the v2 refund scenario ---------------
    from requisition_aws import catalog
    defs = [
        # the fake upstream's refund tool (test/support/fake-upstream.ts TOOLS[0]); a test pins them equal
        '{"name":"payments_refund_send","title":"Send a refund","description":"Refund a customer\'s payment.",'
        '"inputSchema":{"type":"object","properties":{"amount_minor":{"type":"integer"},"currency":{"type":"string"},'
        '"account":{"type":"string"},"reason":{"type":"string"}},"required":["amount_minor","currency","account","reason"]}}',
        '{"name":"t","title":"T","description":"does t","inputSchema":{"type":"object"},"outputSchema":{"type":"object"},'
        '"annotations":{"readOnlyHint":false},"icons":[{"src":"x"}],"_meta":{"x":1}}',
        '{"name":"t","description":"does t"}', '{"name":"t","description":"does t."}',
        r'{"name":"t","description":"caf\u00e9 \u2028 \ud83d\ude02 \u0001"}',
        '{"name":"t","inputSchema":{"type":"object","properties":{"x":{"type":"number","minimum":0.5}}}}',
        '{"name":"t","inputSchema":{"type":"object","properties":{"x":{"type":"integer","maximum":1e2}}}}',
        '{"description":"no name"}', '[1]', '{"name":1}',
        '{"name":"t","annotations":{"title":"A","destructiveHint":true,"idempotentHint":false}}',
    ]
    digests = []
    for text in defs:
        definition = loads_strict(text)
        entry = {"definition_json": text}
        try:
            entry["digest"] = catalog.tool_digest(definition)
            entry["view_b64"] = b64(canonical.encode(catalog.definition_view(definition)))
        except catalog.CatalogRefusal as refusal:
            entry["refusal"] = refusal.code
        digests.append(entry)
    fake_digest = digests[0]["digest"]
    v2 = "payments.refund_send_v2"
    schema_v2 = [dict(r) for r in schema_entries]
    for r in schema_v2:
        if r["path"] == "tool":
            r["values"] = [v2]
    schema_v2.append({"path": "tool_digest", "type": "enum", "required": True, "values": [fake_digest, "ab" * 48]})
    v2_args = arguments_object("refund-agent", "s-1", v2, good["args"], tool_digest=fake_digest)
    catalog_out = {
        "members": list(catalog.MEMBERS), "digests": digests, "schema_v2": schema_v2,
        "pinned_digests": list(catalog.pinned_digests(schema_v2)),
        "v2_scenario": {"act_type": v2, "tool_args": good["args"], "tool_digest": fake_digest, "arguments_object": v2_args,
                        "act_hash": canonical.act_hash(v2, v2_args), "display_digest": canonical.display_digest(v2_args),
                        "propose_body_b64": b64(client.propose_body(v2, v2_args))},
    }
    canonical.ArgsSchema(schema_v2).validate(v2_args)
    try:
        catalog.pinned_digests([{"path": "tool_digest", "type": "s", "required": True}])
        raise SystemExit("expected a pinned_digests refusal")
    except ValueError:
        catalog_out["pinned_refusal"] = "a tool_digest member must be an enum of digests"

    forbidden, pairs, nfc_changing = [], [], []
    for cp in range(0x110000):
        ch = chr(cp)
        if 0xD800 <= cp <= 0xDFFF:
            continue
        if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            forbidden.append(cp)
        if unicodedata.normalize("NFC", ch) != ch:
            nfc_changing.append(cp)
        dec = unicodedata.decomposition(ch)
        if dec and not dec.startswith("<"):
            parts = [int(x, 16) for x in dec.split()]
            if len(parts) == 2 and unicodedata.normalize("NFC", chr(parts[0]) + chr(parts[1])) == ch:
                pairs.append([parts[0], parts[1], cp])
    unicode_tables = {"unidata_version": unicodedata.unidata_version, "forbidden": forbidden,
                      "composition_pairs": pairs, "nfc_changing": nfc_changing}

    meta = {"generator": "tools/gen_python_vectors.py", "reference": "requisition-aws", "requisition_aws_tree": PINNED_TREE,
            "python": sys.version.split()[0], "unicodedata": __import__("unicodedata").unidata_version, "seed": SEED}
    files = {
        "canonical.json": {"meta": meta, "encode": encode_cases, "encode_refusals": refusals, "hashes": hashes,
                           "preimage_refusals": preimage_refusals},
        "intake.json": {"meta": meta, "raw": intake, "schema_entries": schema_entries, "schema": schema_cases},
        "refund-scenario.json": {"meta": meta, "scenario": scenario, "idempotency_keys": keys},
        "bound.json": {"meta": meta, **bound},
        "ed25519.json": {"meta": meta, **ed25519},
        "unicode.json": {"meta": meta, **unicode_tables},
        "catalog.json": {"meta": meta, **catalog_out},
    }
    rendered = {name: (json.dumps(content, ensure_ascii=True, indent=1, sort_keys=True) + "\n").encode("ascii")
                for name, content in files.items()}
    if check:
        differ = []
        for name, data in sorted(rendered.items()):
            try:
                with open(os.path.join(out, name), "rb") as handle:
                    same = handle.read() == data
            except FileNotFoundError:
                same = False
            if not same:
                differ.append(name)
        print("differ: " + ", ".join(differ) if differ else "equal: " + ", ".join(sorted(rendered)))
        return 1 if differ else 0
    os.makedirs(out, exist_ok=True)
    for name, data in rendered.items():
        with open(os.path.join(out, name), "wb") as handle:
            handle.write(data)
    print("wrote", ", ".join(sorted(files)), "to", out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
