#!/usr/bin/env python3
"""Generates vectors.json, the test vectors of the BIP.

usage: python3 gen_vectors.py           writes vectors.json beside this file
       python3 gen_vectors.py --check   fails if vectors.json is not what it would write

Every PSBT is built by the reference implementation, with the key material of
BIP 445's test vectors and fixed bytes in place of the random bytes of
NonceGen, so the file comes out the same on every run. tests.py reads the file
and checks it case by case.
"""
import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import reference as ref  # noqa: E402
import tests as t  # noqa: E402
from secp256k1lab.bip340 import schnorr_sign  # noqa: E402
from secp256k1lab.secp256k1 import G, GE, Scalar  # noqa: E402

FILE = Path(__file__).resolve().parent / "vectors.json"
SIGNERS, PUB_NONCE, PARTIAL_SIG = (bytes([n]) for n in ref.FROST_TYPES)

ABOUT = [
    "Test vectors for the PSBT fields of BIP 445 FROST signing. Written by gen_vectors.py, with the reference code of BIP 445 at "
    "version 0.14.1.",
    "Every PSBT is in base64. Every other byte string is in hex. Two serializations of one PSBT can differ in the order of the "
    "pairs of a map, so PSBTs are to be compared as maps. In this file every map has its keys in ascending order.",
    "groups: the key material, taken from sign_verify_vectors.json of BIP 445, and the chain code used where a key is derived.",
    "fields: PSBTs with one of the three fields. The valid ones parse. The invalid ones are invalid PSBTs, for the reason given.",
    "sessions: complete signing sessions. identifiers has the signers that the updater selects. psbts has the PSBT after each "
    "step: updated, nonces (the copies of round_one combined), selected, partial_sigs (the copies of round_two combined), signed "
    "(with PSBT_IN_TAP_KEY_SIG) and finalized. The updater selects before round one where round_one starts from selected, and "
    "after it otherwise.",
    "inputs has the tweaks, the tweaked threshold public key and the message of each input, or null for an input that the group "
    "does not sign. signatures has the value of PSBT_IN_TAP_KEY_SIG of each input, and transaction is the transaction extracted "
    "from finalized.",
    "In round_one and round_two each entry is one signer working on its own copy of the PSBT named in from. A signer that adds "
    "nothing returns that PSBT as it is, and so does a signer of round_two that is given its PSBT a second time. The finalizer "
    "holds no key material.",
    "Where the copies of round_two differ in PSBT_GLOBAL_TX_MODIFIABLE, partial_sigs has the value that the Combiner section "
    "requires: a modifiable flag is set only if every copy has it set, and the Has SIGHASH_SINGLE flag is set if any copy has "
    "it set.",
    "The secret nonces are given, so that round two can be repeated. rand is what took the place of the random bytes of "
    "NonceGen, which got the secret share, the identifier, the public share, the x-only Taproot output key and the message.",
    "other_signers: an updater selects the signers in identifiers, from the PSBT in earlier to the PSBT in new. secnonces has the "
    "secret nonces that the participants still hold at that point. The session then goes on from new as the sessions above do, "
    "with round_one, round_two, psbts, signatures and transaction.",
    "signer: the signer of identifier, with the chain code in chain_code or none, and with the secret nonces listed, which it "
    "has not used, is given the PSBT. expected is unchanged when it adds no public nonce and no partial signature, and fails "
    "when it fails. Either way the PSBT stays as it is and no secret nonce is used.",
    "combiner: PSBTs to combine. Either result has the combined PSBT, or fails is true. Where result has "
    "PSBT_GLOBAL_TX_MODIFIABLE at 0x00, a combined PSBT without the field has the same flags.",
    "finalizer: PSBTs for which a finalizer adds no signature.",
]


def b64(psbt):
    return base64.b64encode(psbt.serialize()).decode()


def groups():
    out = {}
    for name in ("2of3", "3of5"):
        g = t.Group(name)
        out[name] = {"t": g.t, "n": g.n, "thresh_pk": g.thresh_pk.hex(), "chain_code": t.CHAIN_CODE.hex(),
                     "secshares": [s.hex() for s in g.secshares], "pubshares": [g.pubshares[i].hex() for i in range(g.n)]}
    return out


def fields():
    g = t.Group("2of3")
    base = t.build(0, g)
    pk, tk = g.thresh_pk, t.tweaked_pk(base, g)
    leaf = hashlib.sha256(b"a leaf script").digest()
    with_nonce = t.copy_of(base)
    assert g.signer(0, derives=False).add_nonce(with_nonce, 0, t.rand("vectors fields"))
    nonce = with_nonce.inputs[0][ref.pub_nonce_key(0, tk)]
    bad_point = b"\x02" + (5).to_bytes(32, "big")
    sig = bytes(31) + b"\x01"
    ids = ref.encode_ids

    def with_field(key, value):
        psbt = t.copy_of(base)
        psbt.inputs[0][key] = value
        return b64(psbt)

    valid = [
        ("PSBT_IN_FROST_SIGNERS for the key path, identifiers 0 and 2", SIGNERS + pk, ids([0, 2])),
        ("PSBT_IN_FROST_SIGNERS with a tapleaf hash", SIGNERS + pk + leaf, ids([0, 2])),
        ("PSBT_IN_FROST_SIGNERS with the 128 identifiers from 0 to 127", SIGNERS + pk, ids(list(range(128)))),
        ("PSBT_IN_FROST_PUB_NONCE for the key path, identifier 0", PUB_NONCE + bytes(4) + tk, nonce),
        ("PSBT_IN_FROST_PUB_NONCE with a tapleaf hash", PUB_NONCE + bytes(4) + tk + leaf, nonce),
        ("PSBT_IN_FROST_PARTIAL_SIG for the key path, identifier 127", PARTIAL_SIG + (127).to_bytes(4, "big") + tk, sig),
        ("PSBT_IN_FROST_PARTIAL_SIG with a tapleaf hash", PARTIAL_SIG + bytes(4) + tk + leaf, sig),
    ]
    invalid = [
        ("PSBT_IN_FROST_SIGNERS with an empty value", SIGNERS + pk, b"", "value is not a multiple of 4 bytes and at least 4 bytes"),
        ("PSBT_IN_FROST_SIGNERS with a value of 6 bytes", SIGNERS + pk, bytes(6), "value is not a multiple of 4 bytes and at least 4 bytes"),
        ("PSBT_IN_FROST_SIGNERS with a value of 3 bytes", SIGNERS + pk, bytes(3), "value is not a multiple of 4 bytes and at least 4 bytes"),
        ("PSBT_IN_FROST_SIGNERS with identifier 0 twice", SIGNERS + pk, bytes(8), "identifiers are not in strictly ascending order"),
        ("PSBT_IN_FROST_SIGNERS with identifiers 2 and 0, in that order", SIGNERS + pk, (2).to_bytes(4, "big") + bytes(4),
         "identifiers are not in strictly ascending order"),
        ("PSBT_IN_FROST_SIGNERS with identifier 128", SIGNERS + pk, bytes(4) + (128).to_bytes(4, "big"), "identifier is not less than 128"),
        ("PSBT_IN_FROST_SIGNERS with identifier 1 as little-endian", SIGNERS + pk, (1).to_bytes(4, "little"), "identifier is not less than 128"),
        ("PSBT_IN_FROST_SIGNERS with an x-only threshold public key in the keydata", SIGNERS + pk[1:], ids([0, 1]), "keydata is not 33 or 65 bytes"),
        ("PSBT_IN_FROST_SIGNERS with one byte after the threshold public key", SIGNERS + pk + b"\x00", ids([0, 1]), "keydata is not 33 or 65 bytes"),
        ("PSBT_IN_FROST_SIGNERS with a tapleaf hash of 31 bytes", SIGNERS + pk + leaf[:31], ids([0, 1]), "keydata is not 33 or 65 bytes"),
        ("PSBT_IN_FROST_SIGNERS with a threshold public key that is not on the curve", SIGNERS + bad_point, ids([0, 1]),
         "not a valid compressed public key"),
        ("PSBT_IN_FROST_SIGNERS with 0x04 as the first byte of the threshold public key", SIGNERS + b"\x04" + pk[1:], ids([0, 1]),
         "not a valid compressed public key"),
        ("PSBT_IN_FROST_PUB_NONCE with a value of 65 bytes", PUB_NONCE + bytes(4) + tk, nonce[:65], "value is not 66 bytes"),
        ("PSBT_IN_FROST_PUB_NONCE with a value of 67 bytes", PUB_NONCE + bytes(4) + tk, nonce + b"\x00", "value is not 66 bytes"),
        ("PSBT_IN_FROST_PUB_NONCE with identifier 128", PUB_NONCE + (128).to_bytes(4, "big") + tk, nonce, "identifier is not less than 128"),
        ("PSBT_IN_FROST_PUB_NONCE with no identifier in the keydata", PUB_NONCE + tk, nonce, "keydata is not 37 or 69 bytes"),
        ("PSBT_IN_FROST_PUB_NONCE with an x-only tweaked threshold public key", PUB_NONCE + bytes(4) + tk[1:], nonce, "keydata is not 37 or 69 bytes"),
        ("PSBT_IN_FROST_PUB_NONCE with one byte after the tweaked threshold public key", PUB_NONCE + bytes(4) + tk + b"\x00", nonce,
         "keydata is not 37 or 69 bytes"),
        ("PSBT_IN_FROST_PUB_NONCE with a tapleaf hash of 33 bytes", PUB_NONCE + bytes(4) + tk + leaf + b"\x00", nonce,
         "keydata is not 37 or 69 bytes"),
        ("PSBT_IN_FROST_PUB_NONCE with a tweaked threshold public key that is not on the curve", PUB_NONCE + bytes(4) + bad_point, nonce,
         "not a valid compressed public key"),
        ("PSBT_IN_FROST_PARTIAL_SIG with a value of 31 bytes", PARTIAL_SIG + bytes(4) + tk, bytes(31), "value is not 32 bytes"),
        ("PSBT_IN_FROST_PARTIAL_SIG with a value of 33 bytes", PARTIAL_SIG + bytes(4) + tk, bytes(33), "value is not 32 bytes"),
        ("PSBT_IN_FROST_PARTIAL_SIG with identifier 128", PARTIAL_SIG + (128).to_bytes(4, "big") + tk, sig, "identifier is not less than 128"),
        ("PSBT_IN_FROST_PARTIAL_SIG with no identifier in the keydata", PARTIAL_SIG + tk, sig, "keydata is not 37 or 69 bytes"),
        ("PSBT_IN_FROST_PARTIAL_SIG with one byte after the tweaked threshold public key", PARTIAL_SIG + bytes(4) + tk + b"\x00", sig,
         "keydata is not 37 or 69 bytes"),
        ("PSBT_IN_FROST_PARTIAL_SIG with a tweaked threshold public key that is not on the curve", PARTIAL_SIG + bytes(4) + bad_point, sig,
         "not a valid compressed public key"),
    ]
    return {"valid": [{"comment": c, "psbt": with_field(k, v)} for c, k, v in valid],
            "invalid": [{"comment": c, "psbt": with_field(k, v), "reason": r} for c, k, v, r in invalid]}


def session(number, comment, group, ids, form="internal", path=(), version=0, hash_type=None, tree=False, n_inputs=1,
            select_first=False, modifiable=None, modifiable_after=None, change=False, paths=None, other_wallet=False, hash_types=None):
    g = t.Group(group)
    root = ref.tap_tree_root(bytes.fromhex("00c00151")) if tree else b""
    psbt = t.build(version, g, form, path, n_inputs=n_inputs, hash_type=hash_type, merkle_root=root, modifiable=modifiable, paths=paths)
    n_inputs = len(psbt.inputs)
    if hash_types is not None:
        # PSBT_IN_SIGHASH_TYPE with another type in each input.
        for index, one_type in enumerate(hash_types):
            psbt.inputs[index][bytes([ref.PSBT_IN_SIGHASH_TYPE])] = one_type.to_bytes(4, "little")
        psbt = t.copy_of(psbt)
    if change:
        # A second output that pays to another key of the group, with the fields an updater adds to it.
        key = ref.derive(g.thresh_pk, t.CHAIN_CODE, [1, 0])[0][1:]
        t.add_output(psbt, 5_000, b"\x51\x20" + ref.tap_tweak(key, b"")[0])
        psbt.outputs[1][bytes([ref.PSBT_OUT_TAP_INTERNAL_KEY])] = key
        ref.updater_add_output_derivation(psbt, 1, g.thresh_pk, t.CHAIN_CODE, [1, 0])
        ref.updater_add_xpub(psbt, g.thresh_pk, t.CHAIN_CODE)
        psbt = t.copy_of(psbt)
    if other_wallet:
        # The last input spends a Taproot output of another wallet instead, and has the signature of that wallet.
        seckey = hashlib.sha256(b"another wallet").digest()
        spk = b"\x51\x20" + (Scalar.from_bytes_checked(seckey) * G).to_bytes_xonly()
        group_fields = (ref.PSBT_IN_TAP_INTERNAL_KEY, ref.PSBT_IN_TAP_MERKLE_ROOT, ref.PSBT_IN_TAP_BIP32_DERIVATION)
        psbt.inputs[-1] = {k: v for k, v in psbt.inputs[-1].items() if k[0] not in group_fields}
        psbt.inputs[-1][bytes([ref.PSBT_IN_WITNESS_UTXO])] = (95_000).to_bytes(8, "little") + ref.compact_size(len(spk)) + spk
        psbt.inputs[-1][bytes([ref.PSBT_IN_TAP_KEY_SIG])] = schnorr_sign(ref.message(psbt, n_inputs - 1), seckey, bytes(32))
        psbt = t.copy_of(psbt)
    signers = [g.signer(i, derives=bool(path) or bool(paths) or change) for i in range(g.n)]
    out = {"comment": comment, "group": group, "identifiers": ids, "psbts": {"updated": b64(psbt)}, "inputs": []}
    keys = []
    for index in range(n_inputs):
        found = ref.session_tweaks(psbt.inputs[index], g.thresh_pk, t.CHAIN_CODE)
        keys.append(None if found is None else ref.tweaked_key(g.thresh_pk, *found))
        out["inputs"].append(None if found is None else {
            "tweaks": [{"tweak": tweak.hex(), "is_xonly": mode} for tweak, mode in zip(*found)],
            "tweaked_thresh_pk": keys[index].hex(), "message": ref.message(psbt, index).hex()})
    ours = [index for index in range(n_inputs) if keys[index] is not None]
    assert len(ours) == n_inputs - other_wallet

    def select(p):
        for index in ours:
            ref.updater_select_signers(p, index, g.thresh_pk, ids, g.t)
        return t.copy_of(p)

    current, name = psbt, "updated"
    if select_first:
        current, name = select(t.copy_of(psbt)), "selected"
        out["psbts"]["selected"] = b64(current)
    out["round_one"], copies = [], []
    for s in signers:
        mine, nonces = t.copy_of(current), []
        for index in range(n_inputs):
            rand = t.rand(f"vectors session {number} signer {s.identifier} input {index}")
            if s.add_nonce(mine, index, rand):
                pubnonce = mine.inputs[index][ref.pub_nonce_key(s.identifier, keys[index])]
                nonces.append({"index": index, "rand": rand.hex(), "secnonce": bytes(s.secnonces[pubnonce]).hex(), "pubnonce": pubnonce.hex()})
        out["round_one"].append({"identifier": s.identifier, "from": name, "nonces": nonces, "psbt": b64(mine)})
        copies.append(mine)
    current, name = t.both_orders(copies), "nonces"
    out["psbts"]["nonces"] = b64(current)
    if not select_first:
        current, name = select(current), "selected"
        out["psbts"]["selected"] = b64(current)
    out["round_two"], copies = [], []
    for s in signers:
        mine, sigs = t.copy_of(current), []
        for index in range(n_inputs):
            if s.sign(mine, index):
                sigs.append({"index": index, "partial_sig": mine.inputs[index][ref.partial_sig_key(s.identifier, keys[index])].hex()})
        out["round_two"].append({"identifier": s.identifier, "from": name, "partial_sigs": sigs, "psbt": b64(mine)})
        copies.append(mine)
    current = t.both_orders(copies)
    assert current.g.get(bytes([ref.PSBT_GLOBAL_TX_MODIFIABLE])) == (None if modifiable is None else bytes([modifiable_after]))
    out["psbts"]["partial_sigs"] = b64(current)
    for index in ours:
        (thresh_pk,) = ref.selected_threshold_keys(current.inputs[index])
        assert ref.finalizer_add_signature(current, index, thresh_pk)
        # The signature has the sighash type after it unless the type is SIGHASH_DEFAULT, with or without the field.
        one_type = ref.hash_type_of(current.inputs[index])
        assert current.inputs[index][bytes([ref.PSBT_IN_TAP_KEY_SIG])][64:] == (bytes([one_type]) if one_type else b"")
    out["signatures"] = [m[bytes([ref.PSBT_IN_TAP_KEY_SIG])].hex() for m in current.inputs]
    out["psbts"]["signed"] = b64(current)
    for index in range(n_inputs):
        ref.finalize_input(current, index)
    out["psbts"]["finalized"] = b64(current)
    out["transaction"] = ref.extract_tx(current).hex()
    return out


def sessions():
    return [
        session(1, "2of3, the threshold public key is the internal key, PSBT version 0. Every participant adds a public nonce, "
                "then the updater selects 0 and 1.", "2of3", [0, 1]),
        session(2, "2of3, the threshold public key is the output key, so the session has no tweak. The updater selects 0 and 2 "
                "before any public nonce exists, and participant 1 adds none.", "2of3", [0, 2], form="output", select_first=True),
        session(3, "2of3, the internal key is derived from the threshold public key along 0/7, and PSBT_GLOBAL_XPUB has the chain "
                "code.", "2of3", [1, 2], path=(0, 7)),
        session(4, "3of5, whose threshold public key has odd y. The output key is derived along 1/3. PSBT version 2.",
                "3of5", [0, 2, 4], form="output", path=(1, 3), version=2),
        session(5, "2of3, the output that is spent commits to a script tree, and the transaction has a second output that pays to a key of "
                "the group, with its output fields.", "2of3", [0, 1], tree=True, change=True),
        session(6, "3of5, four signers, SIGHASH_SINGLE|SIGHASH_ANYONECANPAY, PSBT version 2 with PSBT_GLOBAL_TX_MODIFIABLE at "
                "0x03, which a signer that adds a partial signature sets to 0x05.", "3of5", [0, 1, 3, 4], version=2, hash_type=0x83,
                modifiable=0x03, modifiable_after=0x05),
        session(7, "2of3, two inputs of the same output key, each a session of its own.", "2of3", [0, 1], n_inputs=2),
        session(8, "3of5, whose threshold public key has odd y and is the output key, so the session has no tweak. PSBT version 2 "
                "with PSBT_GLOBAL_TX_MODIFIABLE at 0x03, which a signer that adds a partial signature sets to 0x00.",
                "3of5", [1, 2, 3], form="output", version=2, modifiable=0x03, modifiable_after=0x00),
        session(9, "2of3, two inputs. The internal key of the first is derived from the threshold public key along 0/1, and the "
                "internal key of the second along 0/2.", "2of3", [0, 2], paths=((0, 1), (0, 2))),
        session(10, "2of3, two inputs, PSBT version 2. The second spends a Taproot output of another wallet and has the signature of "
                "that wallet. The signers add fields to the first input only.", "2of3", [1, 2], version=2, n_inputs=2, other_wallet=True),
        session(11, "2of3, two inputs with PSBT_IN_SIGHASH_TYPE. It is SIGHASH_ALL in the first, whose signature has the byte 0x01 "
                "after it, and SIGHASH_DEFAULT in the second, whose signature has 64 bytes.", "2of3", [1, 2], n_inputs=2,
                hash_types=(ref.SIGHASH_ALL, ref.SIGHASH_DEFAULT)),
    ]


def started(group="2of3", tag="roles", **kwargs):
    """A PSBT with the public nonce of every participant, the signers that made them, and what each one holds."""
    g = t.Group(group)
    signers = [g.signer(i, derives=bool(kwargs.get("path"))) for i in range(g.n)]
    psbt = t.both_orders(t.round_one(t.build(0, g, **kwargs), signers, tag=tag))
    return g, signers, psbt, t.tweaked_pk(psbt, g)


def held(signer):
    return [{"secnonce": bytes(secnonce).hex(), "pubnonce": pubnonce.hex()} for pubnonce, secnonce in sorted(signer.secnonces.items())]


def other_signers():
    g, (a, b, c), first, tk = started(tag="other signers")
    ref.updater_select_signers(first, 0, g.thresh_pk, [0, 1], g.t)
    first = t.round_two(first, [a])[0]
    second = ref.updater_select_other_signers(first, 0, g.thresh_pk, [0, 2], g.t)
    out = {"comment": "2of3. 0 and 1 were selected and 0 has added its partial signature. The updater selects 0 and 2: the new "
                      "PSBT has the public nonces of 1 and 2, and neither the public nonce nor the partial signature of 0. Then 0 "
                      "adds a new public nonce, and 2 signs with the public nonce it added before the first selection.",
           "group": "2of3", "identifiers": [0, 2], "earlier": b64(first), "new": b64(second),
           "secnonces": [{"identifier": s.identifier, **x} for s in (a, b, c) for x in held(s)]}
    # The session goes on from the new PSBT.
    out["round_one"], copies = [], []
    for s in (a, b, c):
        mine, nonces = t.copy_of(second), []
        rand = t.rand(f"vectors other signers again {s.identifier}")
        if s.add_nonce(mine, 0, rand):
            pubnonce = mine.inputs[0][ref.pub_nonce_key(s.identifier, tk)]
            nonces.append({"index": 0, "rand": rand.hex(), "secnonce": bytes(s.secnonces[pubnonce]).hex(), "pubnonce": pubnonce.hex()})
        out["round_one"].append({"identifier": s.identifier, "from": "new", "nonces": nonces, "psbt": b64(mine)})
        copies.append(mine)
    current = t.both_orders(copies)
    assert current.inputs[0][ref.pub_nonce_key(0, tk)] != first.inputs[0][ref.pub_nonce_key(0, tk)]
    assert current.inputs[0][ref.pub_nonce_key(2, tk)] == first.inputs[0][ref.pub_nonce_key(2, tk)]
    out["psbts"] = {"nonces": b64(current)}
    out["round_two"], copies = [], []
    for s in (a, b, c):
        mine, sigs = t.copy_of(current), []
        if s.sign(mine, 0):
            sigs.append({"index": 0, "partial_sig": mine.inputs[0][ref.partial_sig_key(s.identifier, tk)].hex()})
        out["round_two"].append({"identifier": s.identifier, "from": "nonces", "partial_sigs": sigs, "psbt": b64(mine)})
        copies.append(mine)
    current = t.both_orders(copies)
    out["psbts"]["partial_sigs"] = b64(current)
    (thresh_pk,) = ref.selected_threshold_keys(current.inputs[0])
    assert ref.finalizer_add_signature(current, 0, thresh_pk)
    out["signatures"] = [current.inputs[0][bytes([ref.PSBT_IN_TAP_KEY_SIG])].hex()]
    out["psbts"]["signed"] = b64(current)
    ref.finalize_input(current, 0)
    out["psbts"]["finalized"] = b64(current)
    out["transaction"] = ref.extract_tx(current).hex()
    return [out]


def signer_cases():
    g, (a, b, c), psbt, tk = started()
    key = ref.signers_key(g.thresh_pk)
    another = hashlib.sha256(b"another chain code").digest()
    cases = []

    def case(comment, p, signer, expected, chain_code=None):
        cases.append({"comment": comment, "group": "2of3", "identifier": signer.identifier,
                      "chain_code": None if chain_code is None else chain_code.hex(), "secnonces": held(signer), "psbt": b64(p),
                      "expected": expected})

    def with_signers(ids):
        p = t.copy_of(psbt)
        p.inputs[0][key] = ref.encode_ids(ids)
        return p

    # With 0 and 1 selected and nothing else changed, a signer with the secret nonce of 0 signs. Every case below that is
    # given to 0 differs from that PSBT in one thing.
    control = g.signer(0, derives=False)
    control.secnonces = {pubnonce: bytearray(secnonce) for pubnonce, secnonce in a.secnonces.items()}
    assert control.sign(with_signers([0, 1]), 0)

    case("No PSBT_IN_FROST_SIGNERS field.", psbt, a, "unchanged")
    case("PSBT_IN_FROST_SIGNERS lists 0 and 1, and the signer is 2.", with_signers([0, 1]), c, "unchanged")
    case("PSBT_IN_FROST_SIGNERS lists one identifier and the threshold is 2.", with_signers([0]), a, "unchanged")
    p = with_signers([0, 5])
    p.inputs[0][ref.pub_nonce_key(5, tk)] = psbt.inputs[0][ref.pub_nonce_key(2, tk)]
    case("PSBT_IN_FROST_SIGNERS lists identifier 5, which has a PSBT_IN_FROST_PUB_NONCE field, and the group has 3 participants.", p, a,
         "unchanged")
    p = with_signers([0, 1])
    del p.inputs[0][ref.pub_nonce_key(1, tk)]
    case("Identifier 1 is listed and has no PSBT_IN_FROST_PUB_NONCE field.", p, a, "unchanged")
    p = t.copy_of(p)
    p.inputs[0][ref.pub_nonce_key(1, g.thresh_pk)] = psbt.inputs[0][ref.pub_nonce_key(1, tk)]
    case("The public nonce of identifier 1 is under the threshold public key, which is the internal key here, and not under the "
         "tweaked threshold public key.", p, a, "unchanged")
    p = with_signers([0, 1])
    p.inputs[0][ref.pub_nonce_key(1, bytes([tk[0] ^ 1]) + tk[1:])] = p.inputs[0].pop(ref.pub_nonce_key(1, tk))
    case("The public nonce of identifier 1 is under the Taproot output key with the other first byte.", p, a, "unchanged")
    p = with_signers([0, 1])
    p.inputs[0][ref.pub_nonce_key(0, tk)] = psbt.inputs[0][ref.pub_nonce_key(2, tk)]
    case("The field under the signer's own identifier has a public nonce that is not the signer's. It does not sign and does "
         "not replace the field.", p, a, "unchanged")
    p = with_signers([0, 1])
    p.inputs[0][ref.partial_sig_key(0, tk)] = bytes(31) + b"\x01"
    case("A PSBT_IN_FROST_PARTIAL_SIG field is under the signer's own identifier. The signer has not used its secret nonce, and "
         "does not sign.", p, a, "unchanged")
    p = with_signers([0, 1])
    p.inputs[0][ref.pub_nonce_key(1, tk)] = bytes(66)
    case("The public nonce of identifier 1 is not two valid points. The PSBT is valid, and NonceAgg fails.", p, a, "fails")
    p = t.copy_of(psbt)
    p.inputs[0][ref.signers_key(t.Group("3of5").thresh_pk)] = ref.encode_ids([0, 1, 2])
    case("The only PSBT_IN_FROST_SIGNERS field has another threshold public key.", p, a, "unchanged")
    p = t.copy_of(psbt)
    p.inputs[0][ref.signers_key(g.thresh_pk, hashlib.sha256(b"a leaf script").digest())] = ref.encode_ids([0, 1])
    case("The only PSBT_IN_FROST_SIGNERS field has a tapleaf hash.", p, a, "unchanged")
    # A signer that has signed.
    signed = t.round_two(with_signers([0, 1]), [b])[0]
    case("The signer's partial signature is in the PSBT, and its secret nonce is used.", signed, b, "unchanged")
    case("The signer has used its secret nonce, and is given the PSBT without its partial signature.", with_signers([0, 1]), b, "unchanged")
    # PSBTs with no public nonce, to which the signer adds none.
    p = t.build(0, g)
    ref.updater_select_signers(p, 0, g.thresh_pk, [0, 1], g.t)
    case("PSBT_IN_FROST_SIGNERS does not list the signer, which has added no public nonce. It adds none.", t.copy_of(p), g.signer(2, derives=False),
         "unchanged")
    case("The input spends an output of another group.", t.build(0, t.Group("3of5")), g.signer(0, derives=False), "unchanged")
    p = t.build(0, g)
    del p.inputs[0][bytes([ref.PSBT_IN_TAP_INTERNAL_KEY])]
    spk = b"\x00\x14" + bytes(range(20, 40))
    p.inputs[0][bytes([ref.PSBT_IN_WITNESS_UTXO])] = p.inputs[0][bytes([ref.PSBT_IN_WITNESS_UTXO])][:8] + ref.compact_size(len(spk)) + spk
    case("The input spends a P2WPKH output.", t.copy_of(p), g.signer(0, derives=False), "unchanged")
    p = t.build(0, g)
    del p.inputs[0][bytes([ref.PSBT_IN_WITNESS_UTXO])]
    case("The input has PSBT_IN_TAP_INTERNAL_KEY with the threshold public key, and no PSBT_IN_WITNESS_UTXO field.", t.copy_of(p),
         g.signer(0, derives=False), "unchanged")
    p = t.build(0, g, merkle_root=hashlib.sha256(b"a script tree").digest())
    assert g.signer(0, derives=False).add_nonce(t.copy_of(p), 0, t.rand("control"))
    p.inputs[0][bytes([ref.PSBT_IN_TAP_MERKLE_ROOT])] = hashlib.sha256(b"another tree").digest()
    case("PSBT_IN_TAP_MERKLE_ROOT is not the Merkle root that the output commits to.", t.copy_of(p), g.signer(0, derives=False), "unchanged")
    # The internal key is derived along 0/7, and the signer adds a public nonce to the PSBT as the updater made it.
    derived = t.build(0, g, path=(0, 7))
    assert g.signer(0).add_nonce(t.copy_of(derived), 0, t.rand("control"))
    field = bytes([ref.PSBT_IN_TAP_BIP32_DERIVATION])
    (k, v), = [(k, v) for k, v in derived.inputs[0].items() if k[0] == field[0]]
    p = t.copy_of(derived)
    p.inputs[0][k] = v[:5] + bytes.fromhex("0000008007000000")
    case("The path of the derivation field is 0'/7, and its keydata is the key at 0/7.", p, g.signer(0), "unchanged", t.CHAIN_CODE)
    # The same path on the key that CKDpub would give for it if it did not refuse a hardened step.
    i = hmac.new(t.CHAIN_CODE, g.thresh_pk + (0x80000000).to_bytes(4, "big"), hashlib.sha512).digest()
    parent = (GE.from_bytes_compressed(g.thresh_pk) + Scalar.from_bytes_checked(i[:32]) * G).to_bytes_compressed()
    child = ref.ckd_pub(parent, i[32:], 7)[0][1:]
    spk = b"\x51\x20" + ref.tap_tweak(child, b"")[0]
    p = t.copy_of(derived)
    del p.inputs[0][k]
    p.inputs[0][field + child] = v[:5] + bytes.fromhex("0000008007000000")
    p.inputs[0][bytes([ref.PSBT_IN_TAP_INTERNAL_KEY])] = child
    p.inputs[0][bytes([ref.PSBT_IN_WITNESS_UTXO])] = p.inputs[0][bytes([ref.PSBT_IN_WITNESS_UTXO])][:8] + ref.compact_size(len(spk)) + spk
    case("The path of the derivation field is 0'/7, and its keydata and the internal key are the key that CKDpub would give for that "
         "path if it did not refuse a hardened step.", p, g.signer(0), "unchanged", t.CHAIN_CODE)
    p = t.copy_of(derived)
    p.inputs[0][k] = v[:1] + bytes(x ^ 0xFF for x in v[1:5]) + v[5:]
    case("The derivation field has another fingerprint.", p, g.signer(0), "unchanged", t.CHAIN_CODE)
    p = t.copy_of(derived)
    del p.inputs[0][k]
    p.inputs[0][field + ref.derive(g.thresh_pk, t.CHAIN_CODE, [0, 8])[0][1:]] = v
    case("The derivation field has the right path under the keydata of another key.", p, g.signer(0), "unchanged", t.CHAIN_CODE)
    # PSBT_GLOBAL_XPUB
    p = t.build(0, g, path=(0, 1))
    ref.updater_add_xpub(p, g.thresh_pk, another)
    case("A PSBT_GLOBAL_XPUB field has the threshold public key with another chain code.", t.copy_of(p), g.signer(0), "fails", t.CHAIN_CODE)
    p = t.build(0, g, path=(0, 1))
    xpub = ref.serialize_xpub(g.thresh_pk, another)
    p.g[bytes([ref.PSBT_GLOBAL_XPUB]) + xpub[:4] + b"\x01" + xpub[5:]] = ref.fingerprint(g.thresh_pk) + bytes(4)
    case("A PSBT_GLOBAL_XPUB field has the threshold public key at depth 1, with another chain code.", t.copy_of(p), g.signer(0), "fails",
         t.CHAIN_CODE)
    p = t.build(0, g)
    ref.updater_add_xpub(p, g.thresh_pk, t.CHAIN_CODE)
    case("The signer holds no chain code, and a PSBT_GLOBAL_XPUB field has the threshold public key.", t.copy_of(p), g.signer(0, derives=False),
         "fails")
    return cases


def combiner_cases():
    g, (a, _, _), psbt, tk = started(tag="combiner")
    leaf = hashlib.sha256(b"a leaf script").digest()
    cases = []
    other = t.copy_of(psbt)
    other.inputs[0][ref.pub_nonce_key(1, tk)] = psbt.inputs[0][ref.pub_nonce_key(2, tk)]
    cases.append({"comment": "Two public nonces under identifier 1.", "psbts": [b64(psbt), b64(other)], "fails": True})
    one, two = t.copy_of(psbt), t.copy_of(psbt)
    ref.updater_select_signers(one, 0, g.thresh_pk, [0, 1], g.t)
    ref.updater_select_signers(two, 0, g.thresh_pk, [0, 2], g.t)
    cases.append({"comment": "Two selections of signers.", "psbts": [b64(one), b64(two)], "fails": True})
    signed = t.round_two(one, [a])[0]
    forged = t.copy_of(signed)
    forged.inputs[0][ref.partial_sig_key(0, tk)] = bytes(31) + b"\x01"
    cases.append({"comment": "Two partial signatures under identifier 0.", "psbts": [b64(signed), b64(forged)], "fails": True})
    x, y = t.copy_of(psbt), t.copy_of(psbt)
    x.inputs[0][ref.signers_key(g.thresh_pk, leaf)] = ref.encode_ids([0, 1])
    y.inputs[0][ref.signers_key(g.thresh_pk, leaf)] = ref.encode_ids([0, 2])
    cases.append({"comment": "Two selections of signers under a key with a tapleaf hash.", "psbts": [b64(x), b64(y)], "fails": True})
    cases.append({"comment": "The same fields with the same values in both PSBTs.", "psbts": [b64(one), b64(t.copy_of(one))], "result": b64(one)})
    cases.append({"comment": "One PSBT has the selection and the other has a partial signature.", "psbts": [b64(one), b64(signed)],
                  "result": b64(t.both_orders([one, signed]))})
    kept = t.both_orders([one, x])
    assert kept.inputs[0][ref.signers_key(g.thresh_pk, leaf)] == ref.encode_ids([0, 1]) and ref.signers_key(g.thresh_pk) in kept.inputs[0]
    cases.append({"comment": "One PSBT has the selection for the key path and the other has a PSBT_IN_FROST_SIGNERS field with a tapleaf "
                             "hash. The combined PSBT has both.", "psbts": [b64(one), b64(x)], "result": b64(kept)})
    # PSBT_GLOBAL_TX_MODIFIABLE, in PSBTs of version 2.
    flags = bytes([ref.PSBT_GLOBAL_TX_MODIFIABLE])
    for hash_type, after, text in ((None, 0x00, "0x00"), (0x83, 0x05, "0x05, with SIGHASH_SINGLE|SIGHASH_ANYONECANPAY")):
        signers = [g.signer(i, derives=False) for i in range(g.n)]
        earlier = t.both_orders(t.round_one(t.build(2, g, hash_type=hash_type, modifiable=0x03), signers, tag=f"combiner flags {after}"))
        ref.updater_select_signers(earlier, 0, g.thresh_pk, [0, 1], g.t)
        later = t.round_two(earlier, [signers[0]])[0]
        both = t.both_orders([earlier, later])
        assert earlier.g[flags] == b"\x03" and later.g[flags] == both.g[flags] == bytes([after])
        cases.append({"comment": "PSBT version 2. One PSBT has PSBT_GLOBAL_TX_MODIFIABLE at 0x03, and the other has a partial signature "
                                 f"and the field at {text}. The combined PSBT has the field at 0x{after:02x}.",
                      "psbts": [b64(earlier), b64(later)], "result": b64(both)})
    with_field, without = t.build(2, g, modifiable=0x03), t.build(2, g)
    both = t.both_orders([with_field, without])
    assert flags not in without.g and both.g[flags] == b"\x00"
    cases.append({"comment": "PSBT version 2. One PSBT has PSBT_GLOBAL_TX_MODIFIABLE at 0x03 and the other lacks the field. The combined "
                             "PSBT has the field at 0x00.", "psbts": [b64(with_field), b64(without)], "result": b64(both)})
    return cases


def finalizer_cases():
    g, (a, _, c), psbt, tk = started(tag="finalizer", path=(0, 3))
    ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 2], g.t)
    leaf = hashlib.sha256(b"a leaf script").digest()
    order = bytes.fromhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
    cases = []

    def case(comment, p):
        cases.append({"comment": comment, "group": "2of3", "psbt": b64(p)})

    case("The listed identifiers have no partial signatures.", psbt)
    copies = t.round_two(psbt, [a, c])
    case("Identifier 2 is listed and has no partial signature.", copies[0])
    both = t.both_orders(copies)
    # A finalizer adds the signature to this PSBT. Every case below differs from it in one thing.
    assert ref.finalizer_add_signature(t.copy_of(both), 0, g.thresh_pk)
    bad = t.copy_of(both)
    bad.inputs[0][ref.partial_sig_key(2, tk)] = bad.inputs[0][ref.partial_sig_key(0, tk)]
    case("The partial signature of identifier 2 is not valid, so the aggregate is not a valid signature.", bad)
    moved = t.copy_of(both)
    moved.inputs[0][ref.partial_sig_key(2, g.thresh_pk)] = moved.inputs[0].pop(ref.partial_sig_key(2, tk))
    case("The partial signature of identifier 2 is under the threshold public key and not under the tweaked threshold public key.", moved)
    broken = t.copy_of(both)
    broken.inputs[0][ref.pub_nonce_key(2, tk)] = bytes(66)
    case("The public nonce of identifier 2 is not two valid points, and NonceAgg fails.", broken)
    large = t.copy_of(both)
    large.inputs[0][ref.partial_sig_key(2, tk)] = order
    case("The partial signature of identifier 2 is the order of the curve, and PartialSigAgg fails.", large)
    leaf_only = t.copy_of(both)
    leaf_only.inputs[0][ref.signers_key(g.thresh_pk, leaf)] = leaf_only.inputs[0].pop(ref.signers_key(g.thresh_pk))
    case("The only PSBT_IN_FROST_SIGNERS field has a tapleaf hash.", leaf_only)
    no_xpub = t.copy_of(both)
    no_xpub.g = {k: v for k, v in no_xpub.g.items() if k[0] != ref.PSBT_GLOBAL_XPUB}
    case("The key is derived, there is no PSBT_GLOBAL_XPUB field, and the finalizer holds no chain code.", no_xpub)
    return cases


def generate():
    return {"about": ABOUT, "groups": groups(), "fields": fields(), "sessions": sessions(), "other_signers": other_signers(),
            "signer": signer_cases(), "combiner": combiner_cases(), "finalizer": finalizer_cases()}


def dumps(vectors):
    return json.dumps(vectors, indent=2) + "\n"


if __name__ == "__main__":
    text = dumps(generate())
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if FILE.read_text() == text else "vectors.json is not what gen_vectors.py writes")
    FILE.write_text(text)
    print(f"wrote {FILE.name}: {len(text)} bytes")
