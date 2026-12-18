#!/usr/bin/env python3
"""Tests of the reference implementation.

usage: python3 tests.py

Every test plays the roles of the Specification on a synthetic transaction, with
the key material of BIP 445's own test vectors (the 2of3 and 3of5 groups of
sign_verify_vectors.json). Each party works on its own copy of the PSBT, parsed
from bytes, as it would after receiving it.

The code that is not FROST is checked against the test vectors of BIP 32 and
of BIP 341 (../bip-0341/wallet-test-vectors.json).

The last tests read vectors.json, the test vectors of the BIP, and take every
case through the roles. gen_vectors.py writes that file.
"""
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import reference as ref  # noqa: E402
from reference import PSBT, Signer  # noqa: E402
from frost_ref import MAX_PARTICIPANTS, InvalidContributionError  # noqa: E402
from frost_ref.signing import nonce_gen_internal  # noqa: E402
from secp256k1lab.bip340 import schnorr_verify  # noqa: E402

BIP445 = Path(os.environ.get("BIP445_PYTHON") or Path(__file__).resolve().parent.parent / "bip-0445" / "python")
with open(BIP445 / "vectors" / "sign_verify_vectors.json") as f:
    GROUPS = {g["tg_id"]: g for g in json.load(f)["test_groups"]}
BIP341 = Path(__file__).resolve().parent.parent / "bip-0341" / "wallet-test-vectors.json"
VECTORS = Path(__file__).resolve().parent / "vectors.json"

CHAIN_CODE = hashlib.sha256(b"bip-frost-psbt test chain code").digest()


class Group:
    def __init__(self, tg_id: str) -> None:
        g = GROUPS[tg_id]
        self.t, self.n = g["t"], g["n"]
        self.thresh_pk = bytes.fromhex(g["thresh_pk"])
        self.secshares = [bytes.fromhex(x) for x in g["secshares"][:self.n]]
        self.pubshares = {i: bytes.fromhex(x) for i, x in enumerate(g["pubshares"][:self.n])}

    def signer(self, i: int, derives: bool = True, knows_pubshares: bool = True) -> Signer:
        return Signer(i, self.secshares[i], self.thresh_pk, self.t, self.n,
                      CHAIN_CODE if derives else None, self.pubshares if knows_pubshares else None)


def copy_of(psbt: PSBT) -> PSBT:
    """What a party holds after the PSBT travelled to it."""
    return PSBT.parse(psbt.serialize())


def rand(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


def b64(psbt: PSBT) -> str:
    return base64.b64encode(psbt.serialize()).decode()


def from_b64(text: str) -> PSBT:
    return PSBT.parse(base64.b64decode(text))


def build(version, group, form="internal", path=(), n_inputs=1, hash_type=None, xpub=True, merkle_root=b"", modifiable=None, paths=None):
    """The updater's first PSBT: `n_inputs` inputs locked to the group, each of another amount, and one output.

    Every input is of the key at `path`, unless `paths` has a derivation path for each input.
    """
    paths = [tuple(path)] * n_inputs if paths is None else [tuple(p) for p in paths]
    n_inputs = len(paths)
    dest = b"\x00\x14" + bytes(range(20))
    prevs = [(rand(f"prev {i}"), i) for i in range(n_inputs)]
    if version == 0:
        tx = ref.Tx(2, [ref.TxIn(t, v, 0xFFFFFFFD) for t, v in prevs], [ref.TxOut(90_000 * n_inputs, dest)], 0)
        psbt = PSBT({bytes([ref.PSBT_GLOBAL_UNSIGNED_TX]): ref.serialize_tx(tx)}, [{} for _ in prevs], [{}])
    else:
        g = {bytes([ref.PSBT_GLOBAL_VERSION]): (2).to_bytes(4, "little"),
             bytes([ref.PSBT_GLOBAL_TX_VERSION]): (2).to_bytes(4, "little"),
             bytes([ref.PSBT_GLOBAL_INPUT_COUNT]): ref.compact_size(n_inputs),
             bytes([ref.PSBT_GLOBAL_OUTPUT_COUNT]): ref.compact_size(1)}
        if modifiable is not None:
            g[bytes([ref.PSBT_GLOBAL_TX_MODIFIABLE])] = bytes([modifiable])
        ins = [{bytes([ref.PSBT_IN_PREVIOUS_TXID]): t, bytes([ref.PSBT_IN_OUTPUT_INDEX]): v.to_bytes(4, "little"),
                bytes([ref.PSBT_IN_SEQUENCE]): (0xFFFFFFFD).to_bytes(4, "little")} for t, v in prevs]
        outs = [{bytes([ref.PSBT_OUT_AMOUNT]): (90_000 * n_inputs).to_bytes(8, "little"), bytes([ref.PSBT_OUT_SCRIPT]): dest}]
        psbt = PSBT(g, ins, outs)
    for index, path in enumerate(paths):
        key = ref.derive(group.thresh_pk, CHAIN_CODE, list(path))[0]
        out_key = key[1:] if form == "output" else ref.tap_tweak(key[1:], merkle_root)[0]
        spk = b"\x51\x20" + out_key
        inp = psbt.inputs[index]
        inp[bytes([ref.PSBT_IN_WITNESS_UTXO])] = (100_000 + index).to_bytes(8, "little") + ref.compact_size(len(spk)) + spk
        if hash_type is not None:
            inp[bytes([ref.PSBT_IN_SIGHASH_TYPE])] = hash_type.to_bytes(4, "little")
        if form == "internal":
            inp[bytes([ref.PSBT_IN_TAP_INTERNAL_KEY])] = key[1:]
            if merkle_root:
                inp[bytes([ref.PSBT_IN_TAP_MERKLE_ROOT])] = merkle_root
        if path:
            ref.updater_add_derivation(psbt, index, group.thresh_pk, CHAIN_CODE, list(path))
    if any(paths) and xpub:
        ref.updater_add_xpub(psbt, group.thresh_pk, CHAIN_CODE)
    return copy_of(psbt)


def add_output(psbt, amount, script):
    """Another output, in a PSBT of either version."""
    if psbt.version == 0:
        tx = psbt.tx()
        psbt.g[bytes([ref.PSBT_GLOBAL_UNSIGNED_TX])] = ref.serialize_tx(tx._replace(vout=tx.vout + [ref.TxOut(amount, script)]))
        psbt.outputs.append({})
    else:
        psbt.outputs.append({bytes([ref.PSBT_OUT_AMOUNT]): amount.to_bytes(8, "little"), bytes([ref.PSBT_OUT_SCRIPT]): script})
        psbt.g[bytes([ref.PSBT_GLOBAL_OUTPUT_COUNT])] = ref.compact_size(len(psbt.outputs))


def round_one(psbt, signers, tag=""):
    """Each signer adds its nonce to its own copy. The copies are returned."""
    copies = []
    for s in signers:
        mine = copy_of(psbt)
        for index in range(len(mine.inputs)):
            s.add_nonce(mine, index, rand(f"nonce {tag} {s.identifier} {index}"))
        copies.append(mine)
    return copies


def round_two(psbt, signers):
    copies = []
    for s in signers:
        mine = copy_of(psbt)
        for index in range(len(mine.inputs)):
            s.sign(mine, index)
        copies.append(mine)
    return copies


def both_orders(copies):
    a = ref.combine(copies).serialize()
    b = ref.combine(list(reversed(copies))).serialize()
    assert a == b, "the combine order changed the result"
    return PSBT.parse(a)


def raises(fn, text):
    try:
        fn()
    except ValueError as e:
        assert text in str(e), f"expected {text!r}, got {e!r}"
        return True
    raise AssertionError(f"no error, expected {text!r}")


def tweaked_pk(psbt, group, index=0):
    """The tweaked threshold public key of an input's session: the key in the keydata of its nonces and partial signatures."""
    return ref.tweaked_key(group.thresh_pk, *ref.session_tweaks(psbt.inputs[index], group.thresh_pk, CHAIN_CODE))


def test_flow():
    """Nonces from all, signers selected afterwards, keyless finalizer, for both versions, forms and with derivation."""
    g = Group("2of3")
    for version in (0, 2):
        for form in ("internal", "output"):
            for path in ((), (0, 7)):
                signers = [g.signer(i, derives=bool(path)) for i in range(3)]
                psbt = build(version, g, form, path)
                # The key in the keydata of the nonces and partial signatures is the Taproot output key, as a compressed
                # key. It is the threshold public key only when the session has no tweak.
                tk = tweaked_pk(psbt, g)
                assert tk[1:] == psbt.inputs[0][bytes([ref.PSBT_IN_WITNESS_UTXO])][-32:] and tk[0] in (2, 3)
                assert (tk == g.thresh_pk) == (form == "output" and not path)
                psbt = both_orders(round_one(psbt, signers))
                assert sorted(k for k in psbt.inputs[0] if k[0] == ref.PSBT_IN_FROST_PUB_NONCE) == [ref.pub_nonce_key(i, tk) for i in range(3)]
                ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
                assert signers[2].unmet_conditions(psbt, 0) == ["PSBT_IN_FROST_SIGNERS is absent or does not list the signer"]
                psbt = both_orders(round_two(psbt, signers[:2]))
                assert sorted(k for k in psbt.inputs[0] if k[0] == ref.PSBT_IN_FROST_PARTIAL_SIG) == [ref.partial_sig_key(i, tk) for i in range(2)]
                # The finalizer has no share, no threshold, no number of participants and no chain code. It finds the
                # threshold public key in the keydata of the signers field.
                (found,) = ref.selected_threshold_keys(psbt.inputs[0])
                assert found == g.thresh_pk and ref.finalizer_add_signature(psbt, 0, found)
                assert len(psbt.inputs[0][bytes([ref.PSBT_IN_TAP_KEY_SIG])]) == 64
                ref.finalize_input(psbt, 0)
                assert not any(k[0] in ref.FROST_TYPES for k in psbt.inputs[0])
                assert len(ref.extract_tx(psbt)) > 100


def test_signers_selected_first():
    """The updater selects before any nonce exists. The unselected participant adds nothing. No signer holds public shares."""
    g = Group("2of3")
    signers = [g.signer(i, derives=False, knows_pubshares=False) for i in range(3)]
    psbt = build(0, g)
    ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 2], g.t)
    psbt = both_orders(round_one(psbt, signers))
    assert [k[1:5].hex() for k in sorted(psbt.inputs[0]) if k[0] == ref.PSBT_IN_FROST_PUB_NONCE] == ["00000000", "00000002"]
    assert ref.pub_nonce_key(1, tweaked_pk(psbt, g)) not in psbt.inputs[0]
    psbt = both_orders(round_two(psbt, signers))
    assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk, g.t, g.n)


def test_one_pass_last_signer():
    """A signer that finds every other nonce adds its nonce and its partial signature in one visit."""
    g = Group("2of3")
    a, b = g.signer(0, derives=False), g.signer(1, derives=False)
    psbt = build(0, g)
    ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
    tk = tweaked_pk(psbt, g)
    a.process(psbt)
    assert ref.pub_nonce_key(0, tk) in psbt.inputs[0] and ref.partial_sig_key(0, tk) not in psbt.inputs[0]
    psbt = copy_of(psbt)
    b.process(psbt)
    assert ref.partial_sig_key(1, tk) in psbt.inputs[0]
    psbt = copy_of(psbt)
    a.process(psbt)
    assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk)


def test_more_signers_than_threshold_and_3of5():
    for tg, ids in (("2of3", [0, 1, 2]), ("3of5", [0, 2, 4]), ("3of5", [1, 2, 3, 4])):
        g = Group(tg)
        signers = [g.signer(i) for i in range(g.n)]
        psbt = both_orders(round_one(build(2, g, "internal", (1, 0)), signers))
        ref.updater_select_signers(psbt, 0, g.thresh_pk, ids, g.t)
        psbt = both_orders(round_two(psbt, signers))
        assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk)


def test_two_inputs():
    """Every input is its own session, with its own nonce."""
    g = Group("2of3")
    signers = [g.signer(i, derives=False) for i in range(3)]
    psbt = both_orders(round_one(build(0, g, n_inputs=2), signers))
    tk = tweaked_pk(psbt, g)
    assert tk == tweaked_pk(psbt, g, 1), "both inputs spend the same output key"
    assert psbt.inputs[0][ref.pub_nonce_key(0, tk)] != psbt.inputs[1][ref.pub_nonce_key(0, tk)]
    for index in (0, 1):
        ref.updater_select_signers(psbt, index, g.thresh_pk, [0, 1], g.t)
    psbt = both_orders(round_two(psbt, signers))
    assert all(ref.finalizer_add_signature(psbt, index, g.thresh_pk) for index in (0, 1))
    # Two inputs of two keys derived from the threshold public key: each session has its own tweaks and its own key.
    signers = [g.signer(i) for i in range(3)]
    psbt = both_orders(round_one(build(0, g, paths=((0, 1), (0, 2))), signers, tag="two keys"))
    keys = [tweaked_pk(psbt, g, index) for index in (0, 1)]
    assert keys[0] != keys[1] and all(ref.pub_nonce_key(0, keys[index]) in psbt.inputs[index] for index in (0, 1))
    assert not any(ref.pub_nonce_key(0, keys[1 - index]) in psbt.inputs[index] for index in (0, 1))
    for index in (0, 1):
        ref.updater_select_signers(psbt, index, g.thresh_pk, [0, 2], g.t)
    psbt = both_orders(round_two(psbt, signers))
    assert all(ref.finalizer_add_signature(psbt, index, g.thresh_pk) for index in (0, 1))
    # SIGHASH_SINGLE on the second input of a transaction with one output has no message.
    raises(lambda: signers[0].add_nonce(build(0, g, n_inputs=2, hash_type=3), 1), "SIGHASH_SINGLE with no matching output")


def test_sighash_types():
    """The type comes from the PSBT, the signature gets the type byte, and version 2 gets its flags."""
    g = Group("2of3")
    seen = set()
    for hash_type in ref.TAPROOT_HASH_TYPES:
        for version in (0, 2):
            signers = [g.signer(i, derives=False) for i in range(2)]
            psbt = build(version, g, hash_type=hash_type or None, modifiable=0x03 if version == 2 else None)
            seen.add(ref.message(psbt, 0))
            psbt = both_orders(round_one(psbt, signers))
            ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
            psbt = both_orders(round_two(psbt, signers))
            assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk)
            sig = psbt.inputs[0][bytes([ref.PSBT_IN_TAP_KEY_SIG])]
            assert (len(sig), sig[64:]) == ((64, b"") if hash_type == 0 else (65, bytes([hash_type])))
            if version == 2:
                flags = psbt.g[bytes([ref.PSBT_GLOBAL_TX_MODIFIABLE])][0]
                assert bool(flags & 1) == bool(hash_type & 0x80), "inputs modifiable"
                assert bool(flags & 2) == (hash_type & 3 == ref.SIGHASH_NONE), "outputs modifiable"
                assert bool(flags & 4) == (hash_type & 3 == ref.SIGHASH_SINGLE), "has SIGHASH_SINGLE"
    assert len(seen) == len(ref.TAPROOT_HASH_TYPES)
    # The field present with SIGHASH_DEFAULT: the message of an input with no field, and no byte after the signature.
    signers = [g.signer(i, derives=False) for i in range(2)]
    psbt = build(0, g, hash_type=0)
    assert bytes([ref.PSBT_IN_SIGHASH_TYPE]) in psbt.inputs[0] and ref.message(psbt, 0) == ref.message(build(0, g), 0)
    psbt = both_orders(round_one(psbt, signers))
    ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
    psbt = both_orders(round_two(psbt, signers))
    assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk) and len(psbt.inputs[0][bytes([ref.PSBT_IN_TAP_KEY_SIG])]) == 64
    raises(lambda: g.signer(0, derives=False).add_nonce(build(0, g, hash_type=4), 0), "invalid sighash type")


def test_modifiable_flags_combined():
    """Version 2: a signed copy and an unsigned one combine to the flags of the signed one, in both orders."""
    g = Group("2of3")
    key = bytes([ref.PSBT_GLOBAL_TX_MODIFIABLE])
    for hash_type, start, expected in ((None, 0x03, 0x00), (0x83, 0x03, 0x05), (0x02, 0x03, 0x02), (0x03, None, 0x04), (None, None, None)):
        signers = [g.signer(i, derives=False) for i in range(2)]
        psbt = both_orders(round_one(build(2, g, hash_type=hash_type, modifiable=start), signers))
        ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
        signed = round_two(psbt, signers[:1])[0]
        combined = both_orders([psbt, signed])
        assert signed.g.get(key) == combined.g.get(key) == (None if expected is None else bytes([expected]))
    # A PSBT without the field allows no input and no output to be added, so neither does the combination.
    assert both_orders([build(2, g, modifiable=0x03), build(2, g)]).g[key] == b"\x00"


def test_combiner():
    g = Group("2of3")
    signers = [g.signer(i, derives=False) for i in range(3)]
    psbt = both_orders(round_one(build(0, g), signers))
    # Another public nonce under identifier 1.
    tk = tweaked_pk(psbt, g)
    other = copy_of(psbt)
    other.inputs[0][ref.pub_nonce_key(1, tk)] = psbt.inputs[0][ref.pub_nonce_key(2, tk)]
    for pair in ([psbt, other], [other, psbt]):
        raises(lambda: ref.combine(pair), "same key and different values")
    # Two selections of signers.
    one, two = copy_of(psbt), copy_of(psbt)
    ref.updater_select_signers(one, 0, g.thresh_pk, [0, 1], g.t)
    ref.updater_select_signers(two, 0, g.thresh_pk, [0, 2], g.t)
    raises(lambda: ref.combine([one, two]), "same key and different values")
    raises(lambda: ref.updater_select_signers(one, 0, g.thresh_pk, [0, 2], g.t), "start from a new PSBT")
    # Two partial signatures under one identifier.
    signed = round_two(one, signers[:2])[0]
    forged = copy_of(signed)
    forged.inputs[0][ref.partial_sig_key(0, tk)] = bytes(31) + b"\x01"
    raises(lambda: ref.combine([signed, forged]), "same key and different values")
    # The same value twice is no conflict, and a field of another BIP keeps the first value.
    assert ref.combine([one, copy_of(one)]).serialize() == one.serialize()
    x, y = copy_of(psbt), copy_of(psbt)
    x.inputs[0][b"\xfc\x01a"], y.inputs[0][b"\xfc\x01a"] = b"1", b"2"
    assert ref.combine([x, y]).inputs[0][b"\xfc\x01a"] == b"1"
    # Another transaction.
    raises(lambda: ref.combine([psbt, build(0, g, n_inputs=2)]), "not for the same transaction")


def test_other_signers():
    """A signed and B is gone: a new PSBT with {A, C}. Then the same change before anybody signed."""
    g = Group("2of3")
    a, b, c = (g.signer(i, derives=False) for i in range(3))
    first = both_orders(round_one(build(0, g), [a, b, c]))
    ref.updater_select_signers(first, 0, g.thresh_pk, [0, 1], g.t)
    first = round_two(first, [a])[0]
    raises(lambda: ref.updater_select_other_signers(first, 0, Group("3of5").thresh_pk, [0, 2, 4], 3), "does not sign this input")
    second = ref.updater_select_other_signers(first, 0, g.thresh_pk, [0, 2], g.t)
    inp, tk = second.inputs[0], tweaked_pk(first, g)
    assert ref.pub_nonce_key(0, tk) in first.inputs[0] and ref.partial_sig_key(0, tk) in first.inputs[0]
    assert ref.pub_nonce_key(0, tk) not in inp and ref.partial_sig_key(0, tk) not in inp
    assert ref.pub_nonce_key(2, tk) in inp and ref.pub_nonce_key(1, tk) in inp
    raises(lambda: ref.combine([first, second]), "same key and different values")
    second = both_orders(round_one(second, [a, c], tag="again"))
    assert second.inputs[0][ref.pub_nonce_key(0, tk)] != first.inputs[0][ref.pub_nonce_key(0, tk)]
    second = both_orders(round_two(second, [a, c]))
    assert ref.finalizer_add_signature(second, 0, g.thresh_pk)
    # B answers late on the first PSBT, which still completes on its own.
    first = both_orders([first] + round_two(first, [b]))
    assert ref.finalizer_add_signature(first, 0, g.thresh_pk)
    assert first.inputs[0][bytes([ref.PSBT_IN_TAP_KEY_SIG])] != second.inputs[0][bytes([ref.PSBT_IN_TAP_KEY_SIG])]
    # Nobody signed: every nonce moves to the new PSBT and still serves.
    a, b, c = (g.signer(i, derives=False) for i in range(3))
    first = both_orders(round_one(build(0, g), [a, b, c]))
    ref.updater_select_signers(first, 0, g.thresh_pk, [0, 1], g.t)
    second = ref.updater_select_other_signers(first, 0, g.thresh_pk, [1, 2], g.t)
    assert all(second.inputs[0][ref.pub_nonce_key(i, tk)] == first.inputs[0][ref.pub_nonce_key(i, tk)] for i in range(3))
    second = both_orders(round_two(second, [b, c]))
    assert ref.finalizer_add_signature(second, 0, g.thresh_pk)


def test_other_signers_of_one_input():
    """Two inputs and other signers for the first one only: the second input stays as it was and both get a signature."""
    g = Group("2of3")
    for version in (0, 2):
        a, b, c = (g.signer(i, derives=False) for i in range(3))
        first = both_orders(round_one(build(version, g, n_inputs=2), [a, b, c]))
        for index in (0, 1):
            ref.updater_select_signers(first, index, g.thresh_pk, [0, 1], g.t)
        first = round_two(first, [a])[0]
        second = ref.updater_select_other_signers(first, 0, g.thresh_pk, [0, 2], g.t)
        tk = tweaked_pk(first, g)
        assert ref.pub_nonce_key(0, tk) not in second.inputs[0] and ref.partial_sig_key(0, tk) not in second.inputs[0]
        assert second.inputs[1] == first.inputs[1]
        raises(lambda: ref.combine([first, second]), "same key and different values")
        # A adds a nonce to the first input only, and B signs the second input next to the partial signature A left there.
        second = both_orders(round_one(second, [a, b, c], tag="again"))
        assert second.inputs[1] == first.inputs[1]
        second = both_orders(round_two(second, [a, b, c]))
        assert all(ref.finalizer_add_signature(second, index, g.thresh_pk) for index in (0, 1))


def test_signer_refuses():
    g = Group("2of3")
    a, b, c = (g.signer(i, derives=False) for i in range(3))
    psbt = both_orders(round_one(build(0, g), [a, b, c]))
    key, tk = ref.signers_key(g.thresh_pk), tweaked_pk(psbt, g)

    def with_signers(ids):
        p = copy_of(psbt)
        p.inputs[0][key] = ref.encode_ids(ids)
        return p

    assert not a.sign(copy_of(psbt), 0), "no signers field"
    assert not c.sign(with_signers([0, 1]), 0), "not listed"
    assert "fewer identifiers than the threshold" in a.unmet_conditions(with_signers([0]), 0)[0]
    assert "not a participant" in a.unmet_conditions(with_signers([0, 5]), 0)[0]
    missing = with_signers([0, 1])
    del missing.inputs[0][ref.pub_nonce_key(1, tk)]
    assert a.unmet_conditions(missing, 0) == ["a listed identifier has no public nonce"]
    # A public nonce for that identifier under another key, here the threshold public key, is not the session's.
    missing.inputs[0][ref.pub_nonce_key(1, g.thresh_pk)] = psbt.inputs[0][ref.pub_nonce_key(1, tk)]
    assert a.unmet_conditions(copy_of(missing), 0) == ["a listed identifier has no public nonce"]
    # The field under the signer's own identifier is another public nonce: it does not sign and does not replace it.
    swapped = with_signers([0, 1])
    swapped.inputs[0][ref.pub_nonce_key(0, tk)] = psbt.inputs[0][ref.pub_nonce_key(2, tk)]
    before = swapped.serialize()
    assert not a.sign(swapped, 0) and swapped.serialize() == before
    assert "is not the public nonce of an unused secret nonce" in a.unmet_conditions(swapped, 0)[0]
    # The secret nonce was not spent on the refusal: the right PSBT still gets a partial signature, once.
    good = with_signers([0, 1])
    assert a.sign(good, 0)
    assert not a.sign(with_signers([0, 1]), 0), "the secret nonce is used"
    assert not a.sign(good, 0) and "already has a partial signature" in " ".join(a.unmet_conditions(good, 0))
    # A listed public nonce that is not two points: NonceAgg fails, and the signer's own secret nonce stays unused.
    broken = with_signers([1, 2])
    broken.inputs[0][ref.pub_nonce_key(2, tk)] = bytes(66)
    try:
        b.sign(broken, 0)
    except InvalidContributionError:
        pass
    else:
        raise AssertionError("signed with a public nonce that is not two points")
    assert b.sign(with_signers([1, 2]), 0)
    # Sign fails for a signer whose public shares are not the group's. The secret nonce it took is not used again.
    wrong = Signer(0, g.secshares[0], g.thresh_pk, g.t, g.n, None, {0: g.pubshares[0], 1: g.pubshares[2]})
    session = both_orders(round_one(build(0, g), [wrong, g.signer(1, derives=False)], tag="wrong shares"))
    ref.updater_select_signers(session, 0, g.thresh_pk, [0, 1], g.t)
    raises(lambda: wrong.sign(copy_of(session), 0), "the public shares do not match the threshold public key")
    wrong.pubshares = g.pubshares
    assert not wrong.sign(copy_of(session), 0) and not wrong.secnonces
    # Another group's signer, and a chain code in the PSBT that is not the signer's.
    assert not Group("3of5").signer(0).add_nonce(copy_of(psbt), 0)
    another = hashlib.sha256(b"another chain code").digest()
    derived = build(0, g, path=(0, 1))
    ref.updater_add_xpub(derived, g.thresh_pk, another)
    raises(lambda: g.signer(0).add_nonce(derived, 0), "not the signer's own")
    raises(lambda: g.signer(0, derives=False).add_nonce(build(0, g, path=(0, 1)), 0), "not the signer's own")
    # A signer that holds no chain code fails on that field even for an input that needs no derivation.
    plain = build(0, g)
    assert g.signer(0, derives=False).add_nonce(copy_of(plain), 0, rand("plain"))
    ref.updater_add_xpub(plain, g.thresh_pk, CHAIN_CODE)
    raises(lambda: g.signer(0, derives=False).add_nonce(copy_of(plain), 0), "not the signer's own")
    assert g.signer(0).add_nonce(copy_of(plain), 0, rand("plain"))
    # The same for an extended public key that has the threshold public key at another depth.
    deep = build(0, g, path=(0, 1))
    xpub = ref.serialize_xpub(g.thresh_pk, another)
    deep.g[b"\x01" + xpub[:4] + b"\x01" + xpub[5:]] = ref.fingerprint(g.thresh_pk) + bytes(4)
    raises(lambda: g.signer(0).add_nonce(copy_of(deep), 0), "not the signer's own")


def test_finalizer():
    g = Group("2of3")
    signers = [g.signer(i) for i in range(3)]
    psbt = both_orders(round_one(build(0, g, path=(0, 3)), signers))
    ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 2], g.t)
    assert not ref.finalizer_add_signature(copy_of(psbt), 0, g.thresh_pk), "no partial signatures yet"
    psbt = both_orders(round_two(psbt, signers))
    # A partial signature that is not valid: no signature is added, and the public shares name its author.
    bad, tk = copy_of(psbt), tweaked_pk(psbt, g)
    k = ref.partial_sig_key(2, tk)
    bad.inputs[0][k] = bad.inputs[0][ref.partial_sig_key(0, tk)]
    raises(lambda: ref.finalizer_add_signature(bad, 0, g.thresh_pk), "not a valid signature")
    raises(lambda: ref.finalizer_add_signature(bad, 0, g.thresh_pk, g.t, g.n, CHAIN_CODE, g.pubshares), "invalid partial signature from [2]")
    assert bytes([ref.PSBT_IN_TAP_KEY_SIG]) not in bad.inputs[0]
    # No chain code anywhere: the finalizer cannot find the key that signs.
    no_xpub = copy_of(psbt)
    no_xpub.g = {k: v for k, v in no_xpub.g.items() if k[0] != ref.PSBT_GLOBAL_XPUB}
    raises(lambda: ref.finalizer_add_signature(no_xpub, 0, g.thresh_pk), "does not sign this input")
    assert ref.finalizer_add_signature(no_xpub, 0, g.thresh_pk, chain_code=CHAIN_CODE)
    # The real threshold and number of participants give the same signature as 1 and 128.
    x, y = copy_of(psbt), copy_of(psbt)
    assert ref.finalizer_add_signature(x, 0, g.thresh_pk) and ref.finalizer_add_signature(y, 0, g.thresh_pk, g.t, g.n)
    assert x.serialize() == y.serialize()


def test_tapleaf_hash_fields():
    """Fields with a tapleaf hash are accepted and kept, and no role uses them."""
    g = Group("2of3")
    signers = [g.signer(i, derives=False) for i in range(2)]
    leaf = hashlib.sha256(b"a leaf").digest()
    psbt = build(0, g)
    tk = tweaked_pk(psbt, g)
    # The same keys as the session's own fields, with a tapleaf hash at the end.
    extra = {ref.signers_key(g.thresh_pk, leaf): ref.encode_ids([0, 1]),
             ref.pub_nonce_key(0, tk, leaf): bytes([2]) + bytes(31) + b"\x01" + bytes([2]) + bytes(31) + b"\x01",
             ref.partial_sig_key(0, tk, leaf): bytes(32)}
    psbt.inputs[0].update(extra)
    psbt = copy_of(psbt)
    assert not signers[0].sign(psbt, 0) and not ref.finalizer_add_signature(psbt, 0, g.thresh_pk)
    assert ref.selected_threshold_keys(psbt.inputs[0]) == [], "a signers field with a tapleaf hash selects nobody for the key path"
    psbt = both_orders(round_one(psbt, signers))
    # Both key path nonces are in, and the only signers field is the one with a tapleaf hash: nobody signs yet.
    assert not signers[0].sign(copy_of(psbt), 0) and not signers[1].sign(copy_of(psbt), 0)
    ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
    psbt = both_orders(round_two(psbt, signers))
    assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk)
    assert all(psbt.inputs[0][k] == v for k, v in extra.items())


def test_invalid_psbts():
    g = Group("2of3")
    pk, bad_point = g.thresh_pk, b"\x02" + (5).to_bytes(32, "big")
    nonce = bytes([2]) + bytes(31) + b"\x01" + bytes([2]) + bytes(31) + b"\x01"
    s, n, p = bytes([ref.PSBT_IN_FROST_SIGNERS]), bytes([ref.PSBT_IN_FROST_PUB_NONCE]), bytes([ref.PSBT_IN_FROST_PARTIAL_SIG])
    ids = ref.encode_ids

    def parses(key, value):
        psbt = build(0, g)
        psbt.inputs[0][key] = value
        return PSBT.parse(psbt.serialize())

    for key, value in ((s + pk, ids([0, 2])), (s + pk + bytes(32), ids([0, 2])), (s + pk, ids(list(range(128)))),
                       (n + bytes(4) + pk, nonce), (n + bytes(4) + pk + bytes(32), nonce), (p + (127).to_bytes(4, "big") + pk, bytes(32))):
        parses(key, value)
    for key, value, text in (
            (s + pk, b"", "multiple of 4 bytes and at least 4"), (s + pk, bytes(6), "multiple of 4 bytes"), (s + pk, bytes(3), "multiple of 4 bytes"),
            (s + pk, bytes(8), "strictly ascending"), (s + pk, (2).to_bytes(4, "big") + bytes(4), "strictly ascending"),
            (s + pk, bytes(4) + (128).to_bytes(4, "big"), "not less than 128"), (s + pk, (1).to_bytes(4, "little"), "not less than 128"),
            (s + pk[1:], ids([0, 1]), "keydata is not 33 or 65"), (s + pk + b"\x00", ids([0, 1]), "keydata is not 33 or 65"),
            (s + bad_point, ids([0, 1]), "not a valid compressed public key"),
            (n + bytes(4) + pk, nonce[:65], "value is not 66 bytes"), (n + (128).to_bytes(4, "big") + pk, nonce, "not less than 128"),
            (n + pk, nonce, "keydata is not 37 or 69"), (n + bytes(4) + bad_point, nonce, "not a valid compressed public key"),
            (p + bytes(4) + pk, bytes(31), "value is not 32 bytes"), (p + bytes(4) + pk, bytes(33), "value is not 32 bytes")):
        raises(lambda: parses(key, value), text)


def test_byte_layout():
    """Keys and values against bytes written out here, not built by the code under test."""
    g = Group("2of3")
    pk = g.thresh_pk
    assert pk.hex() == "02d772a09f5f675783d275ed9f6aaedb2eccbc74171b37ac23ae3bbd9d7ae2cdaa"
    leaf = bytes(range(32))
    assert ref.signers_key(pk) == b"\x24" + pk and ref.signers_key(pk, leaf) == b"\x24" + pk + leaf
    assert ref.pub_nonce_key(1, pk) == b"\x25" + bytes.fromhex("00000001") + pk
    assert ref.partial_sig_key(127, pk, leaf) == b"\x26" + bytes.fromhex("0000007f") + pk + leaf
    assert ref.encode_ids([4, 0, 2]) == bytes.fromhex("000000000000000200000004")
    assert ref.decode_ids(bytes.fromhex("0000000100000080")) == [1, 128]
    # The xpub of the threshold public key: depth 0, no parent, child number 0, and its own fingerprint as value.
    fp = hashlib.new("ripemd160", hashlib.sha256(pk).digest()).digest()[:4]
    psbt = build(0, g, path=(0, 7))
    (key, value), = [(k, v) for k, v in psbt.g.items() if k[0] == ref.PSBT_GLOBAL_XPUB]
    assert key == b"\x01" + bytes.fromhex("043587cf") + bytes(9) + CHAIN_CODE + pk and value == fp
    # PSBT_IN_TAP_BIP32_DERIVATION: no leaf hash, the fingerprint, and the path as little-endian elements.
    (key, value), = [(k, v) for k, v in psbt.inputs[0].items() if k[0] == ref.PSBT_IN_TAP_BIP32_DERIVATION]
    assert value == b"\x00" + fp + bytes.fromhex("0000000007000000")
    assert key[1:] == psbt.inputs[0][bytes([ref.PSBT_IN_TAP_INTERNAL_KEY])]
    # The types of BIP 174, BIP 370 and BIP 371 that the code reads or writes.
    numbers = {"GLOBAL_UNSIGNED_TX": 0x00, "GLOBAL_XPUB": 0x01, "GLOBAL_TX_VERSION": 0x02, "GLOBAL_FALLBACK_LOCKTIME": 0x03,
               "GLOBAL_INPUT_COUNT": 0x04, "GLOBAL_OUTPUT_COUNT": 0x05, "GLOBAL_TX_MODIFIABLE": 0x06, "GLOBAL_VERSION": 0xFB,
               "IN_NON_WITNESS_UTXO": 0x00, "IN_WITNESS_UTXO": 0x01, "IN_SIGHASH_TYPE": 0x03, "IN_FINAL_SCRIPTWITNESS": 0x08, "IN_PREVIOUS_TXID": 0x0E,
               "IN_OUTPUT_INDEX": 0x0F, "IN_SEQUENCE": 0x10, "IN_REQUIRED_TIME_LOCKTIME": 0x11, "IN_REQUIRED_HEIGHT_LOCKTIME": 0x12,
               "IN_TAP_KEY_SIG": 0x13, "IN_TAP_BIP32_DERIVATION": 0x16, "IN_TAP_INTERNAL_KEY": 0x17, "IN_TAP_MERKLE_ROOT": 0x18,
               "IN_FROST_SIGNERS": 0x24, "IN_FROST_PUB_NONCE": 0x25, "IN_FROST_PARTIAL_SIG": 0x26,
               "OUT_AMOUNT": 0x03, "OUT_SCRIPT": 0x04, "OUT_TAP_INTERNAL_KEY": 0x05, "OUT_TAP_TREE": 0x06, "OUT_TAP_BIP32_DERIVATION": 0x07}
    assert {name[5:]: number for name, number in vars(ref).items() if name.startswith("PSBT_")} == numbers
    assert ref.MAX_PARTICIPANTS == MAX_PARTICIPANTS == 128


def test_merkle_root():
    """An output that commits to a script tree, spent by the key path."""
    g = Group("2of3")
    root = hashlib.sha256(b"a script tree").digest()
    signers = [g.signer(i, derives=False) for i in range(2)]
    psbt = both_orders(round_one(build(0, g, merkle_root=root), signers))
    ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
    psbt = both_orders(round_two(psbt, signers))
    assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk)
    # With another Merkle root in the PSBT the tweaked key is not the output key, and nobody signs.
    wrong = build(0, g, merkle_root=root)
    wrong.inputs[0][bytes([ref.PSBT_IN_TAP_MERKLE_ROOT])] = hashlib.sha256(b"another tree").digest()
    assert not g.signer(0, derives=False).add_nonce(wrong, 0)
    del wrong.inputs[0][bytes([ref.PSBT_IN_TAP_MERKLE_ROOT])]
    assert not g.signer(0, derives=False).add_nonce(wrong, 0)


def test_paths_that_do_not_derive():
    """A hardened step and a path that is not whole elements do not lead to a key."""
    g = Group("2of3")
    key = bytes([ref.PSBT_IN_TAP_BIP32_DERIVATION])
    for bad in (bytes.fromhex("00000080") + bytes.fromhex("01000000"), bytes.fromhex("00000000") + b"\x07"):
        psbt = build(0, g, path=(0, 7), xpub=False)
        (k, v), = [(k, v) for k, v in psbt.inputs[0].items() if k[0] == key[0]]
        psbt.inputs[0][k] = v[:5] + bad
        assert not g.signer(0).add_nonce(psbt, 0)
        assert g.signer(0).unmet_conditions(psbt, 0) == ["the threshold public key does not sign this input"]
    raises(lambda: ref.ckd_pub(g.thresh_pk, CHAIN_CODE, 0x80000000), "hardened derivation")
    # The fingerprint of another key: the field is not for this threshold public key.
    psbt = build(0, g, path=(0, 7), xpub=False)
    (k, v), = [(k, v) for k, v in psbt.inputs[0].items() if k[0] == key[0]]
    psbt.inputs[0][k] = v[:1] + b"\xff\xff\xff\xff" + v[5:]
    assert not g.signer(0).add_nonce(psbt, 0)
    # The right path under the keydata of another key: the derived key is not the keydata, so the field is not used.
    psbt = build(0, g, path=(0, 7), xpub=False)
    (k, v), = [(k, v) for k, v in psbt.inputs[0].items() if k[0] == key[0]]
    del psbt.inputs[0][k]
    psbt.inputs[0][key + ref.derive(g.thresh_pk, CHAIN_CODE, [0, 8])[0][1:]] = v
    assert not g.signer(0).add_nonce(copy_of(psbt), 0)
    psbt.inputs[0][k] = v
    assert g.signer(0).add_nonce(copy_of(psbt), 0, rand("both fields"))


def test_updater_threshold():
    g = Group("3of5")
    psbt = build(0, g)
    raises(lambda: ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t), "fewer identifiers than the threshold")
    raises(lambda: ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1, 128], g.t), "not less than 128")
    ref.updater_select_signers(psbt, 0, g.thresh_pk, [3, 0, 1], g.t)
    assert psbt.inputs[0][ref.signers_key(g.thresh_pk)] == bytes.fromhex("000000000000000100000003")


def test_no_secret_in_the_psbt():
    """No secret share and no half of a secret nonce appears in any PSBT of a session."""
    g = Group("2of3")
    signers = [g.signer(i) for i in range(3)]
    stages = [build(2, g, path=(0, 7))]
    copies = round_one(stages[0], signers)
    secrets = [s.secshare for s in signers]
    for s in signers:
        for secnonce in s.secnonces.values():
            secrets += [bytes(secnonce[:32]), bytes(secnonce[32:])]
    assert len(secrets) == 9
    stages += copies + [both_orders(copies)]
    ref.updater_select_signers(stages[-1], 0, g.thresh_pk, [0, 1], g.t)
    copies = round_two(stages[-1], signers)
    stages += copies + [both_orders(copies)]
    assert ref.finalizer_add_signature(stages[-1], 0, g.thresh_pk)
    for psbt in stages:
        data = psbt.serialize()
        assert not any(secret in data for secret in secrets)
    assert all(not s.secnonces for s in signers[:2]) and len(signers[2].secnonces) == 1


def test_lock_time_of_version_2():
    """BIP 370's rules for the lock time, which the signature hash depends on."""
    g = Group("2of3")
    t, h = bytes([ref.PSBT_IN_REQUIRED_TIME_LOCKTIME]), bytes([ref.PSBT_IN_REQUIRED_HEIGHT_LOCKTIME])

    def lock_time(fallback, *per_input):
        psbt = build(2, g, n_inputs=len(per_input))
        if fallback is not None:
            psbt.g[bytes([ref.PSBT_GLOBAL_FALLBACK_LOCKTIME])] = fallback.to_bytes(4, "little")
        for inp, fields in zip(psbt.inputs, per_input):
            for key, value in fields.items():
                inp[key] = value.to_bytes(4, "little")
        return copy_of(psbt).tx().locktime

    assert lock_time(None, {}) == 0 and lock_time(77, {}, {}) == 77
    assert lock_time(77, {h: 500}, {}) == 500 and lock_time(77, {h: 500}, {h: 900}) == 900
    assert lock_time(None, {t: 1_600_000_000}, {}) == 1_600_000_000
    assert lock_time(None, {t: 1_600_000_000, h: 500}, {h: 700}) == 700
    assert lock_time(None, {t: 1_600_000_000, h: 500}, {t: 1_700_000_000}) == 1_700_000_000
    assert lock_time(None, {t: 1_600_000_000, h: 500}, {}) == 500
    raises(lambda: lock_time(None, {t: 1_600_000_000}, {h: 500}), "lock times of both kinds")


def test_finalized_input_keeps_what_it_must():
    """The UTXO, the fields the transaction is built from and unknown fields stay. The rest is cleared."""
    g = Group("2of3")
    signers = [g.signer(i) for i in range(2)]
    psbt = build(2, g, path=(0, 7), hash_type=1)
    psbt.inputs[0][bytes([ref.PSBT_IN_REQUIRED_HEIGHT_LOCKTIME])] = (500).to_bytes(4, "little")
    psbt.inputs[0][b"\xfc\x04test\x00"] = b"proprietary"
    psbt = both_orders(round_one(copy_of(psbt), signers))
    ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
    psbt = both_orders(round_two(psbt, signers))
    assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk)
    before, sig = psbt.tx(), psbt.inputs[0][bytes([ref.PSBT_IN_TAP_KEY_SIG])]
    ref.finalize_input(psbt, 0)
    # The witness is one element, the 64 bytes of the signature and the byte of the sighash type.
    assert psbt.inputs[0][bytes([ref.PSBT_IN_FINAL_SCRIPTWITNESS])] == b"\x01\x41" + sig and sig[64:] == b"\x01"
    kinds = sorted(k[0] for k in psbt.inputs[0])
    assert kinds == [ref.PSBT_IN_WITNESS_UTXO, ref.PSBT_IN_FINAL_SCRIPTWITNESS, ref.PSBT_IN_PREVIOUS_TXID, ref.PSBT_IN_OUTPUT_INDEX,
                     ref.PSBT_IN_SEQUENCE, ref.PSBT_IN_REQUIRED_HEIGHT_LOCKTIME, 0xFC]
    assert psbt.tx() == before and before.locktime == 500
    assert ref.extract_tx(copy_of(psbt))[-4:] == (500).to_bytes(4, "little")


def test_ripemd160_fallback():
    """The fingerprint when hashlib has no RIPEMD-160."""
    g = Group("2of3")
    assert ref._ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert ref._ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert ref._ripemd160(bytes(range(200))) == hashlib.new("ripemd160", bytes(range(200))).digest()
    saved = ref.ripemd160
    ref.ripemd160 = ref._ripemd160
    try:
        signers = [g.signer(i) for i in range(2)]
        psbt = both_orders(round_one(build(0, g, path=(0, 7)), signers))
        ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
        psbt = both_orders(round_two(psbt, signers))
        assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk)
    finally:
        ref.ripemd160 = saved


def test_input_of_another_wallet():
    """An input that the group does not sign is left alone, and the output it spends is still part of the message."""
    g = Group("2of3")
    utxo = bytes([ref.PSBT_IN_WITNESS_UTXO])
    for version in (0, 2):
        for hash_type in (None, 0x81):
            signers = [g.signer(i, derives=False) for i in range(2)]
            psbt = build(version, g, n_inputs=2, hash_type=hash_type)
            all_ours = ref.message(psbt, 0)
            psbt.inputs[1] = {k: v for k, v in psbt.inputs[1].items() if k[0] != ref.PSBT_IN_TAP_INTERNAL_KEY}
            psbt.inputs[1][utxo] = (95_000).to_bytes(8, "little") + b"\x16\x00\x14" + bytes(range(20, 40))
            # Without ANYONECANPAY the message commits to every output spent, so it is another message now.
            assert (ref.message(psbt, 0) != all_ours) == (hash_type is None)
            psbt = both_orders(round_one(copy_of(psbt), signers))
            ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
            psbt = both_orders(round_two(psbt, signers))
            assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk)
            assert not any(k[0] in ref.FROST_TYPES + (ref.PSBT_IN_TAP_KEY_SIG,) for k in psbt.inputs[1])
    # An input with no PSBT_IN_WITNESS_UTXO is skipped, and it leaves the other input with no message unless
    # the sighash type of that one is ANYONECANPAY.
    a = g.signer(0, derives=False)
    for hash_type in (None, 0x81):
        psbt = build(0, g, n_inputs=2, hash_type=hash_type)
        del psbt.inputs[1][utxo]
        assert not a.add_nonce(psbt, 1) and a.unmet_conditions(psbt, 1) == ["the threshold public key does not sign this input"]
        if hash_type is None:
            raises(lambda: a.add_nonce(psbt, 0), "a previous output needed for the signature hash is missing")
        else:
            assert a.add_nonce(psbt, 0, rand("alone"))


def test_input_with_the_previous_transaction_only():
    """Another input carries only PSBT_IN_NON_WITNESS_UTXO, as BIP 174 has for a non-segwit input, and its output enters the message."""
    g = Group("2of3")
    script = b"\x76\xa9\x14" + bytes(range(40, 60)) + b"\x88\xac"
    ins_outs = (b"\x01" + rand("previous") + bytes(4) + b"\x00" + b"\xff" * 4
                + b"\x01" + (95_000).to_bytes(8, "little") + ref.compact_size(len(script)) + script)
    plain = (2).to_bytes(4, "little") + ins_outs + bytes(4)
    # The same transaction with witness data, which its txid does not cover.
    witnessed = (2).to_bytes(4, "little") + b"\x00\x01" + ins_outs + b"\x01\x01\x00" + bytes(4)
    txid = hashlib.sha256(hashlib.sha256(plain).digest()).digest()
    nwu = bytes([ref.PSBT_IN_NON_WITNESS_UTXO])

    def spending(version, prev, index=0):
        psbt = build(version, g, n_inputs=2)
        if version == 0:
            tx = psbt.tx()
            vin = [tx.vin[0], ref.TxIn(txid, index, tx.vin[1].sequence)]
            psbt.g[bytes([ref.PSBT_GLOBAL_UNSIGNED_TX])] = ref.serialize_tx(ref.Tx(tx.version, vin, tx.vout, tx.locktime))
        else:
            psbt.inputs[1][bytes([ref.PSBT_IN_PREVIOUS_TXID])] = txid
            psbt.inputs[1][bytes([ref.PSBT_IN_OUTPUT_INDEX])] = index.to_bytes(4, "little")
        kept = (ref.PSBT_IN_PREVIOUS_TXID, ref.PSBT_IN_OUTPUT_INDEX, ref.PSBT_IN_SEQUENCE)
        psbt.inputs[1] = {k: v for k, v in psbt.inputs[1].items() if k[0] in kept}
        psbt.inputs[1][nwu] = prev
        return copy_of(psbt)

    for version in (0, 2):
        for prev in (plain, witnessed):
            psbt = spending(version, prev)
            assert ref.spent_output_of(psbt, 1) == ref.TxOut(95_000, script)
            signers = [g.signer(i, derives=False) for i in range(3)]
            psbt = both_orders(round_one(psbt, signers, tag="previous transaction"))
            ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 2], g.t)
            psbt = both_orders(round_two(psbt, signers))
            assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk)
        # A previous transaction with another txid, or with no output at the outpoint's index, gives no output.
        other = spending(version, plain[:-4] + (1).to_bytes(4, "little"))
        assert ref.spent_output_of(other, 1) is None
        raises(lambda: ref.message(other, 0), "a previous output needed for the signature hash is missing")
        assert ref.spent_output_of(spending(version, plain, index=1), 1) is None


def test_change_output():
    """The output fields lead from the threshold public key to the script of a change output, and to no other script."""
    g = Group("2of3")
    internal_key, tap_tree, derivation = (bytes([t]) for t in (ref.PSBT_OUT_TAP_INTERNAL_KEY, ref.PSBT_OUT_TAP_TREE, ref.PSBT_OUT_TAP_BIP32_DERIVATION))
    tree = bytes.fromhex("00c00151")  # one leaf at depth 0, with leaf version 0xc0 and the script OP_1
    child = ref.derive(g.thresh_pk, CHAIN_CODE, [1, 3])[0][1:]
    sibling = ref.derive(g.thresh_pk, CHAIN_CODE, [1, 4])[0][1:]
    another = hashlib.sha256(b"another chain code").digest()
    for version in (0, 2):
        psbt = build(version, g, path=(0, 7))
        # Output 0 is the payment. 1: the derived key as internal key. 2: the same, with a script tree. 3: the derived key
        # as output key. 4: the threshold public key as internal key, with no derivation. 5: the fields of output 1 on the
        # script of another key.
        for key in (ref.tap_tweak(child, b"")[0], ref.tap_tweak(child, ref.tap_tree_root(tree))[0], child,
                    ref.tap_tweak(g.thresh_pk[1:], b"")[0], ref.tap_tweak(sibling, b"")[0]):
            add_output(psbt, 5_000, b"\x51\x20" + key)
        for index in (1, 2, 3, 5):
            ref.updater_add_output_derivation(psbt, index, g.thresh_pk, CHAIN_CODE, [1, 3])
        for index in (1, 2, 5):
            psbt.outputs[index][internal_key] = child
        psbt.outputs[2][tap_tree] = tree
        psbt.outputs[4][internal_key] = g.thresh_pk[1:]
        psbt = copy_of(psbt)

        def change(p, thresh_pk, chain_code):
            return [ref.pays_to_group(p, index, thresh_pk, chain_code) for index in range(6)]

        assert change(psbt, g.thresh_pk, CHAIN_CODE) == [False, True, True, True, True, False]
        assert change(psbt, g.thresh_pk, None) == change(psbt, g.thresh_pk, another) == [False, False, False, False, True, False]
        assert change(psbt, Group("3of5").thresh_pk, CHAIN_CODE) == [False] * 6
        # Another tree on output 2 and another path on output 3: neither leads to its script any more.
        psbt.outputs[2][tap_tree] = bytes.fromhex("00c00152")
        (key,) = [k for k in psbt.outputs[3] if k[0] == derivation[0]]
        psbt.outputs[3][key] = psbt.outputs[3][key][:-4] + (4).to_bytes(4, "little")
        assert change(copy_of(psbt), g.thresh_pk, CHAIN_CODE) == [False, True, False, False, True, False]


def test_nonce_gen_inputs():
    """NonceGen gets the secret share, the identifier, the public share, the Taproot output key and the message."""
    g = Group("2of3")
    psbt = build(0, g, path=(0, 7))
    assert g.signer(1).add_nonce(psbt, 0, rand("r"))
    output_key = psbt.inputs[0][bytes([ref.PSBT_IN_WITNESS_UTXO])][-32:]
    _, pubnonce = nonce_gen_internal(rand("r"), g.secshares[1], 1, g.pubshares[1], output_key, ref.message(psbt, 0), None)
    assert psbt.inputs[0][ref.pub_nonce_key(1, tweaked_pk(psbt, g))] == pubnonce


def test_key_in_the_keydata():
    """A nonce and a partial signature are under the tweaked threshold public key. A field under another key is not theirs."""
    g = Group("2of3")
    signers = [g.signer(i, derives=False) for i in range(2)]
    psbt = build(0, g)
    tk, output_key = tweaked_pk(psbt, g), psbt.inputs[0][bytes([ref.PSBT_IN_WITNESS_UTXO])][-32:]
    assert tk[1:] == output_key and tk != g.thresh_pk and tk[1:] != psbt.inputs[0][bytes([ref.PSBT_IN_TAP_INTERNAL_KEY])]
    # Public nonces for both identifiers under the threshold public key, which here is the internal key and not the
    # key of the session. The signers add their own beside them and leave them alone.
    decoy = bytes([2]) + bytes(31) + b"\x01" + bytes([2]) + bytes(31) + b"\x01"
    for i in range(2):
        psbt.inputs[0][ref.pub_nonce_key(i, g.thresh_pk)] = decoy
    # A signers field of another threshold public key, with only identifier 1: it is not the session's field either.
    other_key = Group("3of5").thresh_pk
    psbt.inputs[0][ref.signers_key(other_key)] = ref.encode_ids([1])
    psbt = both_orders(round_one(copy_of(psbt), signers))
    inp = psbt.inputs[0]
    assert all(signer.unmet_conditions(psbt, 0) == ["PSBT_IN_FROST_SIGNERS is absent or does not list the signer"] for signer in signers)
    assert all(inp[ref.pub_nonce_key(i, g.thresh_pk)] == decoy and inp[ref.pub_nonce_key(i, tk)] != decoy for i in range(2))
    assert all(k[5:38] in (tk, g.thresh_pk) for k in inp if k[0] == ref.PSBT_IN_FROST_PUB_NONCE)
    ref.updater_select_signers(psbt, 0, g.thresh_pk, [0, 1], g.t)
    # With only the decoy left for identifier 1 the session has no nonce for it: nobody signs, and no finalizer aggregates.
    only_decoy = copy_of(psbt)
    del only_decoy.inputs[0][ref.pub_nonce_key(1, tk)]
    assert signers[0].unmet_conditions(only_decoy, 0) == ["a listed identifier has no public nonce"]
    assert not ref.finalizer_add_signature(only_decoy, 0, g.thresh_pk)
    psbt = both_orders(round_two(psbt, signers))
    assert sorted(k[1:] for k in psbt.inputs[0] if k[0] == ref.PSBT_IN_FROST_PARTIAL_SIG) == [bytes(3) + bytes([i]) + tk for i in range(2)]
    # A partial signature under the threshold public key does not stand in for the one of the session.
    moved = copy_of(psbt)
    moved.inputs[0][ref.partial_sig_key(1, g.thresh_pk)] = moved.inputs[0].pop(ref.partial_sig_key(1, tk))
    assert not ref.finalizer_add_signature(copy_of(moved), 0, g.thresh_pk)
    assert ref.selected_threshold_keys(psbt.inputs[0]) == sorted([g.thresh_pk, other_key])
    raises(lambda: ref.finalizer_add_signature(copy_of(psbt), 0, other_key), "does not sign this input")
    assert ref.finalizer_add_signature(psbt, 0, g.thresh_pk)
    # With the threshold public key as the output key and no derivation there is no tweak, and the key is that key.
    for tg in ("2of3", "3of5"):
        group = Group(tg)
        assert tweaked_pk(build(0, group, "output"), group) == group.thresh_pk
    # The first byte is the parity of the tweaked key, whatever the parity of the threshold public key.
    assert {Group(tg).thresh_pk[0] for tg in ("2of3", "3of5")} == {2, 3}
    assert ref.tweaked_key(g.thresh_pk, [], []) == g.thresh_pk


def test_psbts_that_do_not_parse():
    g = Group("2of3")
    data = build(0, g).serialize()
    raises(lambda: PSBT.parse(b"psbt\xfe" + data[5:]), "not a PSBT")
    raises(lambda: PSBT.parse(data + b"\x00"), "trailing data")
    raises(lambda: PSBT.parse(data[:-1]), "unexpected end of data")
    raises(lambda: PSBT.parse(b"psbt\xff" + b"\x01\xfc\x00" * 2 + b"\x00"), "duplicate key")
    raises(lambda: PSBT.parse(b"psbt\xff\x00"), "a required field is missing")
    for where, kind in (("g", ref.PSBT_GLOBAL_TX_VERSION), ("g", ref.PSBT_GLOBAL_OUTPUT_COUNT),
                        ("inputs", ref.PSBT_IN_OUTPUT_INDEX), ("outputs", ref.PSBT_OUT_AMOUNT)):
        psbt = build(2, g)
        del (psbt.g if where == "g" else getattr(psbt, where)[0])[bytes([kind])]
        raises(lambda: copy_of(psbt), "a required field is missing")
    psbt = build(2, g)
    psbt.g[bytes([ref.PSBT_GLOBAL_VERSION])] = (1).to_bytes(4, "little")
    raises(lambda: copy_of(psbt), "unsupported PSBT version")


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def xpub_bytes(text):
    """The 78 bytes of a Base58Check extended public key: version, depth, parent fingerprint, child number, chain code, key."""
    number = 0
    for c in text:
        number = number * 58 + B58.index(c)
    raw = number.to_bytes(82, "big")
    assert hashlib.sha256(hashlib.sha256(raw[:78]).digest()).digest()[:4] == raw[78:]
    return raw[:78]


def test_bip32_vectors():
    """CKDpub, the fingerprint and the extended public key against the unhardened steps of BIP 32's test vectors 1 and 2."""
    v1_0h = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"
    v1_0h_1 = "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
    v1_0h_1_2h = "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5"
    v1_0h_1_2h_2 = "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV"
    v1_0h_1_2h_2_1000000000 = "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"
    v2_m = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB"
    v2_0 = "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH"
    for parent, child, index in ((v1_0h, v1_0h_1, 1), (v1_0h_1_2h, v1_0h_1_2h_2, 2),
                                 (v1_0h_1_2h_2, v1_0h_1_2h_2_1000000000, 1000000000), (v2_m, v2_0, 0)):
        parent, child = xpub_bytes(parent), xpub_bytes(child)
        key, chain_code, _ = ref.ckd_pub(parent[45:], parent[13:45], index)
        assert (key, chain_code) == (child[45:], child[13:45])
        assert child[5:9] == ref.fingerprint(parent[45:]) and child[9:13] == index.to_bytes(4, "big")
    # A path of two steps, and the extended public key of a master key: depth 0, no parent, child number 0.
    start, end = xpub_bytes(v1_0h_1_2h), xpub_bytes(v1_0h_1_2h_2_1000000000)
    assert ref.derive(start[45:], start[13:45], [2, 1000000000])[0] == end[45:]
    master = xpub_bytes(v2_m)
    assert ref.serialize_xpub(master[45:], master[13:45], ref.XPUB) == master


def test_bip341_vectors():
    """The Taproot tweak, the Merkle root of a script tree and the signature hash against BIP 341's wallet test vectors."""
    with open(BIP341) as f:
        vectors = json.load(f)

    def tap_tree(node, depth=0):
        """A scriptTree of the vectors as the value of PSBT_OUT_TAP_TREE."""
        if isinstance(node, list):
            return b"".join(tap_tree(child, depth + 1) for child in node)
        script = bytes.fromhex(node["script"])
        return bytes([depth, node["leafVersion"]]) + ref.compact_size(len(script)) + script

    parities = set()
    for v in vectors["scriptPubKey"]:
        tree = v["given"]["scriptTree"]
        root = ref.tap_tree_root(tap_tree(tree)) if tree else b""
        assert root.hex() == (v["intermediary"]["merkleRoot"] or "")
        output_key, tweak = ref.tap_tweak(bytes.fromhex(v["given"]["internalPubkey"]), root)
        assert (tweak.hex(), output_key.hex()) == (v["intermediary"]["tweak"], v["intermediary"]["tweakedPubkey"])
        # The key in the keydata of a nonce: the internal key with the tweak applied, as a compressed key. The parity of
        # the output key is the low bit of the first byte of every control block of the vector.
        for first_byte in (2, 3):
            tweaked = ref.tweaked_key(bytes([first_byte]) + bytes.fromhex(v["given"]["internalPubkey"]), [tweak], [True])
            assert tweaked[1:] == output_key
            parities.update(int(block[:2], 16) & 1 for block in v["expected"].get("scriptPathControlBlocks", []))
            assert all(tweaked[0] == 2 + (int(block[:2], 16) & 1) for block in v["expected"].get("scriptPathControlBlocks", []))
    assert parities == {0, 1}
    assert sum(1 for v in vectors["scriptPubKey"] if v["given"]["scriptTree"]) == 6
    # The signature hash of the seven Taproot inputs of the key path spending vector, one for each sighash type.
    (v,) = vectors["keyPathSpending"]
    tx = ref.parse_unsigned_tx(bytes.fromhex(v["given"]["rawUnsignedTx"]))
    spent = [ref.TxOut(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in v["given"]["utxosSpent"]]
    for s in v["inputSpending"]:
        sighash = ref.taproot_sighash(tx, s["given"]["txinIndex"], spent, s["given"]["hashType"])
        assert sighash.hex() == s["intermediary"]["sigHash"]
    assert sorted(s["given"]["hashType"] for s in v["inputSpending"]) == sorted(ref.TAPROOT_HASH_TYPES)
    raises(lambda: ref.tap_tree_root(bytes.fromhex("01c00151")), "not a complete tree")


def test_vectors_are_current():
    """vectors.json is what gen_vectors.py writes."""
    import gen_vectors
    assert VECTORS.read_text() == gen_vectors.dumps(gen_vectors.generate())


def test_vectors_fields():
    """The PSBTs of the vectors that parse, and the ones that are invalid, each for its reason."""
    with open(VECTORS) as f:
        fields = json.load(f)["fields"]
    assert (len(fields["valid"]), len(fields["invalid"])) == (7, 26)
    for case in fields["valid"]:
        assert b64(from_b64(case["psbt"])) == case["psbt"], case["comment"]
    for case in fields["invalid"]:
        raises(lambda: from_b64(case["psbt"]), case["reason"])


def test_vectors_sessions():
    """Every step of the signing sessions of the vectors, repeated from the data in the file."""
    with open(VECTORS) as f:
        sessions = json.load(f)["sessions"]
    assert len(sessions) == 11
    for s in sessions:
        g, updated = Group(s["group"]), from_b64(s["psbts"]["updated"])
        n_inputs, ids = len(updated.inputs), s["identifiers"]
        keys = [None if i is None else bytes.fromhex(i["tweaked_thresh_pk"]) for i in s["inputs"]]
        ours = [index for index in range(n_inputs) if keys[index] is not None]
        for index, expected in enumerate(s["inputs"]):
            found = ref.session_tweaks(updated.inputs[index], g.thresh_pk, CHAIN_CODE)
            if expected is None:
                assert found is None, "an input that the group does not sign"
                continue
            tweaks, modes = found
            assert [{"tweak": tweak.hex(), "is_xonly": mode} for tweak, mode in zip(tweaks, modes)] == expected["tweaks"]
            assert ref.tweaked_key(g.thresh_pk, tweaks, modes) == keys[index] and ref.message(updated, index).hex() == expected["message"]
            assert keys[index][1:] == updated.inputs[index][bytes([ref.PSBT_IN_WITNESS_UTXO])][-32:]
        derives = any(k[0] == ref.PSBT_GLOBAL_XPUB for k in updated.g)
        # Round one. The fixed bytes of the file in NonceGen give the nonces of the file.
        signers, copies = {i: g.signer(i, derives=derives) for i in range(g.n)}, []
        for step in s["round_one"]:
            signer, mine = signers[step["identifier"]], from_b64(s["psbts"][step["from"]])
            nonces = {n["index"]: n for n in step["nonces"]}
            for index in range(n_inputs):
                added = signer.add_nonce(mine, index, bytes.fromhex(nonces[index]["rand"]) if index in nonces else None)
                assert added == (index in nonces), s["comment"]
                if added:
                    pubnonce = mine.inputs[index][ref.pub_nonce_key(signer.identifier, keys[index])]
                    assert (bytes(signer.secnonces[pubnonce]).hex(), pubnonce.hex()) == (nonces[index]["secnonce"], nonces[index]["pubnonce"])
            assert b64(mine) == step["psbt"]
            copies.append(mine)
        assert b64(both_orders(copies)) == s["psbts"]["nonces"]
        # The selection, before or after round one.
        before = "updated" if s["round_one"][0]["from"] == "selected" else "nonces"
        selected = from_b64(s["psbts"][before])
        for index in ours:
            ref.updater_select_signers(selected, index, g.thresh_pk, ids, g.t)
        assert b64(selected) == s["psbts"]["selected"]
        # Round two, by signers that hold nothing but the secret nonces of the file.
        signers, copies = {i: g.signer(i, derives=derives) for i in range(g.n)}, []
        for step in s["round_one"]:
            for n in step["nonces"]:
                signers[step["identifier"]].secnonces[bytes.fromhex(n["pubnonce"])] = bytearray.fromhex(n["secnonce"])
        for step in s["round_two"]:
            signer, mine = signers[step["identifier"]], from_b64(s["psbts"][step["from"]])
            signed = [index for index in range(n_inputs) if signer.sign(mine, index)]
            assert signed == [p["index"] for p in step["partial_sigs"]] and (bool(signed) == (signer.identifier in ids))
            assert all(mine.inputs[p["index"]][ref.partial_sig_key(signer.identifier, keys[p["index"]])].hex() == p["partial_sig"]
                       for p in step["partial_sigs"])
            assert b64(mine) == step["psbt"]
            copies.append(mine)
            # Given the same PSBT a second time, the signer adds nothing: its secret nonce is used.
            again = from_b64(s["psbts"][step["from"]])
            assert not any(signer.sign(again, index) for index in range(n_inputs)) and b64(again) == s["psbts"][step["from"]]
        combined = both_orders(copies)
        assert b64(combined) == s["psbts"]["partial_sigs"]
        # The finalizer holds nothing. The signature is also checked as BIP 340 alone, from the values of the file.
        for index in ours:
            (thresh_pk,) = ref.selected_threshold_keys(combined.inputs[index])
            assert ref.finalizer_add_signature(combined, index, thresh_pk)
            sig = combined.inputs[index][bytes([ref.PSBT_IN_TAP_KEY_SIG])]
            assert schnorr_verify(bytes.fromhex(s["inputs"][index]["message"]), keys[index][1:], sig[:64])
        for index in range(n_inputs):
            # The signature of every input, the one of another wallet included, for the output that the input spends.
            sig = combined.inputs[index][bytes([ref.PSBT_IN_TAP_KEY_SIG])]
            assert sig.hex() == s["signatures"][index]
            assert schnorr_verify(ref.message(combined, index), ref.taproot_output_key(combined.inputs[index]), sig[:64])
        assert b64(combined) == s["psbts"]["signed"]
        for index in range(n_inputs):
            ref.finalize_input(combined, index)
        assert b64(combined) == s["psbts"]["finalized"] and ref.extract_tx(combined).hex() == s["transaction"]


def test_vectors_roles():
    """The cases of the vectors for one role: another selection, a signer that adds nothing or fails, a combiner, a finalizer."""
    with open(VECTORS) as f:
        vectors = json.load(f)
    assert [len(vectors[k]) for k in ("other_signers", "signer", "combiner", "finalizer")] == [1, 26, 10, 8]
    for case in vectors["other_signers"]:
        g = Group(case["group"])
        new = ref.updater_select_other_signers(from_b64(case["earlier"]), 0, g.thresh_pk, case["identifiers"], g.t)
        assert b64(new) == case["new"]
        # The session goes on from the new PSBT, with the secret nonces that the participants still hold.
        signers = {i: g.signer(i, derives=False) for i in range(g.n)}
        for n in case["secnonces"]:
            signers[n["identifier"]].secnonces[bytes.fromhex(n["pubnonce"])] = bytearray.fromhex(n["secnonce"])
        copies = []
        for step in case["round_one"]:
            signer, mine = signers[step["identifier"]], from_b64(case[step["from"]])
            added = signer.add_nonce(mine, 0, bytes.fromhex(step["nonces"][0]["rand"]) if step["nonces"] else None)
            assert added == bool(step["nonces"]) and b64(mine) == step["psbt"], case["comment"]
            assert [n["index"] for n in step["nonces"]] == [0] * added
            if added:
                pubnonce = bytes.fromhex(step["nonces"][0]["pubnonce"])
                assert bytes(signer.secnonces[pubnonce]).hex() == step["nonces"][0]["secnonce"]
            copies.append(mine)
        assert b64(both_orders(copies)) == case["psbts"]["nonces"]
        copies = []
        for step in case["round_two"]:
            signer, mine = signers[step["identifier"]], from_b64(case["psbts"][step["from"]])
            assert signer.sign(mine, 0) == bool(step["partial_sigs"]) == (signer.identifier in case["identifiers"]) and b64(mine) == step["psbt"]
            mine_sigs = [v.hex() for k, v in mine.inputs[0].items()
                         if k[0] == ref.PSBT_IN_FROST_PARTIAL_SIG and int.from_bytes(k[1:5], "big") == signer.identifier]
            assert [(p["index"], p["partial_sig"]) for p in step["partial_sigs"]] == [(0, sig) for sig in mine_sigs]
            assert not signer.sign(from_b64(case["psbts"][step["from"]]), 0), "a secret nonce signs once"
            copies.append(mine)
        combined = both_orders(copies)
        assert b64(combined) == case["psbts"]["partial_sigs"]
        (thresh_pk,) = ref.selected_threshold_keys(combined.inputs[0])
        assert ref.finalizer_add_signature(combined, 0, thresh_pk)
        assert combined.inputs[0][bytes([ref.PSBT_IN_TAP_KEY_SIG])].hex() == case["signatures"][0] and b64(combined) == case["psbts"]["signed"]
        ref.finalize_input(combined, 0)
        assert b64(combined) == case["psbts"]["finalized"] and ref.extract_tx(combined).hex() == case["transaction"]
    for case in vectors["signer"]:
        g, i = Group(case["group"]), case["identifier"]
        signer = Signer(i, g.secshares[i], g.thresh_pk, g.t, g.n, bytes.fromhex(case["chain_code"]) if case["chain_code"] else None, g.pubshares)
        for n in case["secnonces"]:
            signer.secnonces[bytes.fromhex(n["pubnonce"])] = bytearray.fromhex(n["secnonce"])
        psbt = from_b64(case["psbt"])
        try:
            signer.process(psbt)
            failed = False
        except ValueError as e:
            assert "PSBT_GLOBAL_XPUB" in str(e), case["comment"]
            failed = True
        except InvalidContributionError:
            failed = True  # NonceAgg of BIP 445 refused a public nonce
        assert failed == (case["expected"] == "fails") and case["expected"] in ("fails", "unchanged"), case["comment"]
        assert b64(psbt) == case["psbt"] and len(signer.secnonces) == len(case["secnonces"]), case["comment"]
    for case in vectors["combiner"]:
        psbts = [from_b64(text) for text in case["psbts"]]
        if case.get("fails"):
            for order in (psbts, psbts[::-1]):
                raises(lambda: ref.combine(order), "same key and different values")
        else:
            assert b64(ref.combine(psbts)) == b64(ref.combine(psbts[::-1])) == case["result"]
    for case in vectors["finalizer"]:
        psbt = from_b64(case["psbt"])
        # With the keys that the PSBT names, and with the key of the group, which a finalizer may hold.
        for thresh_pk in ref.selected_threshold_keys(psbt.inputs[0]) + [Group(case["group"]).thresh_pk]:
            try:
                assert not ref.finalizer_add_signature(psbt, 0, thresh_pk), case["comment"]
            except (ValueError, InvalidContributionError):
                pass
        assert bytes([ref.PSBT_IN_TAP_KEY_SIG]) not in psbt.inputs[0] and b64(psbt) == case["psbt"]


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
        print("ok  ", test.__name__, "-", test.__doc__.strip().splitlines()[0] if test.__doc__ else "")
    print(f"{len(tests)} tests passed")
    sys.exit(0)
