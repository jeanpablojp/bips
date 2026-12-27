#!/usr/bin/env python3
"""Builds psbts.json, the PSBTs used to see what PSBT parsers and wallets do with P2MR data.

usage: python3 make_psbts.py           writes psbts.json beside this file
       python3 make_psbts.py --check   fails if psbts.json is not what it would write

psbts.json is a JSON array with the name of each PSBT, a description of what it
carries and the PSBT in base64.

Most of the PSBTs come from the valid spends in the spend vectors of BIP 360
(../bip-0360/ref-impl/common/tests/data/p2mr_spending.json). Each of the three
groups in that file is one transaction, and each of its inputs spends a P2MR
output through one leaf. An input map gets the output it spends, the leaf with
its BIP 360 control block and, where the leaf is <key> OP_CHECKSIG, the
signature of the vector. For every vector the script checks the control block
and the leaf hash against the vector file and the Merkle root against the
output it spends, then parses the serialized fields back and rebuilds the
witness from them. PSBT has no field for the annex, so the annex of the one
vector that has it comes from the vector file.

The other PSBTs have a made-up key, placeholder signatures and placeholder
derivation paths, which is enough for a parser and for the checks of a wallet
that does not own the input. The signatures of the v2 PSBTs are those of the
vectors, which were made for another transaction.
"""
import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILE = HERE / "psbts.json"
VECTORS = HERE.parent / "bip-0360" / "ref-impl" / "common" / "tests" / "data" / "p2mr_spending.json"

PSBT_GLOBAL_UNSIGNED_TX = 0x00
PSBT_IN_WITNESS_UTXO = 0x01
PSBT_IN_SIGHASH_TYPE = 0x03
PSBT_IN_TAP_SCRIPT_SIG = 0x14
PSBT_IN_TAP_LEAF_SCRIPT = 0x15
PSBT_IN_TAP_BIP32_DERIVATION = 0x16
PSBT_OUT_TAP_TREE = 0x06
PSBT_OUT_TAP_BIP32_DERIVATION = 0x07
PSBT_GLOBAL_TX_VERSION = 0x02
PSBT_GLOBAL_INPUT_COUNT = 0x04
PSBT_GLOBAL_OUTPUT_COUNT = 0x05
PSBT_GLOBAL_VERSION = 0xFB
PSBT_IN_PREVIOUS_TXID = 0x0E
PSBT_IN_OUTPUT_INDEX = 0x0F
PSBT_OUT_AMOUNT = 0x03
PSBT_OUT_SCRIPT = 0x04
# Not in the type registry of BIP 174. They stand in for PSBT_IN_P2MR_LEAF_SCRIPT and
# PSBT_IN_P2MR_SCRIPT_SIG, which have no numbers yet.
UNKNOWN_LEAF_TYPE = 0x40
UNKNOWN_SIG_TYPE = 0x41
TAP_TYPES = (PSBT_IN_TAP_LEAF_SCRIPT, PSBT_IN_TAP_SCRIPT_SIG)
UNKNOWN_TYPES = (UNKNOWN_LEAF_TYPE, UNKNOWN_SIG_TYPE)

# The regtest key of the wallet input of the cosign PSBTs, as a descriptor to import, and the output it gives.
WALLET_KEY = "wpkh(cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v)#pdry7alk"
WALLET_SCRIPT_PUBKEY = bytes.fromhex("001406afd46bcdfd22ef94ac122aa11f241244a37ecc")

FIELD_SIZE = 2**256 - 2**32 - 977
KEY_SIZES = (32, 48, 49, 66, 67)


def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def read_compact_size(data, pos):
    n = data[pos]
    if n < 0xFD:
        return n, pos + 1
    if n == 0xFD:
        return struct.unpack_from("<H", data, pos + 1)[0], pos + 3
    return struct.unpack_from("<I", data, pos + 1)[0], pos + 5


def pair(keytype, keydata, value):
    key = bytes([keytype]) + keydata
    return compact_size(len(key)) + key + compact_size(len(value)) + value


def read_pairs(fields):
    """The keytype, keydata and value of each pair in the serialized fields of a map."""
    pairs, pos = [], 0
    while pos < len(fields):
        key_len, pos = read_compact_size(fields, pos)
        key = fields[pos:pos + key_len]
        value_len, pos = read_compact_size(fields, pos + key_len)
        pairs.append((key[0], key[1:], fields[pos:pos + value_len]))
        pos += value_len
    return pairs


def tagged_hash(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def tapleaf_hash(version, script):
    return tagged_hash("TapLeaf", bytes([version]) + compact_size(len(script)) + script)


def tapbranch_hash(a, b):
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


def is_x_coordinate(data):
    """Whether 32 bytes are the X coordinate of a point of secp256k1."""
    x = int.from_bytes(data, "big")
    return x < FIELD_SIZE and pow((pow(x, 3, FIELD_SIZE) + 7) % FIELD_SIZE, (FIELD_SIZE - 1) // 2, FIELD_SIZE) == 1


def output_count(tx):
    """The number of outputs of an unsigned transaction in the serialization without witnesses."""
    n_in, pos = read_compact_size(tx, 4)
    for _ in range(n_in):
        script_len, pos = read_compact_size(tx, pos + 36)
        pos += script_len + 4
    return read_compact_size(tx, pos)[0]


def psbt_v0(tx, inputs, outputs):
    data = b"psbt\xff" + pair(PSBT_GLOBAL_UNSIGNED_TX, b"", tx) + b"\x00"
    for fields in inputs + outputs:
        data += fields + b"\x00"
    return base64.b64encode(data).decode()


def psbt_v2(inputs, outputs):
    data = pair(PSBT_GLOBAL_TX_VERSION, b"", struct.pack("<i", 2)) + pair(PSBT_GLOBAL_INPUT_COUNT, b"", compact_size(len(inputs)))
    data += pair(PSBT_GLOBAL_OUTPUT_COUNT, b"", compact_size(len(outputs))) + pair(PSBT_GLOBAL_VERSION, b"", struct.pack("<I", 2))
    data = b"psbt\xff" + data + b"\x00"
    for fields in inputs + outputs:
        data += fields + b"\x00"
    return base64.b64encode(data).decode()


def witness_utxo(amount, script_pubkey):
    return pair(PSBT_IN_WITNESS_UTXO, b"", struct.pack("<q", amount) + compact_size(len(script_pubkey)) + script_pubkey)


def read_group(group):
    """The transaction of a group of the vectors and, for each input, what its PSBT input map can hold."""
    tx = bytes.fromhex(group["given"]["rawUnsignedTx"])
    spent = group["given"]["utxosSpent"]
    inputs = [None] * len(spent)
    for entry in group["inputSpending"]:
        index = entry["given"]["txinIndex"]
        witness = [bytes.fromhex(item) for item in entry["expected"]["witness"]]
        annex = [witness.pop()] if entry["given"]["annex"] is not None else []  # PSBT has no field for the annex
        *stack, script, control = witness
        version = control[0] & 0xFE
        depth, rest = divmod(len(control) - 1, 32)
        assert rest == 0 and control[0] & 1 == 1 and control.hex() == entry["intermediary"]["controlBlock"]
        leaf_hash = tapleaf_hash(version, script)
        assert leaf_hash.hex() == entry["intermediary"]["leafHash"]
        root = leaf_hash
        for j in range(depth):
            root = tapbranch_hash(root, control[1 + 32 * j:33 + 32 * j])
        script_pubkey = bytes.fromhex(spent[index]["scriptPubKey"])
        assert script_pubkey == b"\x52\x20" + root
        signature = None
        if stack:
            # The signed leaves of the vectors are <32 byte key> OP_CHECKSIG.
            assert len(stack) == 1 and len(script) == 34 and script[0] == 0x20 and script[33] == 0xAC
            signature = (script[1:33] + leaf_hash, stack[0])
        inputs[index] = {
            "utxo": witness_utxo(spent[index]["amountSats"], script_pubkey),
            "signature": signature,
            "control": control,
            "leaf": script + bytes([version]),
            "depth": depth,
            "first_hash": control[1:33],
        }
        # Rebuild the witness from the serialized fields: the signature, then the script and the control block.
        for leaf_type, sig_type in (TAP_TYPES, UNKNOWN_TYPES):
            rebuilt = []
            for keytype, keydata, value in read_pairs(leaf_fields(inputs[index], leaf_type, sig_type)):
                rebuilt += [value] if keytype == sig_type else [value[:-1], keydata]
            assert rebuilt + annex == [bytes.fromhex(item) for item in entry["expected"]["witness"]]
    return tx, inputs


def leaf_fields(entry, leaf_type, sig_type):
    """The signature of an input, if its leaf has one, and its leaf, in the given field types."""
    signature = pair(sig_type, *entry["signature"]) if entry["signature"] else b""
    return signature + pair(leaf_type, entry["control"], entry["leaf"])


def group_psbt(tx, inputs, leaf_type, sig_type, with_leaf):
    """A PSBT for the transaction of a group, with the signature and the leaf of the inputs in with_leaf."""
    maps = []
    for index, entry in enumerate(inputs):
        fields = entry["utxo"]
        if index in with_leaf:
            fields += leaf_fields(entry, leaf_type, sig_type)
        maps.append(fields)
    return psbt_v0(tx, maps, [b""] * output_count(tx))


def vector_psbts():
    """The name, the description and the PSBT of each PSBT made from the vectors."""
    psbts = []
    groups = json.loads(VECTORS.read_text())["scriptPathSpending"]
    for g, group in enumerate(groups):
        tx, inputs = read_group(group)
        everything = set(range(len(inputs)))
        psbts.append((
            f"g{g}_tap_leaf_script",
            f"Group {g} of the BIP 360 spend vectors. The leaf of every input is in PSBT_IN_TAP_LEAF_SCRIPT "
            "and the signature of every signed leaf is in PSBT_IN_TAP_SCRIPT_SIG.",
            group_psbt(tx, inputs, *TAP_TYPES, everything),
        ))
        psbts.append((
            f"g{g}_unknown_leaf",
            f"Group {g}. The leaf of every input is in type 0x40 and the signature of every signed leaf is in PSBT_IN_TAP_SCRIPT_SIG.",
            group_psbt(tx, inputs, UNKNOWN_LEAF_TYPE, PSBT_IN_TAP_SCRIPT_SIG, everything),
        ))
        psbts.append((
            f"g{g}_unknown_leaf_sig",
            f"Group {g}. The leaf of every input is in type 0x40 and the signature of every signed leaf is in type 0x41.",
            group_psbt(tx, inputs, *UNKNOWN_TYPES, everything),
        ))
        for index, entry in enumerate(inputs):
            description = f"Group {g}, with the leaf of input {index} only, in PSBT_IN_TAP_LEAF_SCRIPT"
            if entry["signature"]:
                description += ", and its signature in PSBT_IN_TAP_SCRIPT_SIG"
            description += f". The leaf is at depth {entry['depth']} and "
            if entry["depth"] == 0:
                description += "its control block is one byte."
            else:
                description += "the first hash of its path is " + ("" if is_x_coordinate(entry["first_hash"]) else "not ") + "an X coordinate."
            psbts.append((f"g{g}_input{index}", description, group_psbt(tx, inputs, *TAP_TYPES, {index})))
        depth_zero = {index for index, entry in enumerate(inputs) if entry["depth"] == 0}
        if depth_zero:
            psbts.append((
                f"g{g}_without_depth0",
                f"Group {g} as in g{g}_tap_leaf_script, without the leaf and the signature of the input whose leaf is at depth zero.",
                group_psbt(tx, inputs, *TAP_TYPES, everything - depth_zero),
            ))
    return psbts


def made_up_leaf():
    """A leaf <key> OP_CHECKSIG, its hash, the P2MR output of the tree with that leaf alone, a derivation and the tree."""
    xonly = bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    script = b"\x20" + xonly + b"\xac"
    leaf_hash = tapleaf_hash(0xC0, script)
    # One leaf hash, a fingerprint and the path m/0'/0/0.
    derivation = compact_size(1) + leaf_hash + bytes.fromhex("aabbccdd") + struct.pack("<III", 0x80000000, 0, 0)
    tree = pair(PSBT_OUT_TAP_TREE, b"", bytes([0, 0xC0]) + compact_size(len(script)) + script)
    return xonly, script, leaf_hash, b"\x52\x20" + leaf_hash, derivation, tree


def key_size_psbts():
    """PSBTs with a key of each size in the signature and derivation fields of BIP 371, on a P2MR input and output."""
    xonly, script, leaf_hash, script_pubkey, derivation, tree = made_up_leaf()
    tx = unsigned_tx([bytes([0x11]) * 32], [(90000, script_pubkey)])
    utxo = witness_utxo(100000, script_pubkey)
    signature = bytes([0x01]) * 64
    psbts = []
    for size in KEY_SIZES:
        key = xonly if size == 32 else bytes([size]) * size
        what = "an X-only key" if size == 32 else f"a made-up key of {size} bytes"
        psbts.append((
            f"key{size}_script_sig",
            f"A P2MR input with {what} in PSBT_IN_TAP_SCRIPT_SIG.",
            psbt_v0(tx, [utxo + pair(PSBT_IN_TAP_SCRIPT_SIG, key + leaf_hash, signature)], [b""]),
        ))
        psbts.append((
            f"key{size}_in_derivation",
            f"A P2MR input with {what} in PSBT_IN_TAP_BIP32_DERIVATION.",
            psbt_v0(tx, [utxo + pair(PSBT_IN_TAP_BIP32_DERIVATION, key, derivation)], [b""]),
        ))
        psbts.append((
            f"key{size}_out_derivation",
            f"A P2MR output with PSBT_OUT_TAP_TREE and {what} in PSBT_OUT_TAP_BIP32_DERIVATION.",
            psbt_v0(tx, [utxo], [tree + pair(PSBT_OUT_TAP_BIP32_DERIVATION, key, derivation)]),
        ))
    return psbts


def unsigned_tx(txids, outputs):
    tx = struct.pack("<i", 2) + compact_size(len(txids))
    for txid in txids:
        tx += txid + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    tx += compact_size(len(outputs))
    for amount, script_pubkey in outputs:
        tx += struct.pack("<q", amount) + compact_size(len(script_pubkey)) + script_pubkey
    return tx + struct.pack("<I", 0)


def cosign_psbts():
    """PSBTs of a transaction with a P2WPKH input of WALLET_KEY and a P2MR input of someone else."""
    xonly, script, leaf_hash, script_pubkey, derivation, tree = made_up_leaf()
    txids = [bytes([0x55]) * 32, bytes([0x44]) * 32]
    wallet = witness_utxo(100000, WALLET_SCRIPT_PUBKEY)
    utxo = witness_utxo(100000, script_pubkey)
    leaf = pair(UNKNOWN_LEAF_TYPE, b"\xc1", script + b"\xc0")
    signature = bytes([0x01]) * 64
    one_output = unsigned_tx(txids, [(198000, WALLET_SCRIPT_PUBKEY)])
    two_outputs = unsigned_tx(txids, [(148000, WALLET_SCRIPT_PUBKEY), (50000, script_pubkey)])
    return [
        (
            "cosign_tap_script_sig",
            "A transaction with two inputs. Input 0 spends a P2WPKH output of the wallet key in README.md. Input 1 spends a P2MR "
            "output of someone else, with its leaf in type 0x40 and a 64-byte signature in PSBT_IN_TAP_SCRIPT_SIG.",
            psbt_v0(one_output, [wallet, utxo + pair(PSBT_IN_TAP_SCRIPT_SIG, xonly + leaf_hash, signature) + leaf], [b""]),
        ),
        (
            "cosign_unknown_leaf_sig",
            "As cosign_tap_script_sig, with the signature in type 0x41.",
            psbt_v0(one_output, [wallet, utxo + pair(UNKNOWN_SIG_TYPE, xonly + leaf_hash, signature) + leaf], [b""]),
        ),
        (
            "cosign_tap_leaf_script",
            "As cosign_tap_script_sig, where input 1 has no signature and has its leaf, at depth zero, in PSBT_IN_TAP_LEAF_SCRIPT.",
            psbt_v0(one_output, [wallet, utxo + pair(PSBT_IN_TAP_LEAF_SCRIPT, b"\xc1", script + b"\xc0")], [b""]),
        ),
        (
            "cosign_reused_fields",
            "As cosign_tap_script_sig, where input 1 has no signature and has PSBT_IN_TAP_BIP32_DERIVATION, and a second output, "
            "which is P2MR, has PSBT_OUT_TAP_TREE and PSBT_OUT_TAP_BIP32_DERIVATION.",
            psbt_v0(two_outputs, [wallet, utxo + pair(PSBT_IN_TAP_BIP32_DERIVATION, xonly, derivation) + leaf],
                    [b"", tree + pair(PSBT_OUT_TAP_BIP32_DERIVATION, xonly, derivation)]),
        ),
    ]


def sighash_type_psbts():
    """PSBTs with one P2MR input that has PSBT_IN_SIGHASH_TYPE, its leaf in the unknown type and no field of BIP 371."""
    xonly, script, leaf_hash, script_pubkey, derivation, tree = made_up_leaf()
    tx = unsigned_tx([bytes([0x22]) * 32], [(90000, script_pubkey)])
    leaf = pair(UNKNOWN_LEAF_TYPE, b"\xc1", script + b"\xc0")
    signature = bytes([0x01]) * 64

    def psbt(sighash_type, signature):
        fields = witness_utxo(100000, script_pubkey) + pair(PSBT_IN_SIGHASH_TYPE, b"", struct.pack("<I", sighash_type))
        if signature:
            fields += pair(UNKNOWN_SIG_TYPE, xonly + leaf_hash, signature)
        return psbt_v0(tx, [fields + leaf], [b""])

    return [
        ("sighash0_no_sig", "A P2MR input with PSBT_IN_SIGHASH_TYPE set to 0, its leaf in type 0x40 and no signature.", psbt(0, b"")),
        ("sighash0_unknown_sig", "As sighash0_no_sig, with a 64-byte signature in type 0x41.", psbt(0, signature)),
        (
            "sighash1_unknown_sig",
            "As sighash0_no_sig, with PSBT_IN_SIGHASH_TYPE set to 1 and a 65-byte signature that ends in 0x01 in type 0x41.",
            psbt(1, signature + b"\x01"),
        ),
    ]


def v2_psbts():
    """PSBTv2 with a leaf of the vectors in the fields of BIP 371 and in the unknown types, and with the reused fields."""
    xonly, script, leaf_hash, script_pubkey, derivation, tree = made_up_leaf()
    entries = [entry for group in json.loads(VECTORS.read_text())["scriptPathSpending"] for entry in read_group(group)[1]]
    depth_zero = next(entry for entry in entries if entry["depth"] == 0 and entry["signature"])
    depth_one = next(entry for entry in entries if entry["depth"] == 1 and entry["signature"] and not is_x_coordinate(entry["first_hash"]))
    outpoint = pair(PSBT_IN_PREVIOUS_TXID, b"", bytes([0x31]) * 32) + pair(PSBT_IN_OUTPUT_INDEX, b"", struct.pack("<I", 0))
    output = pair(PSBT_OUT_AMOUNT, b"", struct.pack("<q", 90000)) + pair(PSBT_OUT_SCRIPT, b"", script_pubkey)
    psbts = []
    for name, entry, where in (("m0", depth_zero, "at depth zero"), ("m1", depth_one, "at depth 1 whose first path hash is not an X coordinate")):
        psbts.append((
            f"v2_{name}_tap_fields",
            f"PSBTv2. A signed leaf of the vectors {where}, in PSBT_IN_TAP_LEAF_SCRIPT and PSBT_IN_TAP_SCRIPT_SIG.",
            psbt_v2([outpoint + entry["utxo"] + leaf_fields(entry, *TAP_TYPES)], [output]),
        ))
        psbts.append((
            f"v2_{name}_unknown_types",
            f"PSBTv2. The leaf of v2_{name}_tap_fields in type 0x40 and its signature in type 0x41.",
            psbt_v2([outpoint + entry["utxo"] + leaf_fields(entry, *UNKNOWN_TYPES)], [output]),
        ))
    reused = outpoint + witness_utxo(100000, script_pubkey) + pair(PSBT_IN_TAP_BIP32_DERIVATION, xonly, derivation)
    psbts.append((
        "v2_reused_fields",
        "PSBTv2. A P2MR input with PSBT_IN_TAP_BIP32_DERIVATION and a P2MR output with PSBT_OUT_TAP_TREE and PSBT_OUT_TAP_BIP32_DERIVATION.",
        psbt_v2([reused], [output + tree + pair(PSBT_OUT_TAP_BIP32_DERIVATION, xonly, derivation)]),
    ))
    return psbts


def generate():
    psbts = vector_psbts() + key_size_psbts() + cosign_psbts() + sighash_type_psbts() + v2_psbts()
    return json.dumps([{"name": name, "description": description, "psbt": psbt} for name, description, psbt in psbts], indent=2) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit(__doc__)
    text = generate()
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if FILE.read_text() == text else "psbts.json is not what make_psbts.py writes")
    FILE.write_text(text)
    print(f"wrote {FILE.name}: {len(json.loads(text))} PSBTs")
