#!/usr/bin/env python3
"""Builds psbts.json, the PSBTs used to see what PSBT parsers, wallets and signers do with P2MR data.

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

The owner PSBTs are for a signer that holds the key of SIGNER_KEY. Input 0
spends the output of index 0 of that descriptor and the leaf of input 1 has
its key of index 1. They have no signature.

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
PSBT_IN_TAP_SCRIPT_SIG = 0x14
PSBT_IN_TAP_LEAF_SCRIPT = 0x15
PSBT_IN_TAP_BIP32_DERIVATION = 0x16
PSBT_IN_TAP_INTERNAL_KEY = 0x17
PSBT_IN_TAP_MERKLE_ROOT = 0x18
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
# The five fields of the BIP, with the numbers that it proposes. They are not in the type registry of BIP 174 yet.
PSBT_IN_P2MR_LEAF_SCRIPT = 0x27
PSBT_IN_P2MR_SCRIPT_SIG = 0x28
PSBT_IN_P2MR_BIP32_DERIVATION = 0x29
PSBT_OUT_P2MR_TREE = 0x0B
PSBT_OUT_P2MR_BIP32_DERIVATION = 0x0C
TAP_TYPES = (PSBT_IN_TAP_LEAF_SCRIPT, PSBT_IN_TAP_SCRIPT_SIG)
P2MR_TYPES = (PSBT_IN_P2MR_LEAF_SCRIPT, PSBT_IN_P2MR_SCRIPT_SIG)

# The regtest key of the wallet input of the cosign PSBTs, as a descriptor to import, and the output it gives.
WALLET_KEY = "wpkh(cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v)#pdry7alk"
WALLET_SCRIPT_PUBKEY = bytes.fromhex("001406afd46bcdfd22ef94ac122aa11f241244a37ecc")

# The regtest key of the signer of the owner PSBTs, as a descriptor to import, the fingerprint of its master key with
# the path of the descriptor, and its X-only public keys of index 0 and 1.
SIGNER_KEY = "tr(tprv8ZgxMBicQKsPe5YMU9gHen4Ez3ApihUfykaqUorj9t6FDqy3nP6eoXiAo2ssvpAjoLroQxHqr3R5nE3a5dU3DHTjTgJDd7zrbniJr6nrCzd/86h/1h/0h/0/*)#vak0p2pv"
SIGNER_ORIGIN = bytes.fromhex("73c5da0a") + struct.pack("<IIII", 0x80000056, 0x80000001, 0x80000000, 0)
SIGNER_KEYS = (
    bytes.fromhex("55355ca83c973f1d97ce0e3843c85d78905af16b4dc531bc488e57212d230116"),
    bytes.fromhex("3058679f6d60b87ef921d98a2a9a1f1e0779dae27bedbd1cdb2f147a07835ac9"),
)

FIELD_SIZE = 2**256 - 2**32 - 977
GENERATOR = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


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


def point_add(a, b):
    """The sum of two points of secp256k1, where None is the point at infinity."""
    if a is None or b is None:
        return a or b
    if a[0] == b[0] and a[1] != b[1]:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], FIELD_SIZE - 2, FIELD_SIZE)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], FIELD_SIZE - 2, FIELD_SIZE)
    x = (slope * slope - a[0] - b[0]) % FIELD_SIZE
    return x, (slope * (a[0] - x) - a[1]) % FIELD_SIZE


def point_mul(point, n):
    result = None
    while n:
        if n & 1:
            result = point_add(result, point)
        point, n = point_add(point, point), n >> 1
    return result


def taproot_output(internal_key, merkle_root):
    """The scriptPubKey of the Taproot output of an internal key and a Merkle root, and the parity of its output key."""
    x = int.from_bytes(internal_key, "big")
    y = pow((pow(x, 3, FIELD_SIZE) + 7) % FIELD_SIZE, (FIELD_SIZE + 1) // 4, FIELD_SIZE)
    tweak = int.from_bytes(tagged_hash("TapTweak", internal_key + merkle_root), "big")
    x, y = point_add((x, y if y % 2 == 0 else FIELD_SIZE - y), point_mul(GENERATOR, tweak))
    return b"\x51\x20" + x.to_bytes(32, "big"), y & 1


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
        for leaf_type, sig_type in (TAP_TYPES, P2MR_TYPES):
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
        if len(inputs) > 1:  # With one input this would be the PSBT of that input, below.
            psbts.append((
                f"g{g}_tap_leaf_script",
                f"Group {g} of the BIP 360 spend vectors. The leaf of every input is in PSBT_IN_TAP_LEAF_SCRIPT "
                "and the signature of every signed leaf is in PSBT_IN_TAP_SCRIPT_SIG.",
                group_psbt(tx, inputs, *TAP_TYPES, everything),
            ))
        if any(entry["signature"] for entry in inputs):  # Without a signed leaf this would be the next PSBT.
            psbts.append((
                f"g{g}_p2mr_leaf",
                f"Group {g}. The leaf of every input is in PSBT_IN_P2MR_LEAF_SCRIPT and the signature of every signed leaf is in PSBT_IN_TAP_SCRIPT_SIG.",
                group_psbt(tx, inputs, PSBT_IN_P2MR_LEAF_SCRIPT, PSBT_IN_TAP_SCRIPT_SIG, everything),
            ))
        psbts.append((
            f"g{g}_p2mr_leaf_sig",
            f"Group {g}. The leaf of every input is in PSBT_IN_P2MR_LEAF_SCRIPT and the signature of every signed leaf is in PSBT_IN_P2MR_SCRIPT_SIG.",
            group_psbt(tx, inputs, *P2MR_TYPES, everything),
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
    leaf = pair(PSBT_IN_P2MR_LEAF_SCRIPT, b"\xc1", script + b"\xc0")
    signature = bytes([0x01]) * 64
    one_output = unsigned_tx(txids, [(198000, WALLET_SCRIPT_PUBKEY)])
    two_outputs = unsigned_tx(txids, [(148000, WALLET_SCRIPT_PUBKEY), (50000, script_pubkey)])
    return [
        (
            "cosign_tap_script_sig",
            "A transaction with two inputs. Input 0 spends a P2WPKH output of the wallet key in README.md. Input 1 spends a P2MR "
            "output of someone else, with its leaf in PSBT_IN_P2MR_LEAF_SCRIPT and a 64-byte signature in PSBT_IN_TAP_SCRIPT_SIG.",
            psbt_v0(one_output, [wallet, utxo + pair(PSBT_IN_TAP_SCRIPT_SIG, xonly + leaf_hash, signature) + leaf], [b""]),
        ),
        (
            "cosign_p2mr_leaf_sig",
            "As cosign_tap_script_sig, with the signature in PSBT_IN_P2MR_SCRIPT_SIG.",
            psbt_v0(one_output, [wallet, utxo + pair(PSBT_IN_P2MR_SCRIPT_SIG, xonly + leaf_hash, signature) + leaf], [b""]),
        ),
        (
            "cosign_tap_leaf_script",
            "As cosign_tap_script_sig, where input 1 has no signature and has its leaf, at depth zero, in PSBT_IN_TAP_LEAF_SCRIPT.",
            psbt_v0(one_output, [wallet, utxo + pair(PSBT_IN_TAP_LEAF_SCRIPT, b"\xc1", script + b"\xc0")], [b""]),
        ),
        (
            "cosign_tap_derivation_tree",
            "As cosign_tap_script_sig, where input 1 has no signature and has PSBT_IN_TAP_BIP32_DERIVATION, and a second output, "
            "which is P2MR, has PSBT_OUT_TAP_TREE and PSBT_OUT_TAP_BIP32_DERIVATION.",
            psbt_v0(two_outputs, [wallet, utxo + pair(PSBT_IN_TAP_BIP32_DERIVATION, xonly, derivation) + leaf],
                    [b"", tree + pair(PSBT_OUT_TAP_BIP32_DERIVATION, xonly, derivation)]),
        ),
    ]


def v2_psbts():
    """PSBTv2 with a leaf of the vectors in the fields of BIP 371 and in the ones of the BIP, and with the derivation and tree fields of BIP 371."""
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
            f"v2_{name}_p2mr_fields",
            f"PSBTv2. The leaf of v2_{name}_tap_fields in PSBT_IN_P2MR_LEAF_SCRIPT and its signature in PSBT_IN_P2MR_SCRIPT_SIG.",
            psbt_v2([outpoint + entry["utxo"] + leaf_fields(entry, *P2MR_TYPES)], [output]),
        ))
    tap_input = outpoint + witness_utxo(100000, script_pubkey) + pair(PSBT_IN_TAP_BIP32_DERIVATION, xonly, derivation)
    psbts.append((
        "v2_tap_derivation_tree",
        "PSBTv2. A P2MR input with PSBT_IN_TAP_BIP32_DERIVATION and a P2MR output with PSBT_OUT_TAP_TREE and PSBT_OUT_TAP_BIP32_DERIVATION.",
        psbt_v2([tap_input], [output + tree + pair(PSBT_OUT_TAP_BIP32_DERIVATION, xonly, derivation)]),
    ))
    return psbts


def five_field_psbts():
    """PSBTs with the leaf, a signature, the derivation paths and the tree in the five fields of the BIP."""
    xonly, script, leaf_hash, script_pubkey, derivation, tree = made_up_leaf()
    signature = bytes([0x01]) * 64
    origin = derivation[33:]  # The fingerprint and the path of made_up_leaf(), without its list of one leaf hash.
    # The input fields and the output fields of the leaf of made_up_leaf(), which is alone in its tree.
    in_fields = pair(PSBT_IN_P2MR_SCRIPT_SIG, xonly + leaf_hash, signature) + pair(PSBT_IN_P2MR_LEAF_SCRIPT, b"\xc1", script + b"\xc0")
    in_fields += pair(PSBT_IN_P2MR_BIP32_DERIVATION, xonly, derivation)
    tree_value = bytes([0, 0xC0]) + compact_size(len(script)) + script
    out_fields = pair(PSBT_OUT_P2MR_TREE, b"", tree_value) + pair(PSBT_OUT_P2MR_BIP32_DERIVATION, xonly, derivation)
    psbts = [(
        "key32_five_fields",
        "A P2MR input whose leaf has an X-only key, with the leaf, a signature and a derivation path in the three input fields of the "
        "BIP. The output is P2MR, with its tree and a derivation path in the two output fields.",
        psbt_v0(unsigned_tx([bytes([0x13]) * 32], [(90000, script_pubkey)]), [witness_utxo(100000, script_pubkey) + in_fields], [out_fields]),
    )]
    two_outputs = unsigned_tx([bytes([0x55]) * 32, bytes([0x44]) * 32], [(148000, WALLET_SCRIPT_PUBKEY), (50000, script_pubkey)])
    psbts.append((
        "cosign_five_fields",
        "As cosign_tap_script_sig, where input 1 has its leaf, a 64-byte signature and a derivation path in the three input "
        "fields of the BIP, and a second output, which is P2MR, has its tree and a derivation path in the two output fields.",
        psbt_v0(two_outputs, [witness_utxo(100000, WALLET_SCRIPT_PUBKEY), witness_utxo(100000, script_pubkey) + in_fields], [b"", out_fields]),
    ))
    entries = [entry for group in json.loads(VECTORS.read_text())["scriptPathSpending"] for entry in read_group(group)[1]]
    entry = next(entry for entry in entries if entry["depth"] == 1 and entry["signature"] and not is_x_coordinate(entry["first_hash"]))
    key, entry_hash = entry["signature"][0][:32], entry["signature"][0][32:]
    outpoint = pair(PSBT_IN_PREVIOUS_TXID, b"", bytes([0x31]) * 32) + pair(PSBT_IN_OUTPUT_INDEX, b"", struct.pack("<I", 0))
    output = pair(PSBT_OUT_AMOUNT, b"", struct.pack("<q", 90000)) + pair(PSBT_OUT_SCRIPT, b"", script_pubkey)
    psbts.append((
        "v2_five_fields",
        "PSBTv2. The leaf and the signature of v2_m1_p2mr_fields, with a derivation path in PSBT_IN_P2MR_BIP32_DERIVATION, and a "
        "P2MR output with its tree and a derivation path in the two output fields of the BIP.",
        psbt_v2([outpoint + entry["utxo"] + leaf_fields(entry, *P2MR_TYPES)
                 + pair(PSBT_IN_P2MR_BIP32_DERIVATION, key, compact_size(1) + entry_hash + origin)], [output + out_fields]),
    ))
    return psbts


def owner_psbts():
    """PSBTs of a transaction with two inputs of SIGNER_KEY, its P2TR output and an output whose leaf has one of its keys."""
    made_up_key, _, sibling_hash = made_up_leaf()[:3]
    key0, key1 = SIGNER_KEYS
    wallet_script_pubkey = taproot_output(key0, b"")[0]
    script = b"\x20" + key1 + b"\xac"
    leaf_hash = tapleaf_hash(0xC0, script)
    leaf = script + b"\xc0"
    derivation = compact_size(1) + leaf_hash + SIGNER_ORIGIN + struct.pack("<I", 1)
    # The Taproot output of the control has the made-up key as its internal key, so the signer can only sign for the leaf.
    taproot_script_pubkey, parity = taproot_output(made_up_key, leaf_hash)
    one_leaf = b"\x52\x20" + leaf_hash
    # The second leaf is the one of made_up_leaf(), whose hash a parser can read as an internal key.
    assert is_x_coordinate(sibling_hash)
    two_leaves = b"\x52\x20" + tapbranch_hash(leaf_hash, sibling_hash)
    tx = unsigned_tx([bytes([0x66]) * 32, bytes([0x77]) * 32], [(198000, wallet_script_pubkey)])
    wallet = witness_utxo(100000, wallet_script_pubkey)
    wallet += pair(PSBT_IN_TAP_BIP32_DERIVATION, key0, compact_size(0) + SIGNER_ORIGIN + struct.pack("<I", 0))
    wallet += pair(PSBT_IN_TAP_INTERNAL_KEY, b"", key0)
    cases = [
        (
            "owner_taproot_leaf",
            "A transaction with two inputs. Input 0 spends a P2TR output of the signer key in README.md. Input 1 spends a Taproot "
            "output whose leaf has another key of that signer, with the fields of BIP 371 for a script path spend.",
            witness_utxo(100000, taproot_script_pubkey) + pair(PSBT_IN_TAP_LEAF_SCRIPT, bytes([0xC0 | parity]) + made_up_key, leaf)
            + pair(PSBT_IN_TAP_BIP32_DERIVATION, key1, derivation) + pair(PSBT_IN_TAP_INTERNAL_KEY, b"", made_up_key)
            + pair(PSBT_IN_TAP_MERKLE_ROOT, b"", leaf_hash),
        ),
        (
            "owner_tap_derivation",
            "As owner_taproot_leaf, where input 1 spends a P2MR output with that leaf alone. The leaf is in PSBT_IN_P2MR_LEAF_SCRIPT "
            "and the derivation path of its key is in PSBT_IN_TAP_BIP32_DERIVATION.",
            witness_utxo(100000, one_leaf) + pair(PSBT_IN_TAP_BIP32_DERIVATION, key1, derivation) + pair(PSBT_IN_P2MR_LEAF_SCRIPT, b"\xc1", leaf),
        ),
        (
            "owner_tap_leaf_derivation",
            "As owner_tap_derivation, where the P2MR output has two leaves and the leaf is in PSBT_IN_TAP_LEAF_SCRIPT. "
            "The first hash of its path is an X coordinate.",
            witness_utxo(100000, two_leaves) + pair(PSBT_IN_TAP_LEAF_SCRIPT, b"\xc1" + sibling_hash, leaf)
            + pair(PSBT_IN_TAP_BIP32_DERIVATION, key1, derivation),
        ),
        (
            "owner_p2mr_fields",
            "As owner_tap_derivation, with the derivation path in PSBT_IN_P2MR_BIP32_DERIVATION.",
            witness_utxo(100000, one_leaf) + pair(PSBT_IN_P2MR_LEAF_SCRIPT, b"\xc1", leaf) + pair(PSBT_IN_P2MR_BIP32_DERIVATION, key1, derivation),
        ),
    ]
    return [(name, description, psbt_v0(tx, [wallet, fields], [b""])) for name, description, fields in cases]


def generate():
    psbts = vector_psbts() + cosign_psbts() + v2_psbts() + five_field_psbts() + owner_psbts()
    return json.dumps([{"name": name, "description": description, "psbt": psbt} for name, description, psbt in psbts], indent=2) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit(__doc__)
    text = generate()
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if FILE.read_text() == text else "psbts.json is not what make_psbts.py writes")
    FILE.write_text(text)
    print(f"wrote {FILE.name}: {len(json.loads(text))} PSBTs")
