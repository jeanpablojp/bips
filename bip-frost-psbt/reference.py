#!/usr/bin/env python3
"""Reference implementation of the PSBT fields for BIP 445 FROST signing.

It reads and writes the three per-input fields, PSBT_IN_FROST_SIGNERS,
PSBT_IN_FROST_PUB_NONCE and PSBT_IN_FROST_PARTIAL_SIG, and plays the four roles
of the Specification, updater, signer, combiner and finalizer, for PSBT
versions 0 and 2 and Taproot key path spends. It reads the output that an
input spends from PSBT_IN_WITNESS_UTXO only.

The FROST algorithms are BIP 445's reference code. It is imported from
../bip-0445/python, or from the directory named by the BIP445_PYTHON
environment variable.

It is written to be read next to the BIP. It is slow, it is not constant time
and it keeps secret shares and secret nonces in plain byte strings, so it must
not be used with real keys.
"""
import hashlib
import hmac
import os
import sys
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

sys.path.append(os.environ.get("BIP445_PYTHON") or str(Path(__file__).resolve().parent.parent / "bip-0445" / "python"))

from frost_ref import (SessionContext, apply_tweak, get_plain_pk, nonce_agg, nonce_gen, partial_sig_agg,  # noqa: E402
                       partial_sig_verify, sign, tweak_ctx_init)
from frost_ref.signing import nonce_gen_internal  # noqa: E402
from secp256k1lab.bip340 import schnorr_verify  # noqa: E402
from secp256k1lab.secp256k1 import G, GE, Scalar  # noqa: E402
from secp256k1lab.util import tagged_hash  # noqa: E402

MAGIC = b"psbt\xff"

PSBT_GLOBAL_UNSIGNED_TX = 0x00
PSBT_GLOBAL_XPUB = 0x01
PSBT_GLOBAL_TX_VERSION = 0x02
PSBT_GLOBAL_FALLBACK_LOCKTIME = 0x03
PSBT_GLOBAL_INPUT_COUNT = 0x04
PSBT_GLOBAL_OUTPUT_COUNT = 0x05
PSBT_GLOBAL_TX_MODIFIABLE = 0x06
PSBT_GLOBAL_VERSION = 0xFB

PSBT_IN_NON_WITNESS_UTXO = 0x00
PSBT_IN_WITNESS_UTXO = 0x01
PSBT_IN_SIGHASH_TYPE = 0x03
PSBT_IN_FINAL_SCRIPTWITNESS = 0x08
PSBT_IN_PREVIOUS_TXID = 0x0E
PSBT_IN_OUTPUT_INDEX = 0x0F
PSBT_IN_SEQUENCE = 0x10
PSBT_IN_REQUIRED_TIME_LOCKTIME = 0x11
PSBT_IN_REQUIRED_HEIGHT_LOCKTIME = 0x12
PSBT_IN_TAP_KEY_SIG = 0x13
PSBT_IN_TAP_BIP32_DERIVATION = 0x16
PSBT_IN_TAP_INTERNAL_KEY = 0x17
PSBT_IN_TAP_MERKLE_ROOT = 0x18
PSBT_IN_FROST_SIGNERS = 0x24
PSBT_IN_FROST_PUB_NONCE = 0x25
PSBT_IN_FROST_PARTIAL_SIG = 0x26

PSBT_OUT_AMOUNT = 0x03
PSBT_OUT_SCRIPT = 0x04
PSBT_OUT_TAP_INTERNAL_KEY = 0x05
PSBT_OUT_TAP_TREE = 0x06
PSBT_OUT_TAP_BIP32_DERIVATION = 0x07

FROST_TYPES = (PSBT_IN_FROST_SIGNERS, PSBT_IN_FROST_PUB_NONCE, PSBT_IN_FROST_PARTIAL_SIG)

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80
TAPROOT_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)

MAX_PARTICIPANTS = 128
TPUB = bytes.fromhex("043587cf")
XPUB = bytes.fromhex("0488b21e")


#
# Bytes
#


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def ripemd160(b: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", b).digest()
    except ValueError:
        return _ripemd160(b)


def fingerprint(pubkey: bytes) -> bytes:
    """The BIP 32 fingerprint of a compressed public key."""
    return ripemd160(sha256(pubkey))[:4]


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


class Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def read(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("unexpected end of data")
        self.pos += n
        return self.data[self.pos - n:self.pos]

    def uint(self, n: int) -> int:
        return int.from_bytes(self.read(n), "little")

    def compact_size(self) -> int:
        first = self.read(1)[0]
        if first < 0xFD:
            return first
        return self.uint({0xFD: 2, 0xFE: 4, 0xFF: 8}[first])

    def rest(self) -> bytes:
        return self.read(len(self.data) - self.pos)

    def done(self) -> bool:
        return self.pos == len(self.data)


#
# Transactions and the BIP 341 signature hash
#


class TxIn(NamedTuple):
    prev_txid: bytes  # 32 bytes, in the order they are serialized
    prev_index: int
    sequence: int


class TxOut(NamedTuple):
    amount: int
    script: bytes


class Tx(NamedTuple):
    version: int
    vin: List[TxIn]
    vout: List[TxOut]
    locktime: int


def parse_unsigned_tx(raw: bytes) -> Tx:
    r = Reader(raw)
    version = r.uint(4)
    vin = []
    for _ in range(r.compact_size()):
        prev_txid, prev_index = r.read(32), r.uint(4)
        if r.compact_size() != 0:
            raise ValueError("the unsigned transaction has a scriptSig")
        vin.append(TxIn(prev_txid, prev_index, r.uint(4)))
    vout = []
    for _ in range(r.compact_size()):
        amount = r.uint(8)
        vout.append(TxOut(amount, r.read(r.compact_size())))
    locktime = r.uint(4)
    if not r.done():
        raise ValueError("trailing data after the unsigned transaction")
    return Tx(version, vin, vout, locktime)


def ser_output(o: TxOut) -> bytes:
    return o.amount.to_bytes(8, "little") + compact_size(len(o.script)) + o.script


def serialize_tx(tx: Tx, witnesses: Optional[List[List[bytes]]] = None) -> bytes:
    out = tx.version.to_bytes(4, "little")
    if witnesses is not None:
        out += b"\x00\x01"
    out += compact_size(len(tx.vin))
    for i in tx.vin:
        out += i.prev_txid + i.prev_index.to_bytes(4, "little") + b"\x00" + i.sequence.to_bytes(4, "little")
    out += compact_size(len(tx.vout)) + b"".join(ser_output(o) for o in tx.vout)
    if witnesses is not None:
        for stack in witnesses:
            out += compact_size(len(stack)) + b"".join(compact_size(len(e)) + e for e in stack)
    return out + tx.locktime.to_bytes(4, "little")


def taproot_sighash(tx: Tx, index: int, spent: List[Optional[TxOut]], hash_type: int) -> bytes:
    """The BIP 341 signature hash of input `index` for a key path spend with no annex."""
    if hash_type not in TAPROOT_HASH_TYPES:
        raise ValueError("invalid sighash type for Taproot")
    out_type = SIGHASH_ALL if hash_type == SIGHASH_DEFAULT else hash_type & 3
    anyone_can_pay = hash_type & SIGHASH_ANYONECANPAY
    needed = [index] if anyone_can_pay else range(len(tx.vin))
    if any(spent[i] is None for i in needed):
        raise ValueError("a previous output needed for the signature hash is missing")
    msg = bytes([0, hash_type]) + tx.version.to_bytes(4, "little") + tx.locktime.to_bytes(4, "little")
    if not anyone_can_pay:
        msg += sha256(b"".join(i.prev_txid + i.prev_index.to_bytes(4, "little") for i in tx.vin))
        msg += sha256(b"".join(s.amount.to_bytes(8, "little") for s in spent))
        msg += sha256(b"".join(compact_size(len(s.script)) + s.script for s in spent))
        msg += sha256(b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin))
    if out_type == SIGHASH_ALL:
        msg += sha256(b"".join(ser_output(o) for o in tx.vout))
    msg += bytes([0])  # spend type: key path, no annex
    if anyone_can_pay:
        i, s = tx.vin[index], spent[index]
        msg += i.prev_txid + i.prev_index.to_bytes(4, "little") + ser_output(s) + i.sequence.to_bytes(4, "little")
    else:
        msg += index.to_bytes(4, "little")
    if out_type == SIGHASH_SINGLE:
        if index >= len(tx.vout):
            raise ValueError("SIGHASH_SINGLE with no matching output")
        msg += sha256(ser_output(tx.vout[index]))
    return tagged_hash("TapSighash", msg)


#
# PSBT
#


def check_field(key: bytes, value: bytes) -> None:
    """The rules that make a PSBT with one of the three fields invalid."""
    kind = key[0]
    if kind == PSBT_IN_FROST_SIGNERS:
        if len(key) - 1 not in (33, 65):
            raise ValueError("FROST signers keydata is not 33 or 65 bytes")
        check_pubkey(key[1:34])
        if len(value) < 4 or len(value) % 4 != 0:
            raise ValueError("FROST signers value is not a multiple of 4 bytes and at least 4 bytes")
        ids = decode_ids(value)
        if any(i >= MAX_PARTICIPANTS for i in ids):
            raise ValueError("participant identifier is not less than 128")
        if any(b <= a for a, b in zip(ids, ids[1:])):
            raise ValueError("FROST signers identifiers are not in strictly ascending order")
    elif kind in (PSBT_IN_FROST_PUB_NONCE, PSBT_IN_FROST_PARTIAL_SIG):
        name = "public nonce" if kind == PSBT_IN_FROST_PUB_NONCE else "partial signature"
        if len(key) - 1 not in (37, 69):
            raise ValueError(f"FROST {name} keydata is not 37 or 69 bytes")
        if int.from_bytes(key[1:5], "big") >= MAX_PARTICIPANTS:
            raise ValueError("participant identifier is not less than 128")
        check_pubkey(key[5:38])
        size = 66 if kind == PSBT_IN_FROST_PUB_NONCE else 32
        if len(value) != size:
            raise ValueError(f"FROST {name} value is not {size} bytes")


def check_pubkey(key: bytes) -> None:
    try:
        if key[0] not in (2, 3):
            raise ValueError
        GE.from_bytes_compressed(key)
    except ValueError:
        raise ValueError("the public key in the keydata is not a valid compressed public key") from None


class PSBT:
    """A PSBT as three kinds of maps. A map key is the type byte followed by the keydata."""

    def __init__(self, g: Dict[bytes, bytes], inputs: List[Dict[bytes, bytes]], outputs: List[Dict[bytes, bytes]]) -> None:
        self.g = dict(g)
        self.inputs = [dict(m) for m in inputs]
        self.outputs = [dict(m) for m in outputs]

    def copy(self) -> "PSBT":
        return PSBT(self.g, self.inputs, self.outputs)

    @property
    def version(self) -> int:
        v = self.g.get(bytes([PSBT_GLOBAL_VERSION]))
        return int.from_bytes(v, "little") if v is not None else 0

    @staticmethod
    def _read_map(r: Reader) -> Dict[bytes, bytes]:
        m: Dict[bytes, bytes] = {}
        while True:
            key_len = r.compact_size()
            if key_len == 0:
                return m
            key = r.read(key_len)
            if key in m:
                raise ValueError("duplicate key")
            m[key] = r.read(r.compact_size())

    @classmethod
    def parse(cls, data: bytes) -> "PSBT":
        r = Reader(data)
        if r.read(5) != MAGIC:
            raise ValueError("not a PSBT")
        psbt = cls(cls._read_map(r), [], [])
        try:
            if psbt.version == 0:
                tx = parse_unsigned_tx(psbt.g[bytes([PSBT_GLOBAL_UNSIGNED_TX])])
                n_in, n_out = len(tx.vin), len(tx.vout)
            elif psbt.version == 2:
                n_in = Reader(psbt.g[bytes([PSBT_GLOBAL_INPUT_COUNT])]).compact_size()
                n_out = Reader(psbt.g[bytes([PSBT_GLOBAL_OUTPUT_COUNT])]).compact_size()
            else:
                raise ValueError("unsupported PSBT version")
        except KeyError:
            raise ValueError("a required field is missing") from None
        psbt.inputs = [cls._read_map(r) for _ in range(n_in)]
        psbt.outputs = [cls._read_map(r) for _ in range(n_out)]
        if not r.done():
            raise ValueError("trailing data")
        if psbt.version == 2:
            required = [(psbt.g, (PSBT_GLOBAL_TX_VERSION,))]
            required += [(m, (PSBT_IN_PREVIOUS_TXID, PSBT_IN_OUTPUT_INDEX)) for m in psbt.inputs]
            required += [(m, (PSBT_OUT_AMOUNT, PSBT_OUT_SCRIPT)) for m in psbt.outputs]
            if any(bytes([kind]) not in m for m, kinds in required for kind in kinds):
                raise ValueError("a required field is missing")
        for m in psbt.inputs:
            for key, value in m.items():
                check_field(key, value)
        return psbt

    def serialize(self) -> bytes:
        out = MAGIC
        for m in [self.g] + self.inputs + self.outputs:
            for key in sorted(m):
                out += compact_size(len(key)) + key + compact_size(len(m[key])) + m[key]
            out += b"\x00"
        return out

    def tx(self) -> Tx:
        """The transaction this PSBT is for, with empty scriptSigs."""
        if self.version == 0:
            return parse_unsigned_tx(self.g[bytes([PSBT_GLOBAL_UNSIGNED_TX])])
        vin = []
        for m in self.inputs:
            sequence = m.get(bytes([PSBT_IN_SEQUENCE]), b"\xff\xff\xff\xff")
            vin.append(TxIn(m[bytes([PSBT_IN_PREVIOUS_TXID])], int.from_bytes(m[bytes([PSBT_IN_OUTPUT_INDEX])], "little"), int.from_bytes(sequence, "little")))
        vout = [TxOut(int.from_bytes(m[bytes([PSBT_OUT_AMOUNT])], "little"), m[bytes([PSBT_OUT_SCRIPT])]) for m in self.outputs]
        return Tx(int.from_bytes(self.g[bytes([PSBT_GLOBAL_TX_VERSION])], "little"), vin, vout, self._locktime())

    def _locktime(self) -> int:
        """BIP 370, Determining Lock Time."""
        times = [m.get(bytes([PSBT_IN_REQUIRED_TIME_LOCKTIME])) for m in self.inputs]
        heights = [m.get(bytes([PSBT_IN_REQUIRED_HEIGHT_LOCKTIME])) for m in self.inputs]
        constrained = [(t, h) for t, h in zip(times, heights) if t is not None or h is not None]
        if not constrained:
            return int.from_bytes(self.g.get(bytes([PSBT_GLOBAL_FALLBACK_LOCKTIME]), b"\x00\x00\x00\x00"), "little")
        if all(h is not None for _, h in constrained):
            return max(int.from_bytes(h, "little") for _, h in constrained)
        if all(t is not None for t, _ in constrained):
            return max(int.from_bytes(t, "little") for t, _ in constrained)
        raise ValueError("the inputs require lock times of both kinds")

    def unique_id(self) -> bytes:
        """What two PSBTs must share to be combined."""
        if self.version == 0:
            return self.g[bytes([PSBT_GLOBAL_UNSIGNED_TX])]
        tx = self.tx()
        return serialize_tx(tx._replace(vin=[i._replace(sequence=0) for i in tx.vin]))


#
# The three fields
#


def signers_key(thresh_pk: bytes, leaf_hash: bytes = b"") -> bytes:
    return bytes([PSBT_IN_FROST_SIGNERS]) + thresh_pk + leaf_hash


def pub_nonce_key(identifier: int, tweaked_pk: bytes, leaf_hash: bytes = b"") -> bytes:
    return bytes([PSBT_IN_FROST_PUB_NONCE]) + identifier.to_bytes(4, "big") + tweaked_pk + leaf_hash


def partial_sig_key(identifier: int, tweaked_pk: bytes, leaf_hash: bytes = b"") -> bytes:
    return bytes([PSBT_IN_FROST_PARTIAL_SIG]) + identifier.to_bytes(4, "big") + tweaked_pk + leaf_hash


def encode_ids(ids: List[int]) -> bytes:
    return b"".join(i.to_bytes(4, "big") for i in sorted(ids))


def decode_ids(value: bytes) -> List[int]:
    return [int.from_bytes(value[i:i + 4], "big") for i in range(0, len(value), 4)]


#
# BIP 32 and the key that signs
#


def ckd_pub(key: bytes, chain_code: bytes, index: int) -> Tuple[bytes, bytes, bytes]:
    """BIP 32 CKDpub: the child key, its chain code and the tweak that was added."""
    if index >= 0x80000000:
        raise ValueError("hardened derivation is not possible from a public key")
    i = hmac.new(chain_code, key + index.to_bytes(4, "big"), hashlib.sha512).digest()
    child = GE.from_bytes_compressed(key) + Scalar.from_bytes_checked(i[:32]) * G
    return child.to_bytes_compressed(), i[32:], i[:32]


def derive(thresh_pk: bytes, chain_code: bytes, path: List[int]) -> Tuple[bytes, List[bytes]]:
    key, tweaks = thresh_pk, []
    for index in path:
        key, chain_code, tweak = ckd_pub(key, chain_code, index)
        tweaks.append(tweak)
    return key, tweaks


def serialize_xpub(thresh_pk: bytes, chain_code: bytes, version: bytes = TPUB) -> bytes:
    """An extended public key with the threshold public key at depth 0 and child number 0."""
    return version + bytes(9) + chain_code + thresh_pk


def xpub_chain_codes(psbt: PSBT, thresh_pk: bytes) -> List[bytes]:
    """The chain codes that PSBT_GLOBAL_XPUB fields give for the threshold public key."""
    return [key[14:46] for key in sorted(psbt.g) if key[0] == PSBT_GLOBAL_XPUB and len(key) == 79 and key[46:79] == thresh_pk]


def taproot_output_key(inp: Dict[bytes, bytes]) -> bytes:
    utxo = inp.get(bytes([PSBT_IN_WITNESS_UTXO]))
    if utxo is None:
        raise ValueError("the input has no witness UTXO")
    script = spent_output(utxo).script
    if len(script) != 34 or script[:2] != b"\x51\x20":
        raise ValueError("the input does not spend a Taproot output")
    return script[2:]


def spent_output(utxo: bytes) -> TxOut:
    r = Reader(utxo)
    amount = r.uint(8)
    return TxOut(amount, r.read(r.compact_size()))


def tap_tweak(internal_key: bytes, merkle_root: bytes) -> Tuple[bytes, bytes]:
    """BIP 341: the output key for an internal key, and the tweak that gives it."""
    tweak = tagged_hash("TapTweak", internal_key + merkle_root)
    return (GE.from_bytes_xonly(internal_key) + Scalar.from_bytes_checked(tweak) * G).to_bytes_xonly(), tweak


def tap_tree_root(tree: bytes) -> bytes:
    """BIP 341: the Merkle root of the script tree in a PSBT_OUT_TAP_TREE value."""
    r = Reader(tree)
    stack: List[Tuple[int, bytes]] = []
    while not r.done():
        depth, leaf_version = r.read(1)[0], r.read(1)[0]
        script = r.read(r.compact_size())
        node = tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)
        while stack and stack[-1][0] == depth:
            node = tagged_hash("TapBranch", b"".join(sorted((stack.pop()[1], node))))
            depth -= 1
        stack.append((depth, node))
    if len(stack) != 1 or stack[0][0] != 0:
        raise ValueError("PSBT_OUT_TAP_TREE is not a complete tree")
    return stack[0][1]


def derivation_path(value: bytes, thresh_pk: bytes) -> Optional[List[int]]:
    """The path of a BIP 371 derivation field, if the field has the fingerprint of the threshold public key."""
    r = Reader(value)
    try:
        r.read(32 * r.compact_size())
        if r.read(4) != fingerprint(thresh_pk):
            return None
    except ValueError:
        return None
    rest = r.rest()
    if len(rest) % 4 != 0:
        return None
    return [int.from_bytes(rest[i:i + 4], "little") for i in range(0, len(rest), 4)]


def tweaks_to(output_key: bytes, derivations: Dict[bytes, bytes], internal_key: Optional[bytes], merkle_root: bytes,
              thresh_pk: bytes, chain_code: Optional[bytes]) -> Optional[Tuple[List[bytes], List[bool]]]:
    """The tweaks that lead from the threshold public key to a Taproot output key, or None if no key leads to it.

    The key that signs is the threshold public key, or a key derived from it along
    the path of a BIP 371 derivation field that has its fingerprint. `derivations`
    has the values of those fields by the x-only key each one is for. That key is
    the Taproot output key, or it is the internal key and the BIP 341 tweak of it
    is the output key.
    """
    candidates: List[Tuple[bytes, List[bytes]]] = [(thresh_pk, [])]
    if chain_code is not None:
        for xonly, value in derivations.items():
            path = derivation_path(value, thresh_pk)
            if not path:
                continue
            try:
                child, tweaks = derive(thresh_pk, chain_code, path)
            except ValueError:
                continue
            if child[1:] == xonly:
                candidates.append((child, tweaks))
    for key, plain in candidates:
        if key[1:] == output_key:
            return plain, [False] * len(plain)
        if internal_key == key[1:]:
            tweaked, tweak = tap_tweak(internal_key, merkle_root)
            if tweaked == output_key:
                return plain + [tweak], [False] * len(plain) + [True]
    return None


def session_tweaks(inp: Dict[bytes, bytes], thresh_pk: bytes, chain_code: Optional[bytes]) -> Optional[Tuple[List[bytes], List[bool]]]:
    """The tweaks for the BIP 445 algorithms, or None if the threshold public key does not sign this input."""
    try:
        output_key = taproot_output_key(inp)
    except ValueError:
        return None
    derivations = {key[1:]: value for key, value in inp.items() if key[0] == PSBT_IN_TAP_BIP32_DERIVATION and len(key) == 33}
    return tweaks_to(output_key, derivations, inp.get(bytes([PSBT_IN_TAP_INTERNAL_KEY])),
                     inp.get(bytes([PSBT_IN_TAP_MERKLE_ROOT]), b""), thresh_pk, chain_code)


def tweaked_key(thresh_pk: bytes, tweaks: List[bytes], modes: List[bool]) -> bytes:
    """The tweaked threshold public key of a signing session: GetPlainPubkey for the final Tweak Context.

    It is the public key in the keydata of the session's PSBT_IN_FROST_PUB_NONCE and
    PSBT_IN_FROST_PARTIAL_SIG fields. For the key path its last 32 bytes are the
    Taproot output key.
    """
    ctx = tweak_ctx_init(thresh_pk)
    for tweak, is_xonly in zip(tweaks, modes):
        ctx = apply_tweak(ctx, tweak, is_xonly)
    return bytes(get_plain_pk(ctx))


def tweaks_of_group(psbt: PSBT, index: int, thresh_pk: bytes, chain_code: Optional[bytes]) -> Optional[Tuple[List[bytes], List[bool]]]:
    """The tweaks as a party that is not a signer finds them: with its chain code, or with one from PSBT_GLOBAL_XPUB."""
    chain_codes = [chain_code] if chain_code is not None else xpub_chain_codes(psbt, thresh_pk) or [None]
    return next((f for f in (session_tweaks(psbt.inputs[index], thresh_pk, c) for c in chain_codes) if f is not None), None)


def selected_threshold_keys(inp: Dict[bytes, bytes]) -> List[bytes]:
    """The threshold public keys that have a PSBT_IN_FROST_SIGNERS field for the key path.

    This is where a finalizer that holds nothing finds the threshold public key.
    """
    return [key[1:] for key in sorted(inp) if key[0] == PSBT_IN_FROST_SIGNERS and len(key) == 34]


def pays_to_group(psbt: PSBT, index: int, thresh_pk: bytes, chain_code: Optional[bytes]) -> bool:
    """Whether an output pays to the threshold public key or to a key derived from it, as a change output does.

    The output fields are read as the input fields are: PSBT_OUT_TAP_BIP32_DERIVATION
    for the path, PSBT_OUT_TAP_INTERNAL_KEY for the internal key, and
    PSBT_OUT_TAP_TREE for the Merkle root.
    """
    out, script = psbt.outputs[index], psbt.tx().vout[index].script
    if len(script) != 34 or script[:2] != b"\x51\x20":
        return False
    tree = out.get(bytes([PSBT_OUT_TAP_TREE]))
    derivations = {key[1:]: value for key, value in out.items() if key[0] == PSBT_OUT_TAP_BIP32_DERIVATION and len(key) == 33}
    return tweaks_to(script[2:], derivations, out.get(bytes([PSBT_OUT_TAP_INTERNAL_KEY])),
                     tap_tree_root(tree) if tree is not None else b"", thresh_pk, chain_code) is not None


def hash_type_of(inp: Dict[bytes, bytes]) -> int:
    value = inp.get(bytes([PSBT_IN_SIGHASH_TYPE]))
    return SIGHASH_DEFAULT if value is None else int.from_bytes(value, "little")


def previous_tx_outputs(raw: bytes) -> Tuple[bytes, List[TxOut]]:
    """The txid and the outputs of a transaction in network serialization, with or without witness data."""
    r = Reader(raw)
    version = r.read(4)
    segwit = raw[4:6] == b"\x00\x01"
    if segwit:
        r.read(2)
    ins = []
    for _ in range(r.compact_size()):
        outpoint = r.read(36)
        script_sig = r.read(r.compact_size())
        ins.append(outpoint + compact_size(len(script_sig)) + script_sig + r.read(4))
    outs = []
    for _ in range(r.compact_size()):
        amount = r.uint(8)
        outs.append(TxOut(amount, r.read(r.compact_size())))
    if segwit:
        for _ in ins:
            for _ in range(r.compact_size()):
                r.read(r.compact_size())
    locktime = r.read(4)
    if not r.done():
        raise ValueError("trailing data after the previous transaction")
    stripped = version + compact_size(len(ins)) + b"".join(ins) + compact_size(len(outs)) + b"".join(ser_output(o) for o in outs) + locktime
    return sha256(sha256(stripped)), outs


def spent_output_of(psbt: PSBT, index: int) -> Optional[TxOut]:
    """The output that an input spends, from PSBT_IN_WITNESS_UTXO or else from PSBT_IN_NON_WITNESS_UTXO.

    BIP 174 has an input that spends a non-segwit output carry only the previous
    transaction. That transaction counts only if it has the txid of the input's
    outpoint and an output at its index.
    """
    inp = psbt.inputs[index]
    utxo = inp.get(bytes([PSBT_IN_WITNESS_UTXO]))
    if utxo is not None:
        return spent_output(utxo)
    prev = inp.get(bytes([PSBT_IN_NON_WITNESS_UTXO]))
    if prev is None:
        return None
    txid, outs = previous_tx_outputs(prev)
    outpoint = psbt.tx().vin[index]
    if txid != outpoint.prev_txid or outpoint.prev_index >= len(outs):
        return None
    return outs[outpoint.prev_index]


def message(psbt: PSBT, index: int) -> bytes:
    """The BIP 341 signature hash of the input for the key path, computed from the PSBT."""
    spent = [spent_output_of(psbt, i) for i in range(len(psbt.inputs))]
    return taproot_sighash(psbt.tx(), index, spent, hash_type_of(psbt.inputs[index]))


def listed_signers(inp: Dict[bytes, bytes], thresh_pk: bytes) -> Optional[List[int]]:
    value = inp.get(signers_key(thresh_pk))
    return None if value is None else decode_ids(value)


#
# Updater
#


def derivation_field(thresh_pk: bytes, chain_code: bytes, path: List[int]) -> Tuple[bytes, bytes]:
    """The keydata and the value of a BIP 371 derivation field for a key derived from the threshold public key."""
    child, _ = derive(thresh_pk, chain_code, path)
    return child[1:], compact_size(0) + fingerprint(thresh_pk) + b"".join(i.to_bytes(4, "little") for i in path)


def updater_add_derivation(psbt: PSBT, index: int, thresh_pk: bytes, chain_code: bytes, path: List[int]) -> None:
    """Add PSBT_IN_TAP_BIP32_DERIVATION for the key derived from the threshold public key."""
    keydata, value = derivation_field(thresh_pk, chain_code, path)
    psbt.inputs[index][bytes([PSBT_IN_TAP_BIP32_DERIVATION]) + keydata] = value


def updater_add_output_derivation(psbt: PSBT, index: int, thresh_pk: bytes, chain_code: bytes, path: List[int]) -> None:
    """Add PSBT_OUT_TAP_BIP32_DERIVATION, the same field for an output."""
    keydata, value = derivation_field(thresh_pk, chain_code, path)
    psbt.outputs[index][bytes([PSBT_OUT_TAP_BIP32_DERIVATION]) + keydata] = value


def updater_add_xpub(psbt: PSBT, thresh_pk: bytes, chain_code: bytes, version: bytes = TPUB) -> None:
    """Add PSBT_GLOBAL_XPUB with the threshold public key and its chain code."""
    psbt.g[bytes([PSBT_GLOBAL_XPUB]) + serialize_xpub(thresh_pk, chain_code, version)] = fingerprint(thresh_pk)


def updater_select_signers(psbt: PSBT, index: int, thresh_pk: bytes, ids: List[int], threshold: int) -> None:
    """Select the signers by adding PSBT_IN_FROST_SIGNERS."""
    if len(set(ids)) < threshold:
        raise ValueError("fewer identifiers than the threshold of the group")
    key, value = signers_key(thresh_pk), encode_ids(ids)
    check_field(key, value)
    if psbt.inputs[index].get(key, value) != value:
        raise ValueError("the PSBT already has other signers; start from a new PSBT")
    psbt.inputs[index][key] = value


def updater_select_other_signers(earlier: PSBT, index: int, thresh_pk: bytes, ids: List[int], threshold: int,
                                 chain_code: Optional[bytes] = None) -> PSBT:
    """A new PSBT for the same transaction, with another selection of signers for one input.

    That input gets the public nonces of the participants that have not added a
    partial signature to it. It gets no partial signature of the earlier PSBT,
    and no public nonce of a participant that has added one. The other inputs
    are as in the earlier PSBT.
    """
    new = earlier.copy()
    inp, old = new.inputs[index], earlier.inputs[index]
    found = tweaks_of_group(earlier, index, thresh_pk, chain_code)
    if found is None:
        raise ValueError("the threshold public key does not sign this input")
    tweaked_pk = tweaked_key(thresh_pk, *found)
    signed = {int.from_bytes(k[1:5], "big") for k in old if k[0] == PSBT_IN_FROST_PARTIAL_SIG and k[5:] == tweaked_pk}
    for key in old:
        if key == signers_key(thresh_pk) or (key[0] == PSBT_IN_FROST_PARTIAL_SIG and key[5:] == tweaked_pk):
            del inp[key]
        elif key[0] == PSBT_IN_FROST_PUB_NONCE and key[5:] == tweaked_pk and int.from_bytes(key[1:5], "big") in signed:
            del inp[key]
    updater_select_signers(new, index, thresh_pk, ids, threshold)
    return new


#
# Signer
#


class Signer:
    """A participant, with the key material it took from its own storage."""

    def __init__(self, identifier: int, secshare: bytes, thresh_pk: bytes, threshold: int, participants: int,
                 chain_code: Optional[bytes] = None, pubshares: Optional[Dict[int, bytes]] = None) -> None:
        self.identifier = identifier
        self.secshare = secshare
        self.pubshare = (Scalar.from_bytes_checked(secshare) * G).to_bytes_compressed()
        self.thresh_pk = thresh_pk
        self.threshold = threshold
        self.participants = participants
        self.chain_code = chain_code
        self.pubshares = pubshares or {}
        self.secnonces: Dict[bytes, bytearray] = {}  # unused secret nonces, by their public nonce

    def tweaks(self, psbt: PSBT, index: int) -> Optional[Tuple[List[bytes], List[bool]]]:
        if any(other != self.chain_code for other in xpub_chain_codes(psbt, self.thresh_pk)):
            raise ValueError("PSBT_GLOBAL_XPUB has the threshold public key with a chain code that is not the signer's own")
        return session_tweaks(psbt.inputs[index], self.thresh_pk, self.chain_code)

    def add_nonce(self, psbt: PSBT, index: int, rand: Optional[bytes] = None) -> bool:
        """Run NonceGen and add PSBT_IN_FROST_PUB_NONCE, if the input still needs one from this signer.

        `rand` takes the place of the random bytes that NonceGen draws, for a test that has to repeat a nonce.
        """
        inp = psbt.inputs[index]
        found = self.tweaks(psbt, index)
        if found is None:
            return False
        tweaked_pk = tweaked_key(self.thresh_pk, *found)
        listed = listed_signers(inp, self.thresh_pk)
        if pub_nonce_key(self.identifier, tweaked_pk) in inp or (listed is not None and self.identifier not in listed):
            return False
        args = (self.secshare, self.identifier, self.pubshare, tweaked_pk[1:], message(psbt, index), None)
        secnonce, pubnonce = nonce_gen(*args) if rand is None else nonce_gen_internal(rand, *args)
        self.secnonces[pubnonce] = secnonce
        inp[pub_nonce_key(self.identifier, tweaked_pk)] = pubnonce
        return True

    def unmet_conditions(self, psbt: PSBT, index: int) -> List[str]:
        """The conditions for a partial signature that do not hold. An empty list means the signer signs."""
        inp = psbt.inputs[index]
        found = self.tweaks(psbt, index)
        if found is None:
            return ["the threshold public key does not sign this input"]
        tweaked_pk = tweaked_key(self.thresh_pk, *found)
        listed = listed_signers(inp, self.thresh_pk)
        if listed is None or self.identifier not in listed:
            return ["PSBT_IN_FROST_SIGNERS is absent or does not list the signer"]
        unmet = []
        if len(listed) < self.threshold or any(i >= self.participants for i in listed):
            unmet.append("fewer identifiers than the threshold, or an identifier that is not a participant")
        if any(pub_nonce_key(i, tweaked_pk) not in inp for i in listed):
            unmet.append("a listed identifier has no public nonce")
        if inp.get(pub_nonce_key(self.identifier, tweaked_pk)) not in self.secnonces:
            unmet.append("the signer's public nonce field is not the public nonce of an unused secret nonce it holds")
        if partial_sig_key(self.identifier, tweaked_pk) in inp:
            unmet.append("the signer already has a partial signature")
        return unmet

    def sign(self, psbt: PSBT, index: int) -> bool:
        """Add PSBT_IN_FROST_PARTIAL_SIG if every condition holds. Nothing is changed otherwise."""
        if self.unmet_conditions(psbt, index):
            return False
        inp = psbt.inputs[index]
        tweaks, modes = self.tweaks(psbt, index)
        tweaked_pk = tweaked_key(self.thresh_pk, tweaks, modes)
        listed = listed_signers(inp, self.thresh_pk)
        pubnonces = [inp[pub_nonce_key(i, tweaked_pk)] for i in listed]
        pubshares = [self.pubshares[i] for i in listed] if all(i in self.pubshares for i in listed) else None
        ctx = SessionContext(self.participants, self.threshold, listed, pubshares, self.thresh_pk,
                             nonce_agg(pubnonces), tweaks, modes, message(psbt, index))
        secnonce = self.secnonces.pop(inp[pub_nonce_key(self.identifier, tweaked_pk)])
        inp[partial_sig_key(self.identifier, tweaked_pk)] = sign(secnonce, self.secshare, self.identifier, ctx)
        if psbt.version == 2:
            update_tx_modifiable(psbt, hash_type_of(inp))
        return True

    def process(self, psbt: PSBT) -> None:
        """One visit to a PSBT: a public nonce where one is missing, a partial signature where one is due."""
        for index in range(len(psbt.inputs)):
            self.add_nonce(psbt, index)
            self.sign(psbt, index)


def update_tx_modifiable(psbt: PSBT, hash_type: int) -> None:
    """BIP 370: what a signer does to PSBT_GLOBAL_TX_MODIFIABLE after it signs an input."""
    key = bytes([PSBT_GLOBAL_TX_MODIFIABLE])
    present = key in psbt.g
    flags = psbt.g.get(key, b"\x00")[0]
    if not hash_type & SIGHASH_ANYONECANPAY:
        flags &= ~0x01
    if hash_type & 3 != SIGHASH_NONE:
        flags &= ~0x02
    if hash_type & 3 == SIGHASH_SINGLE:
        flags |= 0x04
    if present or flags:
        psbt.g[key] = bytes([flags & 0xFF])


#
# Combiner
#


def combine(psbts: List[PSBT]) -> PSBT:
    """BIP 174's combiner, which fails when a FROST field has one key and two values.

    Of two values under another key it keeps the first. PSBT_GLOBAL_TX_MODIFIABLE
    is combined as the Combiner section requires, in the way Bitcoin Core does it:
    the bitwise AND of the values, with an absent field as 0, except for the Has
    SIGHASH_SINGLE flag, which is the bitwise OR. The field is written when either
    PSBT has it, also when no flag is set.
    """
    out = psbts[0].copy()
    modifiable = bytes([PSBT_GLOBAL_TX_MODIFIABLE])
    for other in psbts[1:]:
        if other.unique_id() != out.unique_id() or other.version != out.version:
            raise ValueError("the PSBTs are not for the same transaction")
        flags = None
        if modifiable in out.g or modifiable in other.g:
            a, b = out.g.get(modifiable, b"\x00")[0], other.g.get(modifiable, b"\x00")[0]
            flags = (a & b & 0xFB) | ((a | b) & 0x04)
        pairs = [(out.g, other.g)] + list(zip(out.inputs, other.inputs)) + list(zip(out.outputs, other.outputs))
        for n, (mine, theirs) in enumerate(pairs):
            for key, value in theirs.items():
                if key not in mine:
                    mine[key] = value
                elif mine[key] != value and 0 < n <= len(out.inputs) and key[0] in FROST_TYPES:
                    raise ValueError("a FROST field has the same key and different values")
        if flags is not None:
            out.g[modifiable] = bytes([flags])
    return out


#
# Finalizer
#


def finalizer_add_signature(psbt: PSBT, index: int, thresh_pk: bytes, threshold: Optional[int] = None,
                            participants: Optional[int] = None, chain_code: Optional[bytes] = None,
                            pubshares: Optional[Dict[int, bytes]] = None) -> bool:
    """Aggregate the partial signatures and add PSBT_IN_TAP_KEY_SIG.

    A finalizer that does not know the threshold and the number of participants
    passes 1 and 128. One that does not hold the chain code takes it from
    PSBT_GLOBAL_XPUB, and one that does not hold the threshold public key takes
    it from selected_threshold_keys.
    """
    inp = psbt.inputs[index]
    listed = listed_signers(inp, thresh_pk)
    if listed is None:
        return False
    found = tweaks_of_group(psbt, index, thresh_pk, chain_code)
    if found is None:
        raise ValueError("the threshold public key does not sign this input")
    tweaks, modes = found
    tweaked_pk = tweaked_key(thresh_pk, tweaks, modes)
    if any(pub_nonce_key(i, tweaked_pk) not in inp or partial_sig_key(i, tweaked_pk) not in inp for i in listed):
        return False
    msg = message(psbt, index)
    pubnonces = [inp[pub_nonce_key(i, tweaked_pk)] for i in listed]
    psigs = [inp[partial_sig_key(i, tweaked_pk)] for i in listed]
    t = threshold if threshold is not None else 1
    n = participants if participants is not None else MAX_PARTICIPANTS
    sig = partial_sig_agg(psigs, SessionContext(n, t, listed, None, thresh_pk, nonce_agg(pubnonces), tweaks, modes, msg))
    if not schnorr_verify(msg, taproot_output_key(inp), sig):
        if pubshares is not None and all(i in pubshares for i in listed):
            shares = [pubshares[i] for i in listed]
            bad = [i for k, i in enumerate(listed)
                   if not partial_sig_verify(psigs[k], pubnonces, n, t, listed, shares, thresh_pk, tweaks, modes, msg, k)]
            raise ValueError(f"invalid partial signature from {bad}")
        raise ValueError("the aggregate is not a valid signature for the Taproot output key")
    hash_type = hash_type_of(inp)
    inp[bytes([PSBT_IN_TAP_KEY_SIG])] = sig if hash_type == SIGHASH_DEFAULT else sig + bytes([hash_type])
    return True


CLEARED_BY_FINALIZER = FROST_TYPES + (PSBT_IN_SIGHASH_TYPE, PSBT_IN_TAP_KEY_SIG, PSBT_IN_TAP_BIP32_DERIVATION,
                                     PSBT_IN_TAP_INTERNAL_KEY, PSBT_IN_TAP_MERKLE_ROOT)


def finalize_input(psbt: PSBT, index: int) -> None:
    """Build the final witness from PSBT_IN_TAP_KEY_SIG and clear the fields that led to it.

    BIP 174 keeps the UTXO and the fields a finalizer does not understand, and BIP
    370 keeps the fields that the transaction is built from.
    """
    inp = psbt.inputs[index]
    sig = inp[bytes([PSBT_IN_TAP_KEY_SIG])]
    kept = {k: v for k, v in inp.items() if k[0] not in CLEARED_BY_FINALIZER}
    kept[bytes([PSBT_IN_FINAL_SCRIPTWITNESS])] = compact_size(1) + compact_size(len(sig)) + sig
    psbt.inputs[index] = kept


def extract_tx(psbt: PSBT) -> bytes:
    """The network transaction of a PSBT whose inputs are all finalized key path spends."""
    witnesses = []
    for inp in psbt.inputs:
        r = Reader(inp[bytes([PSBT_IN_FINAL_SCRIPTWITNESS])])
        witnesses.append([r.read(r.compact_size()) for _ in range(r.compact_size())])
    return serialize_tx(psbt.tx(), witnesses)


#
# RIPEMD-160, for Python builds whose hashlib does not have it
#

_ML = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
       3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
       4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
_MR = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
       15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
       12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
_RL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
       11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
       9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
_RR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
       9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
       8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
_KL = [0, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0]


def _ripemd160(data: bytes) -> bytes:
    def rol(x: int, i: int) -> int:
        return ((x << i) | ((x & 0xFFFFFFFF) >> (32 - i))) & 0xFFFFFFFF

    def f(x: int, y: int, z: int, i: int) -> int:
        return (x ^ y ^ z, (x & y) | (~x & z), (x | ~y) ^ z, (x & z) | (y & ~z), x ^ (y | ~z))[i]

    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    padded = data + b"\x80" + bytes((119 - len(data)) % 64) + (8 * len(data)).to_bytes(8, "little")
    for block in range(0, len(padded), 64):
        x = [int.from_bytes(padded[block + 4 * i:block + 4 * i + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            rnd = j >> 4
            al = (rol(al + f(bl, cl, dl, rnd) + x[_ML[j]] + _KL[rnd], _RL[j]) + el) & 0xFFFFFFFF
            al, bl, cl, dl, el = el, al, bl, rol(cl, 10), dl
            ar = (rol(ar + f(br, cr, dr, 4 - rnd) + x[_MR[j]] + _KR[rnd], _RR[j]) + er) & 0xFFFFFFFF
            ar, br, cr, dr, er = er, ar, br, rol(cr, 10), dr
        h = [(h[1] + cl + dr) & 0xFFFFFFFF, (h[2] + dl + er) & 0xFFFFFFFF, (h[3] + el + ar) & 0xFFFFFFFF,
             (h[4] + al + br) & 0xFFFFFFFF, (h[0] + bl + cr) & 0xFFFFFFFF]
    return b"".join(v.to_bytes(4, "little") for v in h)
