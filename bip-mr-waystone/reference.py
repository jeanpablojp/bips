#!/usr/bin/env python3
"""Reference implementation of the mr() output script descriptors for Waystone.

    python3 reference.py                       replay test-vectors.json
    python3 reference.py DESCRIPTOR [INDEX]    print the output of a descriptor

It needs Python 3.8 or later, and nothing else. It is slow and it doesn't run in constant time: don't use it
with the private keys of real funds.

It leaves out checksums (BIP 380), multipath descriptors (BIP 389), musig() (BIP 390), and every fragment of
BIP 379 other than pk(), pkh(), multi_a(), older(), and_v() and the v: wrapper.

This file is licensed under the BSD 2-clause license.
"""

import hashlib
import hmac
import json
from pathlib import Path
import re
import sys
from typing import List, NamedTuple, Optional, Tuple

LEAF_VERSION = 0xC2
MAX_KEYS_OF_MULTI_A = 999  # BIP 387
TIMELOCK_LIMIT = 2**31  # BIP 379
HARDENED = 2**31  # BIP 32

OP_PUSHDATA1 = 0x4C
OP_1 = 0x51
OP_2 = 0x52
OP_VERIFY = 0x69
OP_DUP = 0x76
OP_EQUALVERIFY = 0x88
OP_NUMEQUAL = 0x9C
OP_NUMEQUALVERIFY = 0x9D
OP_HASH160 = 0xA9
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKSEQUENCEVERIFY = 0xB2
OP_CHECKSIGADD = 0xBA


class DescriptorError(ValueError):
    """The descriptor is invalid, or uses something that this implementation leaves out."""


# Hashes and encodings


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# RIPEMD-160, which the OpenSSL behind hashlib doesn't always offer. Each of its two lines has five rounds of
# 16 steps. These are the constants of each round, and by how much it rotates each of the 16 words.
LEFT_CONSTANTS = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
RIGHT_CONSTANTS = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)
ROTATIONS = (
    (11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8),
    (12, 13, 11, 15, 6, 9, 9, 7, 12, 15, 11, 13, 7, 8, 7, 7),
    (13, 15, 14, 11, 7, 7, 6, 8, 13, 14, 13, 12, 5, 5, 6, 9),
    (14, 11, 12, 14, 8, 6, 5, 5, 15, 12, 15, 14, 9, 9, 8, 6),
    (15, 12, 13, 13, 9, 5, 8, 6, 14, 11, 12, 11, 8, 6, 5, 5),
)
WORD_PERMUTATION = (7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8)
MASK_32 = 0xFFFFFFFF


def rotate_left(word: int, count: int) -> int:
    return (word << count | word >> (32 - count)) & MASK_32


def ripemd160_function(number: int, x: int, y: int, z: int) -> int:
    """The five functions of RIPEMD-160, numbered from 0."""
    if number == 0:
        return x ^ y ^ z
    if number == 1:
        return x & y | ~x & z
    if number == 2:
        return (x | ~y) ^ z
    if number == 3:
        return x & z | y & ~z
    return x ^ (y | ~z)


def ripemd160_line(state: List[int], words: List[int], *, is_left: bool) -> List[int]:
    a, b, c, d, e = state
    word_order = list(range(16)) if is_left else [(9 * i + 5) % 16 for i in range(16)]
    for round_number in range(5):
        function_number = round_number if is_left else 4 - round_number
        constant = (LEFT_CONSTANTS if is_left else RIGHT_CONSTANTS)[round_number]
        for i in word_order:
            total = a + ripemd160_function(function_number, b, c, d) + words[i] + constant
            rotated = rotate_left(total & MASK_32, ROTATIONS[round_number][i])
            a, b, c, d, e = e, (rotated + e) & MASK_32, b, rotate_left(c, 10), d
        word_order = [WORD_PERMUTATION[i] for i in word_order]
    return [a, b, c, d, e]


def ripemd160(data: bytes) -> bytes:
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    padded = data + b"\x80" + bytes(-(len(data) + 9) % 64) + (8 * len(data)).to_bytes(8, "little")
    for start in range(0, len(padded), 64):
        block = padded[start:start + 64]
        words = [int.from_bytes(block[i:i + 4], "little") for i in range(0, 64, 4)]
        left = ripemd160_line(state, words, is_left=True)
        right = ripemd160_line(state, words, is_left=False)
        state = [(state[(i + 1) % 5] + left[(i + 2) % 5] + right[(i + 3) % 5]) & MASK_32 for i in range(5)]
    return b"".join(word.to_bytes(4, "little") for word in state)


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


def tagged_hash(tag: str, data: bytes) -> bytes:
    tag_hash = sha256(tag.encode())
    return sha256(tag_hash + tag_hash + data)


def compact_size(number: int) -> bytes:
    if number < 0xFD:
        return bytes([number])
    if number < 0x10000:
        return b"\xfd" + number.to_bytes(2, "little")
    return b"\xfe" + number.to_bytes(4, "little")


def push_data(data: bytes) -> bytes:
    """The shortest push. No key is longer than the 255 bytes of OP_PUSHDATA1."""
    if len(data) < OP_PUSHDATA1:
        return bytes([len(data)]) + data
    return bytes([OP_PUSHDATA1, len(data)]) + data


def push_number(number: int) -> bytes:
    """The shortest push of a positive number."""
    if number <= 16:
        return bytes([OP_1 + number - 1])
    # One bit more than the number, because the highest one is its sign.
    return push_data(number.to_bytes(number.bit_length() // 8 + 1, "little"))


def decode_base58check(text: str) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for character in text:
        number = number * 58 + alphabet.index(character)
    leading_zeros = len(text) - len(text.lstrip("1"))
    decoded = bytes(leading_zeros) + number.to_bytes((number.bit_length() + 7) // 8, "big")
    payload, checksum = decoded[:-4], decoded[-4:]
    if sha256(sha256(payload))[:4] != checksum:
        raise DescriptorError("wrong Base58 checksum")
    return payload


# Elliptic curves


class Point(NamedTuple):
    x: int
    y: int


class Curve:
    """A curve y^2 = x^3 + ax + b over a prime field. The prime is 3 modulo 4."""

    def __init__(self, prime: int, a: int, b: int):
        self.prime = prime
        self.a = a
        self.b = b

    def lift_x(self, x: int, is_y_odd: bool) -> Point:
        """The point with this x coordinate, and this parity of y."""
        if x >= self.prime:
            raise DescriptorError("the x coordinate isn't below the prime of the field")
        y_squared = (x**3 + self.a * x + self.b) % self.prime
        y = pow(y_squared, (self.prime + 1) // 4, self.prime)
        if y * y % self.prime != y_squared:
            raise DescriptorError("the point isn't on the curve")
        if y % 2 != is_y_odd:
            y = self.prime - y
        return Point(x, y)

    def add(self, left: Optional[Point], right: Optional[Point]) -> Optional[Point]:
        """The sum of two points. None is the point at infinity."""
        if left is None:
            return right
        if right is None:
            return left
        if left.x == right.x:
            if left.y != right.y:
                return None
            slope = (3 * left.x**2 + self.a) * pow(2 * left.y, -1, self.prime)
        else:
            slope = (right.y - left.y) * pow(right.x - left.x, -1, self.prime)
        x = (slope**2 - left.x - right.x) % self.prime
        return Point(x, (slope * (left.x - x) - left.y) % self.prime)

    def multiply(self, scalar: int, point: Point) -> Optional[Point]:
        total = None
        doubled: Optional[Point] = point
        while scalar > 0:
            if scalar % 2 == 1:
                total = self.add(total, doubled)
            doubled = self.add(doubled, doubled)
            scalar //= 2
        return total


SECP256K1 = Curve(prime=2**256 - 2**32 - 977, a=0, b=7)
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GENERATOR = SECP256K1.lift_x(
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798, is_y_odd=False
)

SECP521R1 = Curve(
    prime=2**521 - 1,
    a=-3,
    b=int(
        "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e1"
        "56193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
        16,
    ),
)


def secp256k1_public_point(secret: int) -> Point:
    if not 0 < secret < SECP256K1_ORDER:
        raise DescriptorError("the private key is out of range")
    point = SECP256K1.multiply(secret, SECP256K1_GENERATOR)
    assert point is not None
    return point


def decode_compressed_point(encoding: bytes) -> Point:
    """Decode the 33 bytes of a compressed secp256k1 public key."""
    if encoding[0] not in (2, 3):
        raise DescriptorError("a compressed public key starts with 02 or 03")
    return SECP256K1.lift_x(int.from_bytes(encoding[1:], "big"), is_y_odd=encoding[0] == 3)


def encode_compressed_point(point: Point) -> bytes:
    return bytes([2 + point.y % 2]) + point.x.to_bytes(32, "big")


def check_secp521r1_key(encoding: bytes) -> None:
    """point_from_bytes() of Schnorr Signatures for secp521r1, without its result."""
    header = encoding[0]
    if not 8 <= header <= 11:
        raise DescriptorError("the first byte of a secp521r1 public key is between 08 and 0b")
    highest_bit_of_x = header & 1
    x = highest_bit_of_x << 520 | int.from_bytes(encoding[1:], "big")
    SECP521R1.lift_x(x, is_y_odd=bool(header & 2))


# BIP 32


class ExtendedKey(NamedTuple):
    point: Point
    secret: Optional[int]  # None for an xpub
    chain_code: bytes

    def child(self, number: int) -> "ExtendedKey":
        """CKDpriv if the private key is known, and CKDpub otherwise."""
        if number < HARDENED:
            data = encode_compressed_point(self.point)
        elif self.secret is not None:
            data = b"\x00" + self.secret.to_bytes(32, "big")
        else:
            raise DescriptorError("an xpub has no hardened children")
        digest = hmac.new(self.chain_code, data + number.to_bytes(4, "big"), hashlib.sha512).digest()
        tweak, chain_code = int.from_bytes(digest[:32], "big"), digest[32:]
        if self.secret is not None:
            secret = (self.secret + tweak) % SECP256K1_ORDER
            return ExtendedKey(secp256k1_public_point(secret), secret, chain_code)
        point = SECP256K1.add(self.point, secp256k1_public_point(tweak))
        if point is None:
            raise DescriptorError("this child key doesn't exist")
        return ExtendedKey(point, None, chain_code)


def decode_extended_key(text: str) -> ExtendedKey:
    payload = decode_base58check(text)
    if len(payload) != 78:
        raise DescriptorError("an extended key has 78 bytes")
    version, chain_code, key = payload[:4], payload[13:45], payload[45:]
    if version == bytes.fromhex("0488b21e"):
        return ExtendedKey(decode_compressed_point(key), None, chain_code)
    if version == bytes.fromhex("0488ade4") and key[0] == 0:
        secret = int.from_bytes(key, "big")
        return ExtendedKey(secp256k1_public_point(secret), secret, chain_code)
    raise DescriptorError("neither an xpub nor an xprv")


def path_number(step: str) -> int:
    """The number of a derivation step such as 1, 1h or 1'."""
    number = int(step.rstrip("h'"))
    if number >= HARDENED:
        raise DescriptorError(f"the derivation step {number} is out of range")
    if step[-1] in "h'":
        number += HARDENED
    return number


# Key expressions


class WayscriptKey(NamedTuple):
    type_byte: int
    data: bytes

    def serialize(self) -> bytes:
        return bytes([self.type_byte]) + self.data


SECP256K1_TYPE = 0x01
SECP521R1_TYPE = 0x02
SHRINCS_TYPE = 0x40

STEP = "/[0-9]+[h']?"
ORIGIN = re.compile(rf"\[[0-9a-fA-F]{{8}}((?:{STEP})*)\]")
EXTENDED_KEY = re.compile(rf"(xp(?:ub|rv)[1-9A-HJ-NP-Za-km-z]+)((?:{STEP})*)(/\*[h']?)?")
WIF_KEY = re.compile("[5KL][1-9A-HJ-NP-Za-km-z]{50,51}")
NEW_KEY = re.compile(r"(\[.*\])?(secp521r1|shrincs|hybrid)\((.*)\)(.*)")


def decode_hex(text: str) -> bytes:
    if not re.fullmatch("(?:[0-9a-fA-F]{2})*", text):
        raise DescriptorError(f"{shorten(text)} isn't hex")
    return bytes.fromhex(text)


def without_origin(text: str) -> str:
    """Check the key origin information of BIP 380, if there is any, and remove it."""
    if not text.startswith("["):
        return text
    origin = ORIGIN.match(text)
    if origin is None:
        raise DescriptorError("the key origin information is malformed")
    for step in origin.group(1).split("/")[1:]:
        path_number(step)
    return text[origin.end():]


def derive_extended_key(text: str, index: int) -> Optional[Point]:
    """The public key of an extended key with its derivation steps, or None if the text isn't one."""
    parts = EXTENDED_KEY.fullmatch(text)
    if parts is None:
        return None
    encoded_key, path, wildcard = parts.groups()
    steps = path.split("/")[1:]
    if wildcard is not None:
        steps.append(wildcard.replace("/*", str(index)))
    key = decode_extended_key(encoded_key)
    for step in steps:
        key = key.child(path_number(step))
    return key.point


def decode_wif(text: str) -> Point:
    payload = decode_base58check(text)
    if len(payload) == 33 and payload[0] == 0x80:
        raise DescriptorError("uncompressed keys aren't allowed")
    if len(payload) != 34 or payload[0] != 0x80 or payload[-1] != 1:
        raise DescriptorError("malformed private key")
    return secp256k1_public_point(int.from_bytes(payload[1:33], "big"))


def parse_secp256k1_key(expression: str, index: int) -> WayscriptKey:
    """A KEY of BIP 380, as an x-only public key."""
    text = without_origin(expression)
    point = derive_extended_key(text, index)
    if point is None and WIF_KEY.fullmatch(text):
        point = decode_wif(text)
    if point is None:
        encoding = decode_hex(text)
        if len(encoding) == 65:
            raise DescriptorError("uncompressed keys aren't allowed")
        if len(encoding) == 33:
            point = decode_compressed_point(encoding)
        elif len(encoding) == 32:
            point = SECP256K1.lift_x(int.from_bytes(encoding, "big"), is_y_odd=False)
        else:
            raise DescriptorError(f"a public key can't have {len(encoding)} bytes")
    return WayscriptKey(SECP256K1_TYPE, point.x.to_bytes(32, "big"))


def parse_fixed_key(name: str, argument: str) -> WayscriptKey:
    """The HEX of secp521r1(HEX) or shrincs(HEX), which can have an origin."""
    type_byte, size = {"secp521r1": (SECP521R1_TYPE, 66), "shrincs": (SHRINCS_TYPE, 48)}[name]
    data = decode_hex(without_origin(argument))
    if len(data) != size:
        raise DescriptorError(f"{name}() takes a key of {size} bytes, not {len(data)}")
    if name == "secp521r1":
        check_secp521r1_key(data)
    return WayscriptKey(type_byte, data)


def combine_keys(keys: List[WayscriptKey]) -> WayscriptKey:
    """The key of hybrid(), in which the order of the keys is the one of their type bytes."""
    if not 2 <= len(keys) <= 3:
        raise DescriptorError(f"hybrid() takes two or three keys, not {len(keys)}")
    type_bytes = {key.type_byte for key in keys}
    if len(type_bytes) != len(keys):
        raise DescriptorError("hybrid() takes at most one key of each type")
    ordered_keys = sorted(keys, key=lambda key: key.type_byte)
    return WayscriptKey(sum(type_bytes), b"".join(key.data for key in ordered_keys))


def parse_key(expression: str, index: int, *, is_in_hybrid: bool = False) -> WayscriptKey:
    new_key = NEW_KEY.fullmatch(expression)
    if new_key is None:
        return parse_secp256k1_key(expression, index)
    origin, name, argument, derivation = new_key.groups()
    if origin:
        raise DescriptorError(f"key origin information can't come before {name}()")
    if derivation:
        raise DescriptorError(f"nothing can come after {name}()")
    if name != "hybrid":
        return parse_fixed_key(name, argument)
    if is_in_hybrid:
        raise DescriptorError("hybrid() can't contain another hybrid()")
    return combine_keys([parse_key(key, index, is_in_hybrid=True) for key in split_arguments(argument)])


# Script expressions


def shorten(text: str) -> str:
    """A text for an error message."""
    return repr(text if len(text) <= 40 else text[:37] + "...")


def split_arguments(text: str) -> List[str]:
    """Split at the commas that are outside of every bracket."""
    if not text:
        return []
    arguments = [""]
    open_brackets = []
    for character in text:
        if character in "([{":
            open_brackets.append(character)
        elif character in ")]}":
            if not open_brackets or open_brackets.pop() + character not in ("()", "[]", "{}"):
                raise DescriptorError(f"unbalanced brackets in {shorten(text)}")
        if character == "," and not open_brackets:
            arguments.append("")
        else:
            arguments[-1] += character
    if open_brackets:
        raise DescriptorError(f"unbalanced brackets in {shorten(text)}")
    return arguments


def split_call(text: str) -> Tuple[str, List[str]]:
    """Split name(argument,...) into its name and its arguments."""
    call = re.fullmatch(r"([a-z0-9_]+)\((.*)\)", text)
    if call is None:
        raise DescriptorError(f"{shorten(text)} isn't a script expression")
    return call.group(1), split_arguments(call.group(2))


def take_arguments(name: str, arguments: List[str], count: int) -> List[str]:
    if len(arguments) != count:
        raise DescriptorError(f"wrong number of arguments for {name}(): {len(arguments)} instead of {count}")
    return arguments


def parse_number(text: str, limit: int) -> int:
    """A number from 1 up to the limit, which is excluded."""
    if not re.fullmatch("[1-9][0-9]*", text) or int(text) >= limit:
        raise DescriptorError(f"{shorten(text)} isn't a number from 1 to {limit - 1}")
    return int(text)


def multisig_script(arguments: List[str], index: int, *, is_sorted: bool) -> bytes:
    """multi_a() and sortedmulti_a() of BIP 387. The keys are sorted with their type bytes."""
    threshold, *expressions = arguments or [""]
    if not 1 <= len(expressions) <= MAX_KEYS_OF_MULTI_A:
        raise DescriptorError(f"a multisig can't have {len(expressions)} keys")
    required = parse_number(threshold, limit=len(expressions) + 1)
    keys = [parse_key(expression, index).serialize() for expression in expressions]
    if is_sorted:
        keys.sort()
    script = push_data(keys[0]) + bytes([OP_CHECKSIG])
    for key in keys[1:]:
        script += push_data(key) + bytes([OP_CHECKSIGADD])
    return script + push_number(required) + bytes([OP_NUMEQUAL])


def verify_script(text: str, index: int) -> bytes:
    """The script of v:X, or of an and_v() of two of them. It leaves nothing on the stack."""
    if text.startswith("and_v("):
        first, second = take_arguments("and_v", split_call(text)[1], 2)
        return verify_script(first, index) + verify_script(second, index)
    if not text.startswith("v:"):
        raise DescriptorError(f"{shorten(text)} needs the v: wrapper")
    script = fragment_script(text[len("v:"):], index)
    verify_opcodes = {OP_CHECKSIG: OP_CHECKSIGVERIFY, OP_NUMEQUAL: OP_NUMEQUALVERIFY}
    last_opcode = script[-1]
    if last_opcode in verify_opcodes:
        return script[:-1] + bytes([verify_opcodes[last_opcode]])
    return script + bytes([OP_VERIFY])


def fragment_script(text: str, index: int) -> bytes:
    """The script of an expression of BIP 379 that leaves its result on the stack."""
    name, arguments = split_call(text)
    if name == "pk":
        (key,) = take_arguments(name, arguments, 1)
        return push_data(parse_key(key, index).serialize()) + bytes([OP_CHECKSIG])
    if name == "pkh":
        (key,) = take_arguments(name, arguments, 1)
        key_hash = hash160(parse_key(key, index).serialize())
        return bytes([OP_DUP, OP_HASH160]) + push_data(key_hash) + bytes([OP_EQUALVERIFY, OP_CHECKSIG])
    if name == "multi_a":
        return multisig_script(arguments, index, is_sorted=False)
    if name == "older":
        (sequence,) = take_arguments(name, arguments, 1)
        return push_number(parse_number(sequence, TIMELOCK_LIMIT)) + bytes([OP_CHECKSEQUENCEVERIFY])
    if name == "and_v":
        first, second = take_arguments(name, arguments, 2)
        return verify_script(first, index) + fragment_script(second, index)
    if name == "mr":
        raise DescriptorError("mr() can only be used at the top level")
    raise DescriptorError(f"{name}() isn't allowed here, or this implementation leaves it out")


def leaf_script(text: str, index: int) -> bytes:
    # BIP 379 doesn't have sortedmulti_a(), so it can only be a whole leaf.
    if text.startswith("sortedmulti_a("):
        return multisig_script(split_call(text)[1], index, is_sorted=True)
    return fragment_script(text, index)


# mr()


class Leaf(NamedTuple):
    script: bytes
    leaf_hash: bytes
    merkle_path: bytes

    def control_block(self) -> bytes:
        return bytes([LEAF_VERSION]) + self.merkle_path


class Output(NamedTuple):
    merkle_root: bytes
    leaves: List[Leaf]  # in the order of the descriptor

    def script_pubkey(self) -> bytes:
        return bytes([OP_2]) + push_data(self.merkle_root)


def build_tree(tree: str, index: int) -> Output:
    """Compute the root of a TREE of BIP 386, as in BIP 341."""
    if not tree.startswith("{"):
        script = leaf_script(tree, index)
        leaf_hash = tagged_hash("TapLeaf", bytes([LEAF_VERSION]) + compact_size(len(script)) + script)
        return Output(leaf_hash, [Leaf(script, leaf_hash, b"")])

    branches = split_arguments(tree[1:-1]) if tree.endswith("}") else []
    if len(branches) != 2:
        raise DescriptorError("braces contain two trees")
    left, right = (build_tree(branch, index) for branch in branches)
    root = tagged_hash("TapBranch", b"".join(sorted([left.merkle_root, right.merkle_root])))
    leaves = [leaf._replace(merkle_path=leaf.merkle_path + right.merkle_root) for leaf in left.leaves]
    leaves += [leaf._replace(merkle_path=leaf.merkle_path + left.merkle_root) for leaf in right.leaves]
    return Output(root, leaves)


def descriptor_output(descriptor: str, index: int = 0) -> Output:
    """The output of an mr() descriptor. The index is the one of /*, if there is any."""
    name, arguments = split_call(descriptor)
    if name != "mr":
        if "mr(" in descriptor:
            raise DescriptorError("mr() can only be used at the top level")
        if re.search(r"(secp521r1|shrincs|hybrid)\(", descriptor):
            raise DescriptorError("secp521r1(), shrincs() and hybrid() can only be used inside mr()")
        raise DescriptorError("this isn't an mr() descriptor")
    if len(arguments) != 1:
        raise DescriptorError(f"mr() takes a single tree, not {len(arguments)}")
    return build_tree(arguments[0], index)


def describe_output(output: Output) -> dict:
    """An output, in the format of the test vectors."""
    return {
        "scriptPubKey": output.script_pubkey().hex(),
        "merkleRoot": output.merkle_root.hex(),
        "leaves": [
            {
                "script": leaf.script.hex(),
                "leafHash": leaf.leaf_hash.hex(),
                "controlBlock": leaf.control_block().hex(),
            }
            for leaf in output.leaves
        ],
    }


# Test vectors


class VectorError(Exception):
    """This implementation and a test vector disagree."""


def check_valid(vector: dict) -> None:
    for descriptor in vector["descriptors"]:
        is_ranged = "/*" in descriptor
        if len(vector["outputs"]) != (3 if is_ranged else 1):
            raise VectorError(f"{vector['comment']}: wrong number of outputs")
        for index, expected in enumerate(vector["outputs"]):
            if describe_output(descriptor_output(descriptor, index)) != expected:
                raise VectorError(f"{vector['comment']}: another output at index {index} for {descriptor}")


def check_invalid(vector: dict) -> None:
    try:
        descriptor_output(vector["descriptor"])
    except DescriptorError:
        return
    raise VectorError(f"{vector['comment']}: accepted {vector['descriptor']}")


def check_spend(vector: dict) -> None:
    """Check that the transaction spends the output of the descriptor by the given leaf. Signatures aren't checked."""
    output = descriptor_output(vector["descriptor"], vector["index"])
    if vector["utxoSpent"]["scriptPubKey"] != output.script_pubkey().hex():
        raise VectorError(f"{vector['comment']}: another output is spent")
    leaf = output.leaves[vector["leaf"]]
    # The transaction has one input. Its witness ends with the script and the control block, before nLockTime.
    end_of_witness = b""
    for element in (leaf.script, leaf.control_block()):
        end_of_witness += compact_size(len(element)) + element
    before_lock_time = bytes.fromhex(vector["tx"])[:-4]
    if not before_lock_time.endswith(end_of_witness):
        raise VectorError(f"{vector['comment']}: another leaf is spent")


def replay_vectors(path: Path) -> None:
    vectors = json.loads(path.read_text(encoding="utf-8"))
    for name, check in (("valid", check_valid), ("invalid", check_invalid), ("spends", check_spend)):
        for vector in vectors[name]:
            check(vector)
        print(f"{name}: {len(vectors[name])} passed")


def main(arguments: List[str]) -> int:
    if not arguments:
        replay_vectors(Path(__file__).with_name("test-vectors.json"))
        return 0
    descriptor = arguments[0]
    index = int(arguments[1]) if len(arguments) > 1 else 0
    try:
        print(json.dumps(describe_output(descriptor_output(descriptor, index)), indent=1))
    except DescriptorError as error:
        print(f"invalid descriptor: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
