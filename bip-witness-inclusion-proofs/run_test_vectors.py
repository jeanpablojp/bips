#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Run the test vectors against the reference implementation."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from reference import ProofError, verify  # noqa: E402


def display(h: bytes) -> str:
    return h[::-1].hex()


def load(name):
    with open(os.path.join(HERE, "test_vectors", name)) as f:
        return json.load(f)


def check_valid(vector) -> bool:
    proof = bytes.fromhex(vector["proof"])
    try:
        result = verify(proof, vector["segwit_active"])
    except ProofError as e:
        print(f"FAIL (rejected with {e.code}): {vector['comment']}")
        return False
    got = {
        "block_hash": display(result.block_hash),
        "has_witness_commitment": result.has_witness_commitment,
        "coinbase_txid": display(result.coinbase_txid),
        "entries": [{"position": p, "wtxid": display(w)} for p, w in result.entries],
    }
    if got != vector["expected"]:
        print(f"FAIL (wrong result): {vector['comment']}")
        return False
    return True


def check_invalid(vector) -> bool:
    try:
        verify(bytes.fromhex(vector["proof"]), vector["segwit_active"])
    except ProofError as e:
        if e.code != vector["error"]:
            print(f"FAIL (rejected with {e.code}, expected {vector['error']}): {vector['comment']}")
            return False
        return True
    print(f"FAIL (accepted): {vector['comment']}")
    return False


def main() -> int:
    failures = 0
    for name, vectors, check in (
        ("valid.json", load("valid.json"), check_valid),
        ("invalid.json", load("invalid.json"), check_invalid),
    ):
        passed = sum(check(v) for v in vectors)
        failures += len(vectors) - passed
        print(f"{name}: {passed}/{len(vectors)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
