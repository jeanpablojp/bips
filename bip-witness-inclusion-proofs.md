```
  BIP: ?
  Layer: Applications
  Title: Witness Transaction Inclusion Proofs
  Authors: jeanpablojp <me@jeanpablo.jp>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Discussion: 2025-10-30: https://github.com/bitcoin/bitcoin/pull/32844#pullrequestreview-3400680165
              2026-11-22: https://groups.google.com/g/bitcoindev/c/TRghxgpNc94
  Requires: 141, 144
```

## Abstract

This document specifies a proof that a transaction with a given wtxid is included in a block, and the rules for verifying it against the block header.
Unlike a Merkle proof of the txid, it covers the witness data of the transaction.
The proof has two formats, one with a Merkle branch for each transaction and one with partial Merkle trees as in BIP 37.

## Motivation

A Merkle branch from a txid to the Merkle root in a block header proves that a transaction is in the block, but not its witness, because the txid doesn't commit to it.
A client that gets a transaction from a server it doesn't trust can verify such a branch and still hold a witness that was never mined.
SomberNight asked for proofs that cover the witness for Electrum's Lightning support[^request].

[BIP 141](bip-0141.mediawiki) added a second Merkle tree, built from wtxids, and a commitment to its root in the coinbase transaction.
With the coinbase transaction and two branches, one from the coinbase to the header and one from the wtxid to the commitment, a client can check the witness as well.
No BIP specifies that proof: [BIP 37](bip-0037.mediawiki) only covers txids, and [BIP 144](bip-0144.mediawiki) reserves an inventory type for filtered blocks with witness data "for future use".

Bitcoin Knots[^knots], a Bitcoin Core draft[^core-draft], an Electrum protocol draft[^electrum], an electrs pull request[^electrs] and contracts such as BOB's `WitnessTx` library[^bob] each have their own format and their own checks, which are easy to get wrong[^advisory].
Two of them came up in the test vectors for this document.
A verifier that only has the header can be shown a valid branch for a position past the last transaction of the block, and the commitment output doesn't say which tree a transaction is proven in, because miners added it months before segwit activated.

This document specifies the contents of the proof, its two formats and the verification rules, with test vectors that include proofs a verifier must reject.

## Specification

### Definitions

`SHA256d(x)` is `SHA256(SHA256(x))`, and `a || b` is the concatenation of two byte strings.
Hashes are 32-byte strings in the order the hash function outputs them.
Software that displays hashes in hexadecimal usually reverses the bytes.
In this document only the `expected` objects of the test vectors do.

The txid of a transaction is `SHA256d` of its serialization without witness data.
Its wtxid is `SHA256d` of its serialization as defined in [BIP 144](bip-0144.mediawiki), with witness data if it has any.
The two are equal for a transaction without witness data.

The transaction tree of a block is the Merkle tree whose leaves are the txids of its transactions in block order.
Its root is the Merkle root of the block, bytes 36 to 67 of the 80-byte header, counting from 0.
The witness tree is built the same way from the wtxids, except that the leaf of the coinbase transaction is 32 zero bytes, as defined in [BIP 141](bip-0141.mediawiki).
In both trees a level with an odd number of nodes, other than the root, has its last node hashed with itself, so all leaves are at the same depth.
The position of a transaction is its zero-based index in the block.

The branch of a leaf is the list of the hashes it is combined with on the way to the root, starting at the leaf level.
Its length is the depth of the tree.

A commitment output is an output of the coinbase transaction whose scriptPubKey is at least 38 bytes long and starts with `0x6a24aa21a9ed`.
If there are several, only the one with the highest index counts.
Bytes 6 to 37 of its scriptPubKey, counting from 0, are the commitment hash.
The witness reserved value is the single 32-byte item in the witness of the coinbase input.
Both are defined in [BIP 141](bip-0141.mediawiki).

Segwit is active for a block if the rules of [BIP 141](bip-0141.mediawiki) apply to it.
On mainnet that is every block from height 481,824, and on testnet3 every block from height 834,624.
On testnet4 ([BIP 94](bip-0094.mediawiki)), testnet5 ([BIP 95](bip-0095.md)) and signet it is every block after the genesis block, and on regtest it is every block unless the node is configured otherwise.

### Folding a branch

`fold(leaf, branch, position)` hashes a leaf up to a root.
Bit 0 of `position` is the least significant bit.

```
node = leaf
for i from 0 to len(branch) - 1:
    if bit i of position is 0:
        node = SHA256d(node || branch[i])
    else:
        fail if branch[i] == node
        node = SHA256d(branch[i] || node)
return node
```

### Partial Merkle trees

A partial Merkle tree, as defined in [BIP 37](bip-0037.mediawiki), proves several leaves of a tree without repeating the hashes their branches have in common.
It consists of the number of leaves `tx_count`, a list of `hashes` and a list of flag bits.
The flag bits are stored 8 to a byte in the byte string `flags`: flag bit `i` is bit `i mod 8` of byte `floor(i / 8)`, where bit 0 is the least significant bit.
The leaves are at height 0, and the number of nodes at height `h` is `width(h) = ceil(tx_count / 2^h)`.

`extract(tx_count, hashes, flags, height)` computes the root of a partial tree of the given height and the list of its matched leaves with their positions.

```
bits_used = 0
hashes_used = 0
matches = []
root = visit(height, 0)
fail unless hashes_used == len(hashes)
fail unless len(flags) == ceil(bits_used / 8)
return root, matches

visit(h, pos):
    fail if bits_used == 8 * len(flags)
    bit = flag bit bits_used
    bits_used = bits_used + 1
    if h == 0 or bit == 0:
        fail if hashes_used == len(hashes)
        node = hashes[hashes_used]
        hashes_used = hashes_used + 1
        if h == 0 and bit == 1:
            append (pos, node) to matches
        return node
    left = visit(h - 1, 2 * pos)
    if 2 * pos + 1 < width(h - 1):
        right = visit(h - 1, 2 * pos + 1)
        fail if right == left
    else:
        right = left
    return SHA256d(left || right)
```

The matches are in increasing order of position.
These are the rules of BIP 37, and the bits after the last bit used are not read.

### Serialization

A format 1 proof starts with the byte `0x01` and a format 2 proof with `0xff` or `0xfd`, so the first byte tells the formats apart.

A format 1 proof starts with the following fields.

| Field | Size in bytes | Description |
|---|---|---|
| `format` | 1 | `0x01` |
| `header` | 80 | The block header |
| `coinbase_tx` | variable | The coinbase transaction in the [BIP 144](bip-0144.mediawiki) serialization |
| `depth` | 1 | The depth of the trees, at most 32 |
| `coinbase_branch` | 32 × `depth` | The branch of the coinbase txid in the transaction tree |

The transactions are proven in the witness tree if the block has a witness commitment (step 4 of the verification), and in the transaction tree otherwise.
In format 1 each transaction has its own branch, and the proof ends with the following fields.

| Field | Size in bytes | Description |
|---|---|---|
| `entry_count` | 1 to 9 | The number of entries, as a compact size integer |
| `entries` | (36 + 32 × `depth`) × `entry_count` | The entries, in increasing order of position |

Each entry is the concatenation of the following fields.

| Field | Size in bytes | Description |
|---|---|---|
| `position` | 4 | The position of the transaction in the block, as a little-endian integer |
| `wtxid` | 32 | The wtxid of the transaction |
| `branch` | 32 × `depth` | The branch of the transaction |

A format 2 proof starts with a version, -3 for a block with a witness commitment and -1 for a block without one.
With version -1 it has the layout of the witness proofs of Bitcoin Knots[^knots], with the following fields.

| Field | Size in bytes | Description |
|---|---|---|
| `version` | 4 | -1, as a little-endian signed integer, which is the bytes `ff ff ff ff` |
| `header` | 80 | The block header |
| `txid_tree` | variable | A partial Merkle tree of the transaction tree |
| `coinbase_tx` | variable | The coinbase transaction in the [BIP 144](bip-0144.mediawiki) serialization |
| `prove_coinbase` | 1 | `0x01` if the coinbase transaction is one of the proven transactions, and `0x00` otherwise |

The coinbase transaction is a matched leaf of `txid_tree`, at position 0, and the proven transactions are the other matched leaves.

With version -3 it has the following fields.

| Field | Size in bytes | Description |
|---|---|---|
| `version` | 4 | -3, as a little-endian signed integer, which is the bytes `fd ff ff ff` |
| `header` | 80 | The block header |
| `coinbase_tx` | variable | The coinbase transaction in the [BIP 144](bip-0144.mediawiki) serialization |
| `wtxid_tree` | variable | A partial Merkle tree of the witness tree |
| `coinbase_branch` | 32 × `h` | The branch of the coinbase txid in the transaction tree |

`h` is the smallest integer for which 2 to the power of `h` is at least the `tx_count` of `wtxid_tree`.
The coinbase transaction is proven by `coinbase_branch`, as in format 1, and the proven transactions are the matched leaves of `wtxid_tree`.

A partial Merkle tree is serialized as in the `merkleblock` message of [BIP 37](bip-0037.mediawiki), with the following fields.

| Field | Size in bytes | Description |
|---|---|---|
| `tx_count` | 4 | The number of transactions in the block, as a little-endian integer |
| `hash_count` | 1 to 9 | The number of hashes, as a compact size integer |
| `hashes` | 32 × `hash_count` | The hashes of the partial tree |
| `flag_count` | 1 to 9 | The number of bytes of `flags`, as a compact size integer |
| `flags` | `flag_count` | The flag bits of the partial tree |

A compact size integer encodes a value below 253 as a single byte.
A value up to `0xffff` is `0xfd` followed by 2 bytes, a value up to `0xffffffff` is `0xfe` followed by 4 bytes, and a larger value is `0xff` followed by 8 bytes, all in little-endian order.
Every compact size integer in a proof must use the shortest form for its value, including those inside `coinbase_tx`.

`coinbase_tx` consists of the following parts, in this order.

* The version, 4 bytes.
* Optionally the marker `0x00` and the flag `0x01`. A zero byte after the version is the marker.
* The number of inputs as a compact size integer. Each input is the previous output, which is a 32-byte hash and a 4-byte index, the length of the script as a compact size integer, the script, and the sequence number, 4 bytes.
* The number of outputs as a compact size integer. Each output is the value, 8 bytes, the length of the script as a compact size integer, and the script.
* If the marker and flag are present, one witness for each input. A witness is the number of items as a compact size integer, and for each item its length as a compact size integer and its bytes.
* The lock time, 4 bytes.

The transaction is serialized with witness data if the marker and flag are present.
The serialization is not valid if the marker is followed by a byte other than `0x01`, or if the marker and flag are present and no witness has an item.
A verifier must not reject a proof because `coinbase_tx` breaks a rule for transactions that this document does not state, such as the limits on the size of the coinbase script.

A format 1 proof with more than 2 to the power of `depth` entries cannot pass step 6 of the verification, and a parser may reject it before it reads the entries.
A partial tree with more hashes than `tx_count`, or with more hashes than flag bits, cannot pass `extract`, and a parser may reject it before it computes the tree.
A verifier may also set a limit on the size of the proofs it accepts.

### Verification

The verifier takes a serialized proof and one more input, `segwit_active`, which says whether segwit is active for the block.
Two things are left to the verifier and are not part of this procedure.
It has to check that the header in the proof belongs to the chain it accepts, and it has to derive `segwit_active` from the height of that header.
If `fold` or `extract` fails in any step, verification fails.

1. Parse the proof. Verification fails if the proof starts with neither `0x01` nor a version of -1 or -3, the depth is greater than 32, the `tx_count` of `wtxid_tree` is less than 1 or more than 16,666, `prove_coinbase` is neither `0x00` nor `0x01`, a compact size integer is not in its shortest form, the serialization of `coinbase_tx` is not valid, the data ends early, or bytes are left over.
2. Verification fails unless `coinbase_tx` has exactly one input and that input spends the null outpoint, which is 32 zero bytes followed by `0xffffffff`.
3. In format 1, and in format 2 with version -3, verification fails unless `fold(txid of coinbase_tx, coinbase_branch, 0)` equals the Merkle root in `header`. In format 2 with version -1:
    * Verification fails unless the `tx_count` of `txid_tree` is at least 1 and at most 16,666. The height `h` of the tree is the smallest integer for which 2 to the power of `h` is at least `tx_count`.
    * Compute `root, matches = extract(tx_count, hashes, flags, h)` for `txid_tree`. Verification fails unless `root` equals the Merkle root in `header` and the first of `matches` is position 0 with the txid of `coinbase_tx` as its leaf.
4. The block has a witness commitment if `segwit_active` is true and `coinbase_tx` has a commitment output.
5. If the block has a witness commitment, verification fails unless the witness of the coinbase input is exactly one item of 32 bytes. Otherwise, verification fails if `coinbase_tx` is serialized with witness data.
6. In format 1, for each entry, in order:
    * Verification fails if the position is not greater than the position of the previous entry, when there is one, or is not less than 2 to the power of `depth`.
    * If the block has a witness commitment, the leaf is `wtxid`, except at position 0, where the leaf is 32 zero bytes and verification fails unless `wtxid` equals the wtxid of `coinbase_tx`, which is `SHA256d` of its bytes in the proof. Verification fails unless `SHA256d(fold(leaf, branch, position) || witness reserved value)` equals the commitment hash.
    * Otherwise, verification fails if the position is 0, or if `fold(wtxid, branch, position)` does not equal the Merkle root in `header`.
7. In format 2:
    * Verification fails if the version is -3 and the block has no witness commitment, or if the version is -1 and the block has one.
    * If the block has a witness commitment, compute `root, matches = extract(tx_count, hashes, flags, h)` for `wtxid_tree`, where `h` is the length of `coinbase_branch`. Verification fails if `matches` is empty or has position 0 with a leaf other than 32 zero bytes, and unless `SHA256d(root || witness reserved value)` equals the commitment hash.
    * Otherwise, verification fails if `prove_coinbase` is `0x00` and the matches of step 3 are position 0 alone.

If no step fails, the proof is accepted.
The result is the block hash, which is `SHA256d(header)`, whether the block has a witness commitment, the txid of `coinbase_tx`, and the position and wtxid of each proven transaction.
In format 1 these are the entries.
In format 2, in a block with a witness commitment, they are the matches of `wtxid_tree`, with the wtxid of `coinbase_tx` at position 0.
In a block without one they are the matches of `txid_tree` other than position 0, together with position 0 and the wtxid of `coinbase_tx` if `prove_coinbase` is `0x01`.
Both are in increasing order of position.

For a block that follows the consensus rules, an accepted proof shows that:

* `coinbase_tx`, without its witness data, is the coinbase transaction of the block.
* For each proven transaction, the transaction at that position in the block has that wtxid. If the block has no witness commitment, none of its transactions has witness data and the wtxid is also the txid.
* If the block has a witness commitment and the proof proves at least one transaction, the witness of `coinbase_tx` is the one in the block. A format 1 proof without entries does not verify the witness reserved value.

A client that wants to check a transaction it already has computes the wtxid from the bytes it holds, witness included, and compares it with the wtxid in the result.

A proof does not show that the header is in the chain with the most work, or how many blocks were mined on top of it.
It also does not show how many transactions the block has: the depth of format 1 and the height of the trees of format 2 only bound that number, and a format 2 proof can pass with a `tx_count` other than the number of transactions in the block.
A verifier that knows the number of transactions in the block, such as a full node, may reject a format 2 proof whose `tx_count` differs from it.

### Building a proof

A prover builds the proof from the full block.
It proves the transactions in the witness tree if the block has a witness commitment, as defined in step 4, and in the transaction tree otherwise.

In format 1 each entry gets the branch of its transaction.
In a block without a witness commitment the coinbase transaction is not an entry, since `coinbase_branch` already proves it.

In format 2 the prover sets the version to -3 if the block has a witness commitment and to -1 otherwise.
With version -1 it builds `txid_tree` from the txids, with position 0 and the positions of the transactions it proves matched, and it sets `prove_coinbase` to `0x01` if the coinbase transaction is one of them.
With version -3 it builds `wtxid_tree` from the leaves of the witness tree, with the positions of the transactions it proves matched, and `coinbase_branch` is the branch of the coinbase txid, as in format 1.
In either tree `tx_count` is the number of transactions in the block, and the tree is built as in [BIP 37](bip-0037.mediawiki).
Starting at the root, it visits the nodes depth first, the left child before the right child, and appends one flag bit for each node it visits: 1 if the node is a leaf to be proven or has one below it, and 0 otherwise.
If the bit is 0 or the node is a leaf, it appends the hash of the node to `hashes` and does not visit the children.
Otherwise it visits the left child, and then the right child if `2 * pos + 1 < width(h - 1)`, as in `visit`.
The bits after the last flag bit are 0.
A format 2 proof proves at least one transaction.
A proof of the coinbase transaction alone is a format 1 proof without entries, or a format 2 proof that proves position 0.

## Rationale

### The header and the whole coinbase transaction

The header gives the verifier the Merkle root and the block hash.
The coinbase transaction is included in full because the commitment is the last output that matches the pattern and the reserved value is in its witness.

### Two formats

Format 1 gives each transaction its own branch.
Format 2 uses [BIP 37](bip-0037.mediawiki) partial trees in the two cases Anthony Towns described on bitcoin/bitcoin#32844[^partial-tree].
Without a witness commitment it's one tree with the coinbase transaction and the proven transactions, and Bitcoin Knots builds the same bytes when the coinbase transaction has no commitment output.
With one, the coinbase transaction has a plain branch, 39 to 42 bytes smaller than the second partial tree Knots uses there.
In block 976497 one transaction takes 1,424 bytes in format 1 and 1,431 in format 2, and ten take 5,492 and 4,333.

### Partial trees as in BIP 37

Like Bitcoin Core and Bitcoin Knots, this document writes the padding bits of the last flag byte as zeros and doesn't read them.
Requiring zeros would reject proofs they accept without making the encoding unique, because the transaction count isn't proven either.
The limit of 16,666 transactions is Bitcoin Core's for partial trees, the maximum block weight over the minimum transaction weight.

### One depth for all branches

The coinbase transaction fixes the depth: its branch has to reach the Merkle root, or with version -1 it's the leaf at position 0 of `txid_tree`, and the witness tree is read at that depth.
Otherwise an inner node could pass for a transaction, or a transaction for an inner node, which is the ambiguity of 64-byte transactions[^leaf-node].
With the depth fixed, 64-byte transactions don't have to be rejected, and faking the depth would take 224 bits of work[^zeros].
[BIP 54](bip-0054.md) wouldn't cover the witness tree, whose leaves hash the serialization with witness data.

### Rejecting a node equal to its left sibling

The last node of a level with an odd number of nodes is hashed with itself, so the branch of the last transaction also reaches the root from positions past the end of the block.
Block 481823 has seven such positions for its last transaction, at position 1695.
Lightning, for example, uses transaction positions in its short channel ids.
`fold` rejects a right-hand node equal to its left sibling, which every such position needs and no honest branch has, and `extract` keeps this rule of BIP 37, also when `tx_count` is larger than the real one.

### Segwit activation is an input

Miners added the commitment output months before segwit activated: 12 of 51 coinbase transactions sampled from height 436,000 to 481,000 have it, and all 42 sampled from 481,700 to 481,823.
Nodes only check the commitment from activation on, so before that it holds whatever the miner wrote.
In block 481823 it matches the witness tree with a zero reserved value, but no rule required that.

A verifier that picks the tree from the commitment output, as Bitcoin Knots and the Bitcoin Core and Electrum protocol drafts do, rejects these transactions or trusts a commitment no node checked.
Nor can it go by the coinbase witness, since a prover can drop it without changing the txid and present the transactions of a later block without their witnesses.
That's why `segwit_active` is an input, and the version of format 2 has to agree with step 4.

### The witness of the coinbase transaction

The coinbase transaction carries its witness exactly when the block has a witness commitment, which leaves it one valid encoding.
Its reserved value is tied to the block only through the commitment, so only a proof of at least one transaction covers it.

## Backward Compatibility

This document defines a new format and doesn't change the consensus rules or the P2P protocol.
Proofs of txids, such as those of [BIP 37](bip-0037.mediawiki) and `gettxoutproof`, aren't affected.

## Test Vectors

The directory [test_vectors](bip-witness-inclusion-proofs/test_vectors) has two files.
`valid.json` has 35 proofs that must be accepted, and `invalid.json` has 73 proofs that must be rejected, in both formats.
Each vector gives the serialized proof in hexadecimal and the value of `segwit_active` to verify it with.
The `expected` object of a valid vector is the result of the verification: `block_hash`, `has_witness_commitment`, `coinbase_txid` and the `entries`, each with a `position` and a `wtxid`.
The `error` field of an invalid vector names the first check that fails in the reference implementation, and other implementations only need to reject the proof.

The proofs are for mainnet blocks 1, 586, 481823, 481828, 484645, 489125 and 976497, for signet block 331464, and for synthetic blocks.
The transactions of the synthetic blocks aren't valid spends and their headers have no proof of work, which a verifier doesn't look at.
Some vectors use made-up trees: of depth 32 and 33 for format 1, where only the hashes on the proven paths exist, and of 16,666 and 16,667 leaves for format 2.
For the transactions in the fixtures of the Bitcoin Core draft[^core-draft], the format 1 proofs here have the same coinbase transactions and branches.

## Reference Implementation

[reference.py](bip-witness-inclusion-proofs/reference.py) builds and verifies proofs in both formats, in Python 3.9 or later, using only the standard library.
[run_test_vectors.py](bip-witness-inclusion-proofs/run_test_vectors.py) runs the test vectors against it, and [gen_test_vectors.py](bip-witness-inclusion-proofs/gen_test_vectors.py) regenerates them from the raw blocks.

## Acknowledgements

SomberNight described the contents of the proof and the checks a client makes in the discussion of Bitcoin Core pull request 32844.
Luke Dashjr wrote the implementation in that pull request, which Bitcoin Knots ships and whose layout format 2 follows in blocks without a witness commitment.
Sjors Provoost wrote the draft that continues it, and its choice of mainnet blocks is reused here.
Anthony Towns asked for the proofs to be documented in a BIP with test vectors, and described the two cases of format 2.

## Copyright

This BIP is licensed under the BSD 2-clause license.
The test vectors are also available under CC0-1.0, as the LICENSE file in their directory states.

[^request]: [bitcoin/bitcoin#32844](https://github.com/bitcoin/bitcoin/pull/32844) was opened at SomberNight's request.
[^partial-tree]: [Review comment](https://github.com/bitcoin/bitcoin/pull/32844#discussion_r2478855640) of 2025-10-30.
[^zeros]: Byte 4 of a transaction serialization is the number of inputs, which has to be 1, and bytes 5 to 36 are the hash of the previous output, which is all zeros for a coinbase transaction. Bytes 4 to 31 are in the first 32 bytes. Bitcoin Core's `IsBlockMutated` gives the same 224 bits for a 64-byte coinbase transaction.
[^knots]: The `prove_witness` option of `gettxoutproof` and the `verify_witness` option of `verifytxoutproof`, in the [release notes of Bitcoin Knots 29.1](https://github.com/bitcoinknots/bitcoin/releases/tag/v29.1.knots20250903).
[^core-draft]: [Sjors/bitcoin#116](https://github.com/Sjors/bitcoin/pull/116), which continues [bitcoin/bitcoin#32844](https://github.com/bitcoin/bitcoin/pull/32844).
[^electrum]: [spesmilo/electrum-protocol#16](https://github.com/spesmilo/electrum-protocol/pull/16).
[^electrs]: [Blockstream/electrs#235](https://github.com/Blockstream/electrs/pull/235).
[^bob]: [contracts/src/utils/WitnessTx.sol](https://github.com/bob-collective/bob/blob/15d6e7c0dfebbd07a391069f55edef242c99f4c9/contracts/src/utils/WitnessTx.sol) in the BOB repository.
[^advisory]: In August 2026 the ordspv project published [an advisory](https://github.com/ordspv/ordspv/blob/f449d2fc57d3f51fe2bdfb3610d16229d2030992/docs/advisories/2026-08-04-verification-defects-0.2.x.md) about three defects in its own proof verification.
[^leaf-node]: Sergio Demian Lerner, [Leaf-Node weakness in Bitcoin Merkle Tree Design](https://bitslog.com/2018/06/09/leaf-node-weakness-in-bitcoin-merkle-tree-design/), 2018.
