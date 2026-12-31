# P2MR PSBTs for parser, wallet and signer checks

These are the PSBTs that the Rationale of the [BIP](../bip-p2mr-psbt.mediawiki) refers to. Except for `owner_taproot_leaf`, a Taproot control, they carry P2MR data in the fields of BIP 371 and in unassigned field types.

## Files

- `psbts.json` is a JSON array. Each object has the `name` of a PSBT, a `description` of what it carries and the `psbt` in base64.
- `make_psbts.py` writes `psbts.json`. With `--check` it fails if the file is not what it would write.

Most of the PSBTs come from the valid spends in the [spend vectors of BIP 360](../bip-0360/ref-impl/common/tests/data/p2mr_spending.json), as of bitcoin/bips commit `79c931ea`. Before it writes anything, the script checks the control block and the leaf hash of every vector against the vector file and the Merkle root against the output it spends, then parses the fields back and rebuilds the witness from them.

Types 0x40, 0x41 and 0x42 aren't in the registry. They stand in for the five fields of the BIP until those have numbers, with the same keydata and valuedata. In an input map they are `PSBT_IN_P2MR_LEAF_SCRIPT`, `PSBT_IN_P2MR_SCRIPT_SIG` and `PSBT_IN_P2MR_BIP32_DERIVATION`, and in an output map 0x40 and 0x41 are `PSBT_OUT_P2MR_TREE` and `PSBT_OUT_P2MR_BIP32_DERIVATION`.

The signatures of the PSBTs whose names start with `key` or `cosign` are placeholders, and those of the `v2` PSBTs are the signatures of the vectors, which were made for another transaction. The `owner` PSBTs have no signatures.

## Running them

- To see how a parser reads a PSBT, decode it, for example with `decodepsbt` in Bitcoin Core or `Psbt::deserialize` in rust-bitcoin.
- Since version 30.0, `utxoupdatepsbt` in Bitcoin Core compares the sighash type of each signature in a PSBT with the one it expects for the input, without a wallet.
- For the wallet check, import `wpkh(cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v)#pdry7alk` into a blank Bitcoin Core wallet on regtest and run `walletprocesspsbt` on the `cosign` PSBTs. Input 0 of each spends an output of that key.
- For the signer check, sign the `owner` PSBTs with a wallet or a library that has the key of `tr(tprv8ZgxMBicQKsPe5YMU9gHen4Ez3ApihUfykaqUorj9t6FDqy3nP6eoXiAo2ssvpAjoLroQxHqr3R5nE3a5dU3DHTjTgJDd7zrbniJr6nrCzd/86h/1h/0h/0/*)#vak0p2pv`, for example with `Wallet::sign` in BDK and `trust_witness_utxo` set, and compare the fields of input 1 before and after. Input 0 of each spends the output of index 0 of that descriptor, and the leaf of input 1 is `<key> OP_CHECKSIG` with its key of index 1.
