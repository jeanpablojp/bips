# P2MR PSBTs for parser and wallet checks

These are the PSBTs that the Rationale of the [BIP](../bip-p2mr-psbt.mediawiki) refers to. They carry P2MR data in the fields of BIP 371 and in field types that no parser knows.

## Files

- `psbts.json` is a JSON array. Each object has the `name` of a PSBT, a `description` of what it carries and the `psbt` in base64.
- `make_psbts.py` writes `psbts.json`. With `--check` it fails if the file is not what it would write.

Most of the PSBTs come from the valid spends in the [spend vectors of BIP 360](../bip-0360/ref-impl/common/tests/data/p2mr_spending.json), as of bitcoin/bips commit `79c931ea`. Before it writes anything, the script checks the control block and the leaf hash of every vector against the vector file and the Merkle root against the output it spends, then parses the fields back and rebuilds the witness from them.

Types 0x40 and 0x41 aren't in the registry. They stand in for `PSBT_IN_P2MR_LEAF_SCRIPT` and `PSBT_IN_P2MR_SCRIPT_SIG` until the fields have numbers, with the same keydata and valuedata.

The signatures of the PSBTs whose names start with `key`, `cosign` or `sighash` are placeholders, and those of the `v2` PSBTs are the signatures of the vectors, which were made for another transaction.

## Running them

- To see how a parser reads a PSBT, decode it, for example with `decodepsbt` in Bitcoin Core.
- `utxoupdatepsbt` in Bitcoin Core checks the signatures of a PSBT without a wallet.
- For the wallet check, import `wpkh(cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v)#pdry7alk` into a blank Bitcoin Core wallet on regtest and run `walletprocesspsbt` on the `cosign` PSBTs. Input 0 of each spends an output of that key.
