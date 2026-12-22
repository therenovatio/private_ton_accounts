# Version-0 prototype

**This is an unaudited experiment. Do not use it with real funds.** The trusted setup is a throwaway: whoever runs it could forge proofs.

The prototype answers two questions:

1. **How big is the spending circuit, and how long does proving take?** With a tree of depth 20, it has 1,374,780 constraints with SHA-256 tree nodes and 184,489 with Poseidon tree nodes. On a laptop, the Poseidon version takes 0.38 s for the witness and 0.36 s for the proof. The full-depth SHA-256 version was not proven.
2. **How much gas does on-chain verification cost?** 101,230 gas, which is about a tenth of TON's limit of 1,000,000 gas per transaction. This does not depend on the tree.

It contains a circuit, a reference implementation, a Groth16 verifier for TON and a small harness contract for measuring gas. The repository also contains the version 0 wallet contract, which [wallet.md](wallet.md) describes, and the version 0 registry with its two circuits, which [registry.md](registry.md) describes. It does not contain an indexer, a batch prover service or a user interface. [design.md](design.md) describes the full system.

## Run it

You need:

- Node.js 24 with npm (tested with 24.21.0). npm warns that `export-ton-verifier` asks for exactly 24.22.1. It worked with 24.21.0.
- [circom](https://docs.circom.io/getting-started/installation/) 2.2.3, which needs Rust: `cargo install --locked --git https://github.com/iden3/circom.git --tag v2.2.3 circom`
- About 8 GB of free memory to compile the largest circuit, and about 2 GB of disk space.

```bash
npm ci --ignore-scripts
npm run build              # compile all seven circuits, about 2 minutes
npm run test:circuit       # no trusted setup needed, about 1.5 minutes
npm run setup              # throwaway setup for poseidon_d20, about 30 minutes, once
npm test                   # all tests, including those of the wallet and the registry
npm run fetch-rapidsnark   # optional: faster prover, checksum verified
npm run setup -- sha256_d1 # optional: reuses the first setup, about 1.5 minutes
npm run measure            # all numbers in this document except memory use
```

If you skip `npm run setup`, the first `npm test` or `npm run measure` runs it.

These commands take a circuit name and use `poseidon_d20` by default:

```bash
npm run prove -- poseidon_d20            # witness and proof for dummy secrets
npm run verify -- poseidon_d20           # check that proof off-chain
npm run export-verifier -- poseidon_d20  # write the Tolk verifier
```

| Circuit | Node hash | Depth | Purpose |
| --- | --- | --- | --- |
| `sha256_d1` | SHA-256 | 1 | Largest SHA-256 tree that fits the same 2^18 setup as `poseidon_d20` |
| `sha256_d2`, `poseidon_d2` | each | 2 | Fast tests |
| `sha256_d20`, `poseidon_d20` | each | 20 | Full size, about one million slots |

The commands also accept `approval` and `batch_d20_n2`, the circuits of the [registry](registry.md#circuits).

**A changed circuit needs a new setup.** The keys belong to the exact constraints that they were made from. The old keys would still accept proofs that a fixed circuit forbids. The setup therefore records a hash of the constraints. The tests and `npm run export-verifier` repeat the second part of the setup if the circuit has changed. New keys also mean a new verifier, and therefore a new wallet or a new [registry](registry.md#circuits). Contracts that are already deployed keep the old one.

All generated files go to `build/`, which git ignores. This includes the verifier contract, because it depends on the random local setup and contains GPL template code (see [Licences](#licences)).

## Measurements

Machine: Apple M2 Max, 12 cores, 32 GB RAM, macOS. Node 24.21.0, circom 2.2.3 with `--O2`, snarkjs 0.8.1, rapidsnark 0.1.0, Tolk 1.5.0, TON sandbox 0.45.0. Times are medians of three runs.

### Circuit size

| Circuit | Constraints | Setup size needed |
| --- | ---: | ---: |
| `sha256_d1` | 238,669 | 2^18 |
| `sha256_d2` | 298,463 | 2^19 |
| `sha256_d20` | 1,374,780 | 2^21 |
| `poseidon_d2` | 180,108 | 2^18 |
| `poseidon_d20` | 184,489 | 2^18 |

One tree level costs about 59,800 constraints with SHA-256 and about 243 with Poseidon. The hashes outside the tree cost about 180,000 in both cases, so with Poseidon nodes the tree is almost free.

### Proving time

| Circuit | Witness (WebAssembly) | Proof, snarkjs | Proof, rapidsnark | Proven? |
| --- | ---: | ---: | ---: | --- |
| `poseidon_d20` | 0.38 s | 3.51 s | 0.36 s | Yes |
| `sha256_d1` | 0.49 s | 2.82 s | 0.35 s | Yes |
| `sha256_d2` | 0.61 s | – | – | Witness only |
| `sha256_d20` | 2.75 s | – | – | Witness only |

The full-depth SHA-256 circuit needs a setup eight times larger. If proving time grows in proportion, rapidsnark would need about 2.5 to 3 s for it on this machine. **This is an estimate, not a measurement.**

In a single run, rapidsnark used about 0.3 GB of memory and snarkjs about 1.7 GB. The proving key is 146 MB for `poseidon_d20` and 182 MB for `sha256_d1`.

### Setup time

The 2^18 setup took 1,835 s (31 minutes) for the part that all circuits of that size share. Tests ran on the same machine for part of that time, so it may be faster on an idle one. The part for each circuit took 75 s for `poseidon_d20` and 88 s for `sha256_d1`.

A local 2^21 setup would probably take several hours, so it was not attempted. The [snarkjs README](https://github.com/iden3/snarkjs#7-prepare-phase-2) links prepared BLS12-381 files from a public ceremony that would replace the long part. They were not used here, because version 0 was limited to a local setup.

### On-chain cost

| Item | Value |
| --- | ---: |
| Gas for a valid proof, whole compute phase | 101,230 |
| Proof size, compressed | 192 bytes |
| Message body with root, commitment, payment hash and proof | 316 bytes |

The gas covers reading the message, recomputing the public input and verifying the proof, including the check that the proof's points are valid. It was measured in the local TON sandbox, not on testnet or mainnet. [design.md](design.md#ton-limits-that-shape-the-design) lists 104,594 gas for the verifier alone. That run used the generated contract unchanged, including its own message handler, which the harness replaces with a cheaper message format. Both proven circuits cost the same, because the verifier only sees one public input.

### Not measured

- Proving on a phone, or in a browser.
- Proving the SHA-256 circuit at depth 2 or 20.
- Anything on testnet or mainnet.

## Byte layouts

Everything here is needed to write a compatible implementation. `||` joins bytes. All integers are big-endian.

A **tag** is the ASCII text, padded on the right with zero bytes to exactly 16 bytes. For example, `paa.key.v0` becomes `7061612e6b65792e7630000000000000`.

| Value | SHA-256 input | Length |
| --- | --- | ---: |
| `walletCommitment` | `tag("paa.wallet.v0")` (16) \|\| `walletSalt` (32) \|\| `slotIndex` as uint32 (4) | 52 bytes |
| `keyCommit` | `tag("paa.key.v0")` (16) \|\| `sk` (32) | 48 bytes |
| `leaf` | `tag("paa.leaf.v0")` (16) \|\| `policySalt` (32) \|\| `schemeId` (1) \|\| `keyCommit` (32) | 81 bytes |
| SHA-256 tree node | `tag("paa.node.v0")` (16) \|\| `left` (32) \|\| `right` (32) | 80 bytes |
| `pubHash`, before truncation | `root` (32) \|\| `walletCommitment` (32) \|\| `paymentHash` (32), no tag | 96 bytes |

- These are ordinary SHA-256 calls with the standard padding. The outputs are 32 bytes and are never shortened, except for `pubHash`.
- `schemeId` is always 0 in this version: the key is a hash preimage.
- `pubHash` is the 32-byte SHA-256 output read as an integer, with the top three bits set to zero. That leaves 253 bits, which is always below the BLS12-381 scalar field modulus. It is the only public input.
- `paymentHash` is an opaque 32-byte value for the circuit and the harness. [wallet.md](wallet.md#paymenthash) defines how the wallet computes it from a payment.

### Merkle tree

The tree has a fixed depth `D` between 1 and 32, and `slotIndex` is below `2^D`. An empty slot has a leaf of 32 zero bytes.

Level 0 is the leaf level. Bit `i` of `slotIndex`, counted from the least significant bit, gives the side at level `i`: 0 means that the node on the path is the left child, 1 means the right child. Siblings are listed from the leaf level to the top.

With **SHA-256** nodes, the leaf enters the tree unchanged and the root is the top node.

With **Poseidon** nodes, every node is an element of the BLS12-381 scalar field:

- `node(left, right)` is the first element of `permute([0, left, right])`.
- A 32-byte leaf enters the tree as `node(first 16 bytes, last 16 bytes)`, both read as integers. This also applies to empty slots.
- The root is the top node as a 32-byte integer. The circuit accepts only the encoding below the field modulus.

`permute` is the instance `poseidonperm_x5_255_3` published by the Poseidon authors: width 3, power 5, 8 full rounds and 57 partial rounds.

### Circuit inputs

All 256-bit values are arrays of 256 bits, starting with the most significant bit of the first byte. `slotIndex` is a number. A Poseidon sibling is an array with one field element.

### Harness message

| Field | Size |
| --- | ---: |
| Opcode `0x50414130` | 32 bits |
| `root`, `walletCommitment`, `paymentHash` | 256 bits each |
| Reference to a cell with proof points A and C, compressed | 384 bits each |
| Reference from that cell to a cell with proof point B, compressed | 768 bits |

The contract stops with exit code 400 if the proof does not match. It stops with exit code 258 if a proof point is not a valid compressed point, is the point at infinity or is outside the prime-order subgroup.

### Test vectors

These use dummy secrets that count upwards, so that a wrong byte order changes the result. `count(n)` is the 32 bytes `n`, `n+1`, … `n+31`.

| Owner | Slot at depth 2 | Slot at depth 20 | `policySalt` | `sk` |
| --- | ---: | ---: | --- | --- |
| The wallet's owner | 2 | `0xa5c36` | `count(0x20)` | `count(0x40)` |
| Neighbour | 3 | `0xa5c37` | `count(0xc0)` | `count(0xe0)` |
| Someone else | 1 | 1 | `count(0x80)` | `count(0xa0)` |

All other slots are empty. The wallet has `walletSalt` = `count(0x00)`, and the payment has `paymentHash` = `count(0x71)`. In the listing, `d` is the tree depth: the wallet commitment depends on it here only because the slot does.

```
keyCommit               79a97de803f4920dcfebe1a680f703d0e58d7c7ac904e045e6d3ed73541aa577
leaf of the slot        d2b94a68e7c81f0fff0c7d428d7a2ab6bcf1b8c975e5a4eab56d3af3e87e58f3
walletCommitment, d=2   fbae1ebd5a95c95016e9460c96e85b6ace3f38f89968569f89838ca494f1a996
walletCommitment, d=20  a61db0950f6fe6a6eb51103101f329393cd3bdbd09680aa89d8fb2b38baadf07

SHA-256 nodes, depth 2
root                    c4bb275f38d1b27034557962d22d21dc612bc7790754ee7eb75f50b90c66e7f1
pubHash                 1c35396d516d3ec57988d0cf8c92b90f7addd6bab74c0c3bd27de1ba291251bc

SHA-256 nodes, depth 20
root                    961c596db6a8b56ce906fbcc837a7e674eceacf3d32f81c5675f7db6c3edfa17
pubHash                 0a9c172c7a52fcf791c2db5654fd3aac764c8b3f755ae1684d5321380a701868

Poseidon nodes, depth 2
root                    3bc1837f07cc6571d89af4cf34fd3099fec0bfa2807fee9943394cd57000323b
pubHash                 0b07816295e2dd097fcb4e16eecc78c71740ed8062fa9b56a73e702d2fed2204

Poseidon nodes, depth 20
root                    4131ae5ed35fe4092064ddb6d3e4ec022910a81638cfb5c3f1383a9c0457206b
pubHash                 138ca4468c443b2b114542c6ddfa5acb824e338a375e81f531f53b2f5f2a63aa
```

`npm run test:circuit` fails if this listing is out of date. The SHA-256 vectors were also computed with a separate Python script. The Poseidon roots come from the reference implementation and are checked against the circuit only.

## Design notes

**Poseidon parameters.** The Poseidon in circomlib has constants for a different curve, BN254, and still compiles for BLS12-381 without a warning. This project therefore generates its constants with the generator in `@noble/curves`. A test checks the permutation against the [test vector published by the Poseidon authors](https://extgit.isec.tugraz.at/krypto/hadeshash/-/blob/master/code/test_vectors.txt). The npm package `poseidon-bls12381-circom` was not used, because it has 56 partial rounds at this width instead of the authors' 57. Its safety was not analysed.

**Test tools.** The contract tests use `@ton/tolk-js` and `@ton/sandbox`, the libraries that Blueprint is built on. Acton 1.2.1 also compiles the harness. The npm libraries fit better here, because the tests create a new proof with snarkjs on every run, and Acton tests are written in Tolk and would need stored proofs. The versions are also pinned with the other packages. The Blueprint command-line tool was not needed.

**What the tests cover.** The circuit tests compare the circuit with the reference implementation. They reject a wrong key, salt, slot, sibling or payment hash, input values that are not bits, and an attempt by the owner of one slot to spend from a wallet that points to another. Each test names the constraint that must fail, so it cannot pass because of a later one.

Two kinds of test look for missing constraints. One changes each value in a valid witness, one at a time, and checks that a constraint fails. The other acts as a dishonest prover: it replaces the only value in `circuits/` that a prover may choose freely, the bits of the Poseidon root, with a lie. Neither proves that the circuit is sound.

The contract tests check a real proof, changed inputs, malformed proof points and the truncation of `pubHash`.

## Known limitations

- Nothing here has been audited or formally verified, including the circuit, the generated verifier and the tools.
- The setup has one contributor and is not secure. A real deployment needs a ceremony with many contributors.
- The harness trusts its caller for the root, commitment and payment hash. It has no replay protection. A real wallet must take these values from its own state and the registry.
- Anyone can turn a valid Groth16 proof into a different valid proof for the same payment. A wallet must prevent replays with its payment counter, never by remembering proofs.
- The secret key must be on the device that creates the proof. A hardware wallet cannot be used.
- Groth16 would not survive a large quantum computer. The commitments use SHA-256 so that they can outlive the proof system.
- The scripts do not erase secrets from memory or disk. The witness file in `build/` contains every secret, so use only the dummy values.

## Licences

This is a technical summary, not legal advice. The licences were read from each package or public repository on 22 December 2026. This repository itself is licensed under GPL-3.0-only (see [LICENSE](../LICENSE)).

| Tool | Version | Licence | Is its code in this repository? |
| --- | --- | --- | --- |
| export-ton-verifier | 3.1.0 | GPL-3.0-or-later | No. Its output is written to `build/` |
| circom | 2.2.3 | GPL-3.0 | No |
| circomlib | 2.0.5 | npm package: GPL-3.0. Its repository changed to LGPL-3.0 in January 2025, after this release | No, but the circuits include its SHA-256, `Num2Bits` and comparator templates |
| snarkjs, r1csfile | 0.8.1, 0.0.49 | GPL-3.0 | No |
| rapidsnark (optional) | 0.1.0 | LGPL-3.0 | No |
| @noble/curves | 2.5.1 | MIT | Only the constants it generated |
| @ton/core, @ton/crypto, @ton/sandbox, @ton/tolk-js | see `package.json` | MIT | No |
| [Wallet V5](https://github.com/ton-blockchain/wallet-contract-v5) | `main` branch, read on 22 December 2026 | MIT | Yes. `checkOutList` in `contracts/wallet.tolk` is adapted from it. See [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) |

The generated verifier is mostly text from the GPL template of export-ton-verifier, and the package states no exception for generated code. The package also says that it contains code derived from snarkjs. Treat the verifier, and any contract compiled with it, as GPL-3.0-or-later. `contracts/harness.tolk`, `contracts/wallet.tolk` and `contracts/registry.tolk` were written for this project but import such verifiers. The circuits likewise build on circomlib.

Keeping the generated files out of git avoids publishing that code here. It does not remove the obligations for someone who distributes the compiled circuit or contract. This repository uses GPL-3.0 for that reason. A different licence may require replacing the verifier template and the circomlib circuits.
