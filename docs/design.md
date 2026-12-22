# Private account abstraction on TON: system design

Version 0, 22 December 2026.

One hidden policy controls many TON wallets, and nothing on-chain states that they share an owner. The concept is Vitalik Buterin's, published for Ethereum on 22 December 2026. This document adapts it to TON.

**This is an unaudited experiment. Do not use it to hold real funds.** The full system described here has not been built. The circuits, a wallet and a registry exist and run in a local sandbox. [prototype.md](prototype.md) covers the spending circuit, how to run everything and the measurements, [wallet.md](wallet.md) the wallet, and [registry.md](registry.md) the registry with its two circuits.

How to read the numbers:

- **Measured** means that someone ran it. Unless the text says otherwise, the run was in a local TON sandbox, not on mainnet.
- **Estimate** means that the number was calculated from other numbers or assumptions.
- **Unverified** means that nobody has tested the statement for this project.

## Contents

1. [Terms](#terms)
2. [Origin and credit](#origin-and-credit)
3. [Architecture](#architecture)
4. [Secrets and stored data](#secrets-and-stored-data)
5. [What the proofs show](#what-the-proofs-show)
6. [Flows](#flows)
7. [The registry](#the-registry)
8. [Post-quantum security: open TODO](#post-quantum-security-open-todo)
9. [Security and privacy](#security-and-privacy)
10. [TON limits that shape the design](#ton-limits-that-shape-the-design)
11. [Comparison with Wallet V5](#comparison-with-wallet-v5)
12. [First version](#first-version)
13. [Open questions](#open-questions)
14. [Licences of the tools](#licences-of-the-tools)
15. [Sources](#sources)

## Terms

| Term | Meaning |
| --- | --- |
| Policy | The rule that decides who may spend. In version 0 it is "whoever knows this secret key". |
| Registry | One contract, shared by all users, that commits to everyone's policies. |
| Slot | A numbered position in the registry. Each policy occupies one slot. |
| Leaf | The hash stored in a slot. It hides the policy. |
| Merkle tree, root | A tree of hashes over all leaves. The root is the single hash at the top, and it commits to every leaf. |
| Commitment | A hash that fixes a value without showing it. |
| Salt | A random value that is hashed together with other data, so that nobody can guess the data from the hash. |
| Zero-knowledge proof | A short message that shows a statement is true without showing why. |
| Groth16 | The proof system used in version 0. Its proofs are small and cheap to check, but each circuit needs a trusted setup. |
| Circuit | The fixed set of equations that a proof is about. Its size is counted in constraints, and more constraints mean slower proving. |
| Trusted setup | A one-time procedure that creates the proving and verification keys. Anyone who keeps its secret values can forge proofs. |
| Gas key | An ordinary Ed25519 key, one per wallet, that may only make the wallet pay for processing a message. |
| Exit key | A hash-based key, one per wallet, that can take a wallet out of the Groth16 system. |
| Sandbox | A local program that runs TON contracts without a network. |
| Action list | The list of messages that a payment sends, in the format that TON's virtual machine uses for its output actions. |
| GRAM | TON's native coin. |

## Origin and credit

The core idea is [Vitalik Buterin's "Private account abstraction"](https://ethresear.ch/t/private-account-abstraction/26517). He [announced it on X](https://x.com/VitalikButerin/status/2135383223748407527) as joint work with @ncsgy. A [draft ERC](https://github.com/ethereum/ERCs/pull/2413), opened the same day, holds most of the detail. Neither author has reviewed or endorsed this TON version.

The Ethereum proposal cannot be deployed today either. It needs protocol changes that are still drafts, and the proof scheme it relies on is [marked as reserved](https://eips.ethereum.org/EIPS/eip-8288).

This version keeps the central idea: a changeable policy lives apart from the wallets, and each wallet points to it through a salted hash. It differs in many other ways.

| Topic | Ethereum proposal | This TON design | Effect of the difference |
| --- | --- | --- | --- |
| Where policies live | A policy store contract with one entry per policy | A registry contract that stores a Merkle root | **Added:** an indexer must rebuild the tree so that users can create proofs |
| Updating policies | Each entry has its own counter, so users do not affect each other | All users share one root | **Added:** updates compete for the same root, which needs the queue described [below](#the-registry) |
| First use | The location doubles as the default policy, so no registration is needed | The user must register a leaf first | **Dropped:** use without registration. Registering is public and costs a fee |
| Kinds of policy | Arbitrary programs, run by a proof-friendly virtual machine called leanVM | A fixed list of schemes, one in version 0 | **Dropped:** arbitrary policies. A new kind needs a new circuit, setup and verification key |
| Stricter rules for changing a policy than for spending | Supported | Not in version 0 | **Dropped** for now |
| Proof system | Hash-based proofs, combined for a whole block through [EIP-8288](https://eips.ethereum.org/EIPS/eip-8288) | Groth16 on the BLS12-381 curve, checked by each wallet | **Added:** a trusted setup. **Dropped:** combining proofs |
| Quantum-safe | The authors of the draft claim it | No | **Dropped** for now. See the [open TODO](#post-quantum-security-open-todo) |
| Which state a proof refers to | A recent Ethereum state root | A recent root of the registry, confirmed by the registry | **Added:** an extra message through the registry |
| Who pays for gas | The account, authorised by the proof itself through [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) | The wallet, authorised by a gas key, or any sender | **Added:** a gas key for each wallet |
| Fallback | A public path that reveals the salt and the location, meant for users who miss a change of Ethereum's state tree | A separate exit key for each wallet, meant for a broken proof system | Different purpose and different mechanism |
| Scope | Accounts and private notes, including on layer 2 | TON wallets only | **Dropped:** other account types |
| Protocol upgrade needed | Yes | None identified so far | Can be tested on TON as it is today |

Both designs share one limitation. A replaced policy can still spend until the old root expires.

## Architecture

The user's device does the private work, and the contracts check the result. Everyone uses the same registry, so using it does not by itself show which wallets belong together.

```
  USER'S DEVICE                                    INDEXER (anyone can run one)
  keeps secrets and salts   <---- tree data -----  rebuilds the policy tree
  creates the proofs                               holds no secrets
        |                                                     ^
        | payment + proof                                     | public leaves
        |                                                     | and updates
========|=====================  TON  =========================|=============
        |                                                     |
        |  path A: signed by the gas key                      |
        +-------------------> WALLET                          |
        |                       |  pays gas,                  |
        |                       |  forwards payload           |
        |                       v                             |
        |                     POLICY REGISTRY  ---------------+
        +-------------------> root, recent checkpoints, queue
           path B: a relayer    |
           or any sender        |  "this root is recent" + payload
           pays gas             v
                              WALLET
                                checks the proof, then pays
```

Wallets of one owner have different salts, gas keys and exit keys. No contract stores a link between them.

### Components

No server can move money. Funds depend on the contracts, the proof system, its trusted setup and the user's own secrets.

| Component | Runs | Job | If it fails |
| --- | --- | --- | --- |
| Wallet contract | On-chain | Holds funds, checks proofs, blocks replays, sends the approved messages | Funds are at risk, so it needs an audit |
| Policy registry | On-chain | Holds the current root, recent roots and the update queue. Confirms that a root is recent | Every wallet is affected. It has no admin and no upgrades, and it never holds user funds |
| Prover | User's device | Creates the proofs from the user's secrets | The user cannot spend by proof until it works again |
| Indexer | Any server | Rebuilds the tree from public registry transactions | Anyone can run another one from chain data |
| Batch prover | Any server | Proves that a group of queued updates was applied correctly, and earns a reward | Policy changes wait until someone else does it |
| Relayer (optional) | Any server | Sends payments through the registry and pays the gas | The user sends the payment directly |

### Decisions for version 0

| Decision | Choice | Reason |
| --- | --- | --- |
| Proof system | Groth16 on BLS12-381, circuits in Circom 2, snarkjs tools, a Tolk verifier generated from the verification key | TON's virtual machine (TVM) has instructions for this curve, and the tools exist today |
| Trusted setup | Local and throwaway | Enough for development. It must never be used in production |
| Hash for long-lived commitments | SHA-256 with domain tags and 256-bit salts | It stays usable after a change of proof system, and TVM computes it cheaply |
| Hash inside the Merkle tree | Poseidon for the internal nodes, at depth 20. The leaves are SHA-256 | See [below](#sha-256-or-poseidon-inside-the-tree). The leaves are public, so a later registry can rebuild the tree with another hash |
| Policy signature | Knowledge of a secret whose hash is in the policy | See [below](#why-the-policy-key-is-a-hash-preimage) |
| Public input | One hash of all public values | See [below](#one-public-input) |
| Proof-system changes | Stored per wallet, and only that wallet's owner may ever change them. Version 0 cannot change them at all | A switch for the whole registry would give someone power over all funds |
| Wallet contract | A new contract in Tolk that reuses the action-list format of Wallet V5. It is not compatible with Wallet V5 | See [Comparison with Wallet V5](#comparison-with-wallet-v5) |
| Extensions | None. A proof cannot change the wallet code or the verifier either | An extension could move funds without a proof |

## Secrets and stored data

| Secret | Used for | Can it be replaced? |
| --- | --- | --- |
| Signing secret, `sk` | Approving payments and policy changes | Yes, with one policy change for all wallets |
| Policy salt, `policySalt` | Hiding the policy inside its leaf | It must be new for every policy change |
| Privacy secret | Deriving each wallet's salt and gas key | No. It stays the same for the life of the wallets |
| Exit secret | Deriving each wallet's exit key | Not in version 0, because the exit key is part of the wallet address |

The user must back up all four, together with the slot number. The policy salt must be backed up again after every policy change. Losing the signing secret or the policy salt blocks normal spending from every wallet, and then only the exit keys could recover the funds. **The exit path does not exist in version 0**, so in version 0 such a loss locks the funds.

Values derived from the privacy secret and the exit secret must come from a hash-based key derivation function with a separate label for each purpose and wallet. Additive key derivation, where one public key can be computed from another, must not be used. It could link wallets, and one broken key could expose others.

In the full design, the exit secret can move funds without a proof. Keep it offline and apart from the other secrets, even though version 0 cannot use it yet.

### Commitments

```
walletCommitment = SHA-256("paa.wallet.v0" tag || walletSalt || slotIndex)
keyCommit        = SHA-256("paa.key.v0" tag    || sk)
policy           = schemeId (8 bits) || keyCommit (256 bits)
leaf             = SHA-256("paa.leaf.v0" tag   || policySalt || policy)
```

`walletSalt`, `policySalt` and `sk` are random 256-bit values. The slot number is easy to guess, so the privacy of a wallet depends on the full randomness of its salt. The tag encoding, the width of `slotIndex` and the padding are defined only in [prototype.md](prototype.md).

These hashes must never be shortened. The leaf and the wallet commitment are the values that have to outlive the proof system. The hash inside the tree does not have to.

### Contract state

| Contract | State |
| --- | --- |
| Wallet | Format version, wallet commitment, registry address, gas public key, gas counter, payment counter, proof-system id, verification-key hash, exit-key commitment, exit counter, flag for "Groth16 disabled". [wallet.md](wallet.md) gives the storage layout that version 0 uses |
| Registry | Current tree root, recent checkpoints with expiry times, next free slot, start and end of the queue as two hashes, one hash for each waiting entry, used approvals that have not expired, fixed parameters. [registry.md](registry.md#storage) gives the layout |

The proof-system id, the verification-key hash, the exit-key commitment and the "Groth16 disabled" flag are reserved for the [post-quantum plan](#post-quantum-security-open-todo). Version 0 stores them in the initial data, but it has no exit path and rejects a message that asks for one.

The wallet address is derived from its code and initial data, so it can receive funds before it is deployed. The sender must use a non-bounceable transfer, or the funds are returned. The initial data contains the exit-key commitment, which means that even funds received before deployment are covered by it. The user must be able to rebuild this initial data from the backup.

## What the proofs show

Three circuits are needed: one for spending, one for approving a policy change and one for applying a batch of queued changes. All three exist. [prototype.md](prototype.md) defines the first one, and [registry.md](registry.md#circuits) the other two.

### Spending circuit

The spending proof shows that the wallet's hidden pointer leads to a policy in the registry, and that the policy approved this exact payment.

| Known to the contract | Hidden inside the proof |
| --- | --- |
| Registry root | Slot number and Merkle path |
| Wallet commitment | Wallet salt |
| Payment hash | Policy, policy salt and signing secret |

The circuit checks five statements:

1. The wallet commitment is the hash of the wallet salt and the slot number.
2. The key commitment is the hash of the signing secret.
3. The leaf is the hash of the policy salt and the policy, and the policy has scheme 0 and this key commitment.
4. The leaf is in the tree at that slot, under the given root.
5. The public input is the correct hash of the root, the wallet commitment and the payment hash.

Statements 1 and 3 together mean that a thief needs the wallet salt as well as the signing secret, the policy salt and the slot number.

### One public input

```
pubHash = SHA-256(root || walletCommitment || paymentHash), top bits dropped to 253 bits
```

The wallet recomputes `pubHash` from values it knows and passes it to the verifier. The circuit recomputes it from its own inputs.

A public input must be smaller than the scalar order of BLS12-381, which is about 2^255. A raw 256-bit hash can be larger, and the generated verifier then rejects it. Passing three 256-bit values would mean splitting each of them. One 253-bit hash avoids that and gives every circuit the same simple interface. The price is extra hashing inside the circuit. Gas was not the main reason: a bare verifier measured 104,594 gas with one input and 113,146 with three.

### Payment hash

The circuit treats `paymentHash` as an opaque 256-bit value. The wallet computes it on-chain. It is the TON cell representation hash, which is a SHA-256 hash, of one cell that holds:

- a domain tag,
- the network global id,
- the wallet's own address,
- the payment counter,
- the expiry time (`valid_until`),
- the kind of action, which is either a payment or a gas-key change,
- the proof-system id,
- the verification-key hash,
- the minimum balance for this payment and a reference to the action list, or, for a gas-key change, the new gas key.

The exact bit layout is defined in [wallet.md](wallet.md). A proof therefore cannot be reused for another wallet, network, payment or proof system.

The action list uses the format of TON's own output actions, as [Wallet V5](#comparison-with-wallet-v5) does. Every entry must be an action that sends a message, and there may be at most 255 entries. The messages themselves are not restricted: they can be GRAM transfers, jetton and NFT transfers, contract calls, or deployments that carry the new contract's initial code and data.

### Why the policy key is a hash preimage

In version 0 (`schemeId` 0), the proof shows knowledge of a secret `sk` whose hash is in the policy. The payment hash is bound into the same proof. The proof itself therefore acts as the signature. This construction is called a signature of knowledge.

| Alternative | Why it was not chosen |
| --- | --- |
| Ed25519, TON's usual signature | An existing, unaudited Circom version needs 2,564,061 constraints and a 1.6 GB proving key. Its published proving time is about 6 seconds on a server |
| EdDSA on a curve that fits BLS12-381 | It would probably be small. A comparable circuit for another curve has 4,217 constraints. No audited Circom library for BLS12-381 was found, and Ledger's TON app supports only Ed25519 |

A hash-based key also has the advantage that known quantum attacks do not recover it.

The known cost is that `sk` must be present on the device that creates the proof. A hardware wallet or a separate signing device cannot be used. The `schemeId` byte leaves room for other schemes later.

Two points need review by a cryptographer. They come from general knowledge of Groth16 and were not checked in the research for this document:

- Using a proof as a signature needs a stronger property than plain soundness. An observed proof must not help anyone to create a proof for a different payment.
- A Groth16 proof can be changed into a different valid proof of the same statement. Contracts must therefore never use the proof bytes to detect replays. This design uses counters.

## Flows

### Setup

1. The app creates the secrets and the first policy.
2. The user sends the leaf and a fee to the registry. The registry assigns the next free slot.
3. A batch prover adds the leaf to the tree. The policy can be used after the next checkpoint.
4. For each new wallet, the app derives a salt, a gas key and an exit key, then computes the address.

### Spending

The chosen flow is called **attested forward**. The payment data travels through the registry. The registry checks only that the root is recent, then forwards the data to the wallet. The wallet verifies the proof and pays in one transaction.

**Preparation**

1. The app gets tree data from an indexer and uses the newest checkpoint. That can be a root that is due but not published yet, see [registry.md](registry.md#which-root-to-use).
2. The device creates the proof for this payment.

**Path A: the wallet pays the gas**

1. The app sends an external message, which is a message that arrives from outside the chain, to the wallet. It contains the payload (the action list with its minimum balance or the new gas key, the root and the proof), the gas counter, an expiry time and a gas-key signature over all of it.
2. The wallet checks the signature, the gas counter, the expiry time and its minimum balance. This must fit into the 10,000 gas that TON grants before a contract agrees to pay.
3. The wallet agrees to pay for gas, raises the gas counter, stores it and commits. Commit is the TVM instruction that keeps stored data even if a later step fails.
4. The wallet sends the payload to the registry with a limited amount of GRAM for gas. It uses the ignore-errors send mode.

**Path B: the sender pays the gas**

1. A relayer, or any other account, sends the payload straight to the registry with enough GRAM attached. No gas key is involved, and the wallet's gas counter does not change.

**Both paths continue the same way**

1. The registry checks that the root is recent. It adds the time of this check and forwards the payload to the wallet. It never holds the payment itself.
2. The wallet checks that the message came from the registry address in its own state, and that the check is not too old.
3. The wallet checks the payment counter, the expiry time and the format of the message and of the action list. For a payment, its balance must be at least the minimum that the owner approved.
4. The wallet recomputes the payment hash and `pubHash`, then verifies the proof. The attached GRAM pays for this. The wallet must not agree to pay from its own balance here.
5. If the proof is valid, the wallet raises the payment counter and either installs the action list or replaces the gas key. These are the last steps, with no commit in between, so the counter and the payment take effect together or not at all. If the proof is invalid, nothing changes.

#### Rules that the contracts must follow

- **Commit before anything that can fail.** On TON, agreeing to pay for gas does not save state. If a later step fails without a commit, the raised counter is lost, and the same external message can be delivered and charged again and again. In path A the counter is committed in an earlier transaction than the proof check. Any variant that verifies the proof directly in the external-message transaction must still commit the gas counter before the pairing check.
- **Ignore send errors.** A commit alone is not enough. If sending fails, TON also discards the committed state. The ignore-errors mode (`+2`) prevents this. Since [global version 8](https://github.com/ton-blockchain/ton/blob/master/doc/GlobalVersions.md) it also covers malformed messages, which are skipped too. The wallet's own message to the registry uses `+2`, and so must every send mode in an action list. Wallet V5 requires this only for external requests. Here it applies to both paths, because the wallet cannot tell which path a forward came from. [wallet.md](wallet.md#action-list) lists the other checks on send modes.
- **A skipped message uses up the counter.** With the ignore-errors mode, a message that cannot be sent is skipped, and the payment counter still goes up. The user then has to create a new proof. This is safer than leaving an old payment open for someone else to deliver later.
- **Let the owner approve a minimum balance.** The payload is public, so a stranger can deliver it while the balance is low, for example while the forwarded value of path A is on its way. The wallet would then skip some of the messages and use up the counter. It therefore refuses a payment, without any change, while its balance is below the approved minimum. See [wallet.md](wallet.md#minimum-balance).
- **An invalid proof must not change the payment counter.** Anyone can send a junk proof through path B. If that raised the payment counter, anyone could block the wallet.
- **Sign everything.** The gas-key signature covers the proof too. Otherwise someone could copy the message, replace the proof and waste the gas counter.
- **Send the forward as non-bounceable.** If the wallet rejects the payload, the leftover GRAM should stay in the wallet, so that the registry never has to handle returned money. A relayer that sends junk then loses its attached value.

#### Two counters and a replaceable gas key

The gas key cannot move funds to anyone, because every payment also needs a valid proof. With a single counter, however, a leaked gas key could keep raising the number that the owner's proofs depend on. The owner's proofs would then be invalid forever.

| Counter | Raised by | Part of the proof? |
| --- | --- | --- |
| Gas counter | Every accepted external message | No |
| Payment counter | Every accepted valid proof | Yes |

A valid proof can also replace the gas key. The owner sends this change through path B, so an attacker who holds the old gas key cannot block it by using up the gas counter. The wallet keeps a minimum balance that path A may not spend. This limits how much GRAM a leaked gas key can waste.

#### Alternatives that were considered

| Option | How it works | Why it was not chosen |
| --- | --- | --- |
| Ask and reply (the original draft) | The wallet verifies the proof, stores the payment as pending, asks the registry about the root and pays after a "yes" | It needs a list of pending payments. A registry that runs out of gas may never answer. Nothing on TON runs by itself at the expiry time, so old entries stay until another message arrives. Several pending payments can add up to more than the balance |
| Masterchain state proof | The wallet reads a recent block hash of TON's main chain and checks a supplied proof of the registry's stored root. No extra message is needed | It would tie a wallet without automatic upgrades to TON's block format, and global version 19 already changes the field that such a proof reads. The research run of an existing example cost about 42,000 gas. Treat that as an order of magnitude: the example used old block data, a different contract and a window of only a few seconds |
| Registry pays out | The registry holds the funds and sends the payment | All user funds would sit in one shared contract |

The state proof remains interesting as an optional part that can be replaced later.

### Changing keys

1. The app creates a new policy with a new salt and backs it up.
2. The device proves that the current policy approves replacing the old leaf with the new leaf in this slot.
3. The registry verifies this proof and adds the change to its queue.
4. A batch prover applies the queue. The new root is due as a checkpoint as soon as the checkpoint interval has passed. From then on wallets can use it, whether or not anyone sends a message to the registry.
5. The old checkpoint expires after a short grace period, which runs from the time when the new one was due. From then on, every wallet accepts only the new key.

The user makes one change for all wallets. The old key keeps working until step 5 is complete. The total delay is the sum of these parts:

- the wait in the queue and the batch proof,
- the rest of the checkpoint interval,
- the grace period,
- at most the time for which a wallet accepts a registry check, which is 600 seconds in version 0. This part only counts if the message from the registry to the wallet is delayed.

After the batch, the old key therefore works for at most one interval and the grace period, plus the last part. A quiet registry does not give a thief more time. See [registry.md](registry.md#checkpoints).

If a thief has the old secrets, the first change in the queue wins. The owner must act quickly.

## The registry

The registry has no admin and no upgrades. The original draft had four gaps: no rule for registering a leaf, updates that invalidate each other, no protection against spam and no protection against running out of rent. This section explains how each was closed. A version 0 registry has been built this way. [registry.md](registry.md) defines its storage, messages, limits and exit codes.

### Registering a leaf

The registry stores only a root, so it cannot check a user's claim about a new root without a proof. The original draft had circuits for spending and for changing an existing policy, but none for the first registration. Accepting a new root without such a proof would let anyone replace all policies.

The rule is now:

- The user sends a leaf and pays a fee. No policy approval is needed.
- The contract, not the user, assigns the next free slot, and it never assigns a slot twice.
- The registration joins the queue as "slot `n`: empty leaf to this leaf".
- The batch circuit proves that slot `n` was empty and that nothing else changed.

In version 0, an empty leaf is 32 zero bytes (see [prototype.md](prototype.md#merkle-tree)). A real leaf is a SHA-256 output, so finding one that equals this value is not practical.

### Updates without contention

In the original draft, each update proof referred to the exact current root. Every accepted update therefore invalidated all other update proofs that were still being created or delivered. An attacker with one slot could use this to block key changes for everyone. At the live gas price, and with an assumed 150,000 gas per update, one hostile update costs about 0.01 GRAM. One every 5 seconds would cost about 173 GRAM per day. These are estimates of the order of magnitude, without message or registration fees.

The revised registry separates approval from application:

1. **Approval.** The user proves knowledge of the policy behind the old leaf, and that it approves "slot `s`: old leaf to new leaf". The approved message also covers the network, the registry address, an expiry time and the proof-system id. The leaves are public, and the policy stays hidden.
2. **Queue.** The registry verifies the approval and adds the entry to a chain of hashes. It stores one hash for each entry that waits. The entries themselves can be read from the registry's transactions.
3. **Batch proof.** Anyone may submit a proof that moves the root forward over the next entries of the queue, in order. The batch circuit skips an entry if its old leaf does not match the tree.
4. **Reward.** The batch prover receives part of the fees that the entries paid. The proof names the receiver of the reward, so someone who copies a proof cannot take it.

**The approval names no root.** An earlier version of this design required an approval under a recent checkpoint, which means a proof that the old leaf is in the tree. That check is not needed at this point: the batch circuit looks at the slot anyway, and it skips an entry that does not fit. Without a root, an approval cannot become invalid because of other users or because a checkpoint expires, and its circuit is smaller. The price is that the registry also accepts entries that will be skipped. Their sender pays the full fee for them.

**One hash for each waiting entry.** An earlier version stored only the start and the end of the chain. Then every new entry would have changed the end of the chain, and a batch proof that was being created would have become invalid. The registry now remembers the hash after each waiting entry until a batch has processed it. The number of waiting entries is limited, so that a frozen registry can always be restored. Registrations may fill only half of the places. The rest is reserved for approvals.

**An approval works once.** An old approval would match again if a slot returned to an earlier leaf. New salts prevent this, but the registry cannot check that they are new. It therefore remembers each used approval until it expires, and it limits how far away the expiry time may be. See [registry.md](registry.md#replayed-approvals).

Adding an entry does not change the root, so it cannot invalidate other users' approvals or a batch proof for earlier entries.

What this does not solve:

- Two batch provers can work on the same entries, and then only one is paid.
- An attacker can still pay for approvals until the registry accepts no more of them. With the example parameters this costs about 100 GRAM for up to one hour (estimate). Cheap registrations cannot do this, because they have their own lower limit. A key change that was accepted may have to wait behind up to 1,749 paid entries, about 15 minutes for one laptop (estimate). See [registry.md](registry.md#known-gaps).
- The queue moves slowly. The effect depends on the fee, the batch size and the proving speed. With the setup used here, only 2 entries fit into one batch, and one proof takes about 1 second on a laptop. [registry.md](registry.md#batch-size) says what larger batches would need.
- Batches are small because of the queue, not because of the tree. With Poseidon in the tree, the two paths of one entry take about 10,000 constraints. The SHA-256 chain takes about 59,000 for each entry.

### Checkpoints based on time

Wallets accept roots called checkpoints. If the registry kept, for example, the last 100 roots, an attacker could push out all valid roots with 100 updates, for about 1 GRAM (estimate, same assumptions as above). The revised rules are:

- The registry publishes at most one checkpoint per interval, for example every 30 to 60 seconds. Nothing on TON runs by itself, so the next incoming message writes it down. The registry treats a root as published from the moment when it was due.
- The current checkpoint never expires while no newer root is due.
- When a checkpoint is replaced, it gets an expiry time: the time when the new one was due, plus the grace period. The time of the message that writes this down does not matter.
- Expired checkpoints are removed when a new one is published. Because of the interval, the list never holds more unexpired ones than the grace period divided by the interval, rounded up. A valid checkpoint is therefore never pushed out.

The grace period must be longer than the time needed to create and deliver a proof. A longer period also gives a thief with an old key more time. It runs from the due time so that a quiet registry gives that thief no additional time. The price is that a payment under the last published root can be refused when a newer root has been due for too long. Apps must therefore calculate which root is due, see [registry.md](registry.md#which-root-to-use).

### Spam and fees

- Each registration and update pays a flat fee. It covers a share of the registry's rent and the reward of the batch prover, with a margin on top. The sender pays the gas in addition to the fee, so that a higher gas price cannot make the fee too small.
- The tree has a fixed depth and slots are never reused. The registration fee must make it expensive to use up all slots.
- Every forwarded payment leaves a small contribution for the registry's rent.

Fees must be calculated from the live network configuration. The gas price in the public [limits page](https://docs.ton.org/foundations/limits) is about six times higher than the live value, so attacks are cheaper than that page suggests.

### Rent reserve: a fund-safety requirement

TON contracts pay rent for their storage. Two limits apply to unpaid rent:

| Storage debt | Result |
| --- | --- |
| More than 0.1 GRAM | The account is frozen and cannot run. No wallet can use the registry until someone restores it with the correct state and funds |
| More than 1 GRAM, with a zero balance | A frozen account is **deleted** |

**Confirmed in the sandbox:** a deleted registry can be deployed again at the same address with its original, empty state. The tests in `tests/registry.test.mjs` and `tests/e2e.test.mjs` show what follows:

- Anyone can register leaves in slots that wallets already point to. The owners lose the normal way to spend.
- An attacker who also knows a wallet's salt can spend from it, because the spending circuit needs the salt but now accepts the attacker's own policy. A leak of the privacy secret alone is then enough to steal funds.

A deleted wallet has a similar problem. Its counters restart, and a payment that has not expired can be made a second time. This was confirmed too. A one-time exit key could also be used twice.

The tests use a rent price 100 times higher than the live one, so that the debt grows large enough before the clock of the sandbox ends. A frozen registry, which is not deleted yet, can only be restored with its last state.

The requirements are:

- The registry keeps a rent reserve for several years and never spends it on gas, replies or rewards.
- Anyone can add GRAM to the reserve.
- The full state is public, so that anyone can restore a frozen registry. The state must fit into one message, so version 0 limits its two lists to 1,750 entries each. See [registry.md](registry.md#freezing-and-deletion).
- Each wallet keeps its own minimum reserve.
- A sandbox test covers freezing, deletion and deploying again. This test exists.

## Post-quantum security: open TODO

**Status: open.** This version is not quantum-safe. The aim today is to avoid choices that would make a later change impossible.

### What a quantum attacker breaks

| Part | Broken? | Consequence |
| --- | --- | --- |
| Groth16 proofs, soundness | **Yes** | The attacker can forge proofs, spend from any wallet and approve any policy change. Wallets of one version share one verification key, so one break exposes all of them |
| Gas key (Ed25519) | **Yes** | The attacker can waste a wallet's gas, but not take its funds |
| TON's own signatures | **Yes** | Validators and ordinary wallets use classical signatures. This project cannot change that |
| SHA-256 commitments with 256-bit salts | No known practical attack | Leaves, wallet commitments and exit keys remain usable |
| Hash-preimage policy key | Not recovered by known quantum attacks | It **does not protect funds while Groth16 is the gate**, because a forged proof does not need the key. Its value is that it can be kept after a change of proof system |
| Privacy of old proofs | Probably not | Groth16 proofs are perfectly zero-knowledge if the setup was honest. That should also protect old proofs from quantum attackers, but no paper was found that says so directly. Funding links, timing and reused keys are not covered |

[Published research](https://arxiv.org/html/2603.28846) also describes attacks on the setup itself. One quantum computation recovers the secret values of the setup, and after that an ordinary computer can carry out the attacks. For this design it would mean that a single computation is enough for every wallet and the registry (our inference).

### What exists on TON today

This was checked on 22 December 2026.

| Item | State | What it does and does not do |
| --- | --- | --- |
| [TEP-911](https://github.com/ton-blockchain/TEPs/blob/master/text/0911-post-quantum-backup-commitments.md), backup commitments | Active standard, merged 16 December 2026 | A wallet publishes hashes of two reserve keys (ML-DSA-44 and SLH-DSA-SHA2-192s). It does **not** define recovery, prove that anyone holds the keys or change who can spend. Spending still uses Ed25519 |
| [TON Core's emergency plan](https://t.me/toncore/139) | Announced | If current cryptography breaks, the chain halts and a hard fork moves wallets that registered such keys. Nothing found says whether custom contracts like this one are covered |
| [ML-DSA-44 instruction](https://github.com/ton-blockchain/ton/pull/2671) | Proposed, **not merged**, with conflicts and no date | It would make this signature check cheap: 3,126 gas for a first check, according to the proposal's own test. It checks a signature, not a private proof, so it cannot replace Groth16 |
| STARK, FRI or WHIR verifier (hash-based proof systems) | None found | The search was limited, so this is not proof that none exists |

Several experimental wallets already check hash-based signatures on today's TON. None of them hides its owner's policy, and this project has not reviewed their security.

| Wallet or prototype | Method | Gas | Evidence |
| --- | --- | --- | --- |
| [pqc-wallet](https://github.com/EmelyanenkoK/pqc-wallet) | One-time keys with a non-standard construction based on cell depth | About 12,205 for a whole command | Testnet transactions checked |
| WOTS+ signature with a Merkle path, from the research for this design | One-time keys | About 144,000 to 190,000 | Sandbox runs, repeated by a second reviewer. Not a worst-case limit |
| [pq-ton-wallet](https://github.com/roshnicdave/pq-ton-wallet) | A draft variant of SLH-DSA | 370,972 | Author's figure, not checked |
| [ton-xmss-wallet](https://github.com/egor-ml-research/ton-xmss-wallet) | WOTS+ keys in a Merkle tree, 128 signatures per tree | 540,000 to 660,000 | Author's range. Two testnet transactions checked, at 581,432 and 602,314 |
| [ton-slhdsa-wallet](https://github.com/awesome-doge/ton-slhdsa-wallet) | SLH-DSA-SHA2-128s, a stateless standard | About 827,000 | Testnet transactions checked, at 801,720 to 850,087 |

So quantum-safe **signatures** are possible on TON today, at least as experiments. A quantum-safe **private proof** has not been shown. The missing part is the second one.

Rough estimates suggest that a hash-based proof would need several chained transactions and could exceed the size limit for one external message. No such verifier exists to measure, so these estimates only show that a prototype is needed.

### Measures that keep the question open

1. **Per-wallet versions.** Each wallet stores a proof-system id and a verification-key hash. Both are part of the payment hash, so a proof for an old system is not accepted after a change. Only that wallet's owner may ever change them. Version 0 has no message that does so.
2. **Long-lived hashes use SHA-256.** Leaves and wallet commitments do not depend on Groth16. A later registry can rebuild its tree from the same public leaves with another tree hash. [Zcash's ZIP 2005](https://zips.z.cash/zip-2005) follows a similar order: first make commitments safe, then choose the later proof system.
3. **Policies carry a scheme id.** Another signature scheme can be added with a new circuit.
4. **An exit key from day one.** Each wallet's initial data contains the commitment to its own hash-based exit key. The path that uses the key does not exist yet. A deployed version 0 wallet cannot gain it, because no message changes its code.
5. **No shared switch.** Nobody can change the verifier for all wallets at once.
6. **No shared quantum-safe key.** Every wallet has its own exit key.
7. **No assumption of a single transaction.** A later proof may need several messages, so wallet interfaces should not assume that every proof system finishes in one step.

A new circuit for policy changes also needs a new registry, because the registry cannot be upgraded. A move to a successor registry needs a fixed rule for copying slots and leaves. Keys that change in the old registry after the copy must be changed again in the new one.

The verifier code must be stored in every wallet. The cheaper option of a shared on-chain library is closed: since TVM version 15, active on mainnet since 23 July 2026, ordinary accounts cannot publish libraries.

### Emergency exit

**The exit path does not exist in version 0.** The wallet reserves the storage for it and rejects a message that asks for it, because the choice of the hash-based signature scheme is still open. This section describes the intended design.

The exit key outranks Groth16, and its path never asks the registry. This matters because someone who can forge Groth16 proofs can also rewrite the registry.

The exit key can approve these actions:

| Action | Effect |
| --- | --- |
| Disable Groth16 | One-way. Afterwards the wallet rejects all Groth16 proofs, and the gas-key path is closed as well |
| Move funds | Sends funds without any proof |
| Change the verifier, wallet code or registry address | Moves this wallet to another proof system and keeps its address |

A Groth16 proof alone can never approve the last action. Otherwise a forged proof could install the attacker's own verifier. The draft ERC has a similar rule: a proof should not be able to change an account's own key or code.

An exit message covers the network, the wallet address, the exit counter, an expiry time and the action. It arrives as an internal message, and its sender pays the gas. The exit therefore works even if the Ed25519 gas key is broken.

The limits of this exit are:

- **It needs time to react.** It cannot save a wallet that was emptied before its owner used it. With no admin, nobody can stop all wallets at once, and nothing in the design detects a break.
- **It is a powerful key.** Anyone who steals the exit secret can take the funds.
- **One-time keys are fragile.** Most of the cheap schemes above become unsafe if one key signs two different messages. Restored backups and several devices make this mistake easy.
- **It reveals information.** An exit marks the wallet. If several wallets exit together, or send funds to the same place, they can be linked. Each wallet should exit alone, at its own time, with gas from unrelated sources.

Two stronger modes are possible later: a delay for large payments that the exit key can cancel, or a requirement for both a Groth16 proof and a hash-based signature. Adding the separate measurements gives an estimate of about 305,000 gas for the second mode. The combination has never been built.

### Warning: reserve keys can link wallets

Publishing the same TEP-911 reserve keys, or the same exit-key commitment, for two wallets shows that they belong together. This would defeat the purpose of the design. TEP-911 itself warns about it, and accounts from the same native TON mnemonic get identical reserve keys by default. Use separate keys for every wallet, or do not publish such a record.

### What would have to be true to close this TODO

- [ ] A quantum-safe zero-knowledge proof of the spending statement can be verified on TON, within the gas and message limits, possibly over several transactions. This must be measured, not estimated.
- [ ] A phone can create that proof in acceptable time and memory.
- [ ] The proof system and its TON verifier have been audited.
- [ ] Policy changes and batches in a successor registry use quantum-safe proofs too.
- [ ] There is a tested way to move slots and leaves to that registry without linking wallets.
- [ ] An exit-key scheme has been chosen, reviewed and tested, including its behaviour with backups and several devices.
- [ ] The gas key has a quantum-safe replacement that fits into 10,000 gas, or path A is removed.
- [ ] TON has quantum-safe validator signatures. Without them, a safe wallet still runs on a chain that can be attacked.
- [ ] TON Core has said whether its hard-fork plan covers custom contracts.

## Security and privacy

The circuits, the trusted setup, the wallet and the registry are the most critical parts. A flaw in any of them could put every user's funds at risk.

### Threats

| Threat | Effect | Protection |
| --- | --- | --- |
| The trusted setup is compromised | Proofs can be forged and funds stolen | A public ceremony with many independent participants before any real use. Version 0 does not have this |
| A bug in a circuit, a contract or the generated verifier | Funds are stolen or locked | Independent audits. The status of any audit of the verifier generator is unknown |
| A quantum computer breaks Groth16 | Every wallet that still accepts Groth16 can be emptied | None in version 0. In the full design, the exit key, if used in time |
| Someone inserts a false root into the registry | Users are locked out. With a leaked wallet salt, funds can be stolen | No admin, no upgrades, and root changes only with a valid batch proof |
| The registry is not funded | It is frozen, then possibly deleted and reset | A rent reserve, open top-ups and a published state. See [above](#rent-reserve-a-fund-safety-requirement) |
| The signing secret leaks | Together with the salts and the slot number, it lets a thief spend or change the policy. All of them are normally on the same device | A fast key change. A policy with several signers is planned for later |
| The privacy secret leaks | Wallets can be linked and their gas wasted. Funds stay safe while the registry works correctly | Store it apart from the signing secret, and replace the gas keys by proof |
| The exit secret leaks | The thief can take the funds of every wallet derived from it | Keep it offline |
| A gas key leaks | Gas is wasted down to the minimum balance | Separate counters, limited gas per message and a gas-key change by proof |
| Junk proofs are sent | Gas is wasted | In path A only the gas key can cause a cost. In path B the sender pays |
| A failing external message is replayed | The wallet pays again and again | Commit the gas counter first, and use the ignore-errors mode |
| An old checkpoint is still accepted | A replaced key works until the checkpoint expires | A short grace period that runs from the time when the new root was due |
| The update queue is flooded | Key changes are delayed | Fees, open batch proving, and places in the queue that registrations cannot take. An attacker who pays for approvals can still cause delays |
| All indexers are offline | Users cannot build new proofs | Anyone can rebuild the tree from chain data |

### Properties to test before an audit

1. No value leaves a wallet without a valid proof for exactly this network, wallet, counter, expiry time and action list, or a valid exit signature. Gas costs of path A are the only exception. Version 0 has no exit path, so there only a proof counts.
2. Each payment counter value is used at most once.
3. Every accepted external message uses up its gas counter value, even if a later step fails.
4. An invalid proof never changes the payment counter.
5. Only the registry address stored in the wallet can confirm a root.
6. The registry root changes only with a valid batch proof, and slots are never assigned twice.
7. Expired checkpoints are rejected, and valid ones are never pushed out.
8. Wallets and the registry keep their minimum reserves.
9. Every public input is below the scalar order of BLS12-381.

### What stays visible

- **Balances and transfers:** this design hides who controls a wallet, not what the wallet does.
- **Use of this system:** once deployed, all its wallets have the same code and name the same registry. Anyone can list them. With few users, there are few people to hide among.
- **Each payment:** every spend passes through the registry, so its transaction list shows all active wallets and when they were used.
- **Choice of root:** the root shows roughly when a proof was prepared. Two wallets that use the same unusual root can be linked. Apps should always use the newest checkpoint, including one that is due but not published yet.
- **Shared funding:** wallets topped up from the same source can still be linked. Fixing that needs a shielded pool, which is out of scope.
- **Policy changes:** observers see that a slot changed and which account paid for it. Pay from an unrelated account or use a relayer. Several wallets that become active right after a change can also be linked to it, so apps should wait for a while.
- **Exits and upgrades:** wallets that change their proof system form a smaller group.
- **Network data:** indexers and relayers can see IP addresses and timing. Apps should download large parts of the tree, never one specific path.

## TON limits that shape the design

Live values come from the mainnet configuration on 22 December 2026. The verifier figures cover the generated verifier alone, without any wallet logic. Measurements of this project's own contracts and circuits are in [prototype.md](prototype.md).

| Limit | Value | Consequence |
| --- | --- | --- |
| Gas per transaction (live) | 1,000,000 | The proof check must fit into one transaction |
| Gas credit for external messages (live) | 10,000 | The wallet must agree to pay before it can check a proof, so it needs a cheaper check first |
| Gas per block (live) | 10,000,000 | Large proofs would also use a noticeable part of a block |
| Gas price (live) | About 66.67 nanoGRAM per gas, or about 0.067 GRAM for 1,000,000 gas | The [limits page](https://docs.ton.org/foundations/limits) still shows 400, so do not calculate fees from it |
| External message size | 65,535 bytes | Enough for Groth16, but possibly not for a hash-based proof |
| Any message | 8,192 cells and 2,097,152 bits | A long action list still fits |
| Groth16 verifier, 1 public input | 104,594 gas (sandbox). The [upstream example](https://github.com/zk-examples/zk-ton-examples) records 104,472 | This is the case used here |
| Groth16 verifier, 3 public inputs | 113,146 gas (sandbox) | More inputs would also fit |
| Groth16 verifier, 81 public inputs | 938,623 gas (sandbox and upstream) | Close to the limit. With 86 inputs it runs out of gas |
| Storage debt (live) | Frozen above 0.1 GRAM. Deleted above 1 GRAM at zero balance | Both contracts need a reserve |
| Access to other contracts | A contract cannot read another contract's storage directly | The root must be confirmed by a message or a state proof |
| Poseidon hash | No TVM instruction | Hashes that a contract must compute use SHA-256 |

The TON documentation still gives [88,665 and 857,057 gas](https://docs.ton.org/contracts/techniques/groth16-examples) for the examples with 1 and 81 public inputs. These figures are out of date.

### SHA-256 or Poseidon inside the tree

| Hash of two values | Constraints in the circuit | Cost on-chain |
| --- | --- | --- |
| SHA-256 | 59,281 | About 389 to 559 gas per tree level (sandbox) |
| Poseidon | 240 | About 54,000 gas (sandbox, a simplified stand-in, not real Poseidon) |

Poseidon would make the circuits much smaller. However, the constants in the common circomlib library belong to a different curve, BN254, and the code still compiles for BLS12-381 without a warning. The result would not be a reviewed hash function. Poseidon is therefore only acceptable with trustworthy parameters made for BLS12-381. [prototype.md](prototype.md#design-notes) describes the ones that this project uses.

Both variants of the spending circuit were built and measured at depth 20. It has 1,374,780 constraints with SHA-256 nodes and 184,489 with Poseidon nodes. The first would need a trusted setup eight times larger.

**Version 0 uses SHA-256 for the commitments and leaves, and Poseidon for the internal nodes of the tree.** The registry and its batch circuit work only with this tree. The variant with SHA-256 nodes remains in the repository as a measurement that was not chosen. No contract hashes the tree on-chain, so the high gas cost of Poseidon does not matter.

## Comparison with Wallet V5

Wallet V5 (W5) is a standard wallet contract for TON. Its canonical repository is [ton-blockchain/wallet-contract-v5](https://github.com/ton-blockchain/wallet-contract-v5) (MIT licence), and [tonkeeper/w5](https://github.com/tonkeeper/w5) holds the same contract code with fewer comments. The owner of a W5 is whoever holds the Ed25519 key whose public half the wallet stores. The wallet of this design is a new contract. It reuses W5's way of passing a list of output actions, and it is not a W5 and not compatible with one.

The statements about W5 come from reading [its contract source](https://github.com/ton-blockchain/wallet-contract-v5/blob/main/contracts/wallet_v5.fc) on 22 December 2026. The column for this design describes the version 0 wallet. [wallet.md](wallet.md) defines its messages and storage.

| W5 capability | Version 0 wallet of this design | Status |
| --- | --- | --- |
| External message signed with the owner's Ed25519 key (opcode `0x7369676E`) | The gas key signs the external message, but it only authorises paying gas. Spending needs a proof | Covered differently |
| Signed internal message (`0x73696E74`), which relayers use so that the owner needs no GRAM for gas | Path B: any sender pays the gas and the proof authorises the request. The format differs from W5 | Covered differently |
| Extensions: any number of contracts can be added and removed | None | Deliberately left out |
| Actions started by an extension (`0x6578746e`), authenticated only by the sender's address | None | Deliberately left out |
| Up to 255 outgoing messages in one request | The same limit | Covered |
| Any message, with its own body and initial code and data: jetton and NFT transfers, contract calls, deployments | The same messages, but fewer send modes. Modes `+16` and `+32`, and 64 together with 128, are refused | Covered |
| Only actions that send a message are accepted. Changing the code, reserving funds and changing libraries are rejected | The same rule | Covered |
| External requests must use the send mode flag `+2` (ignore errors). Internal and extension requests may use any mode | Every send mode must include `+2`, on both paths. The wallet cannot tell which path a forward came from | Covered differently |
| Signature authentication can be switched off and on again, only by an extension, and never off while there is no extension | There is no owner signature to switch off. A "Groth16 disabled" flag is reserved for the exit key, which does not exist yet | Not in version 0 |
| Replay protection with a sequence number and an expiry time. On the external path the new number is committed before the actions | A payment counter and a gas counter, both with expiry times. The gas counter is committed first | Covered differently |
| A `wallet_id` that by convention encodes the network and a subwallet number | The network id and the wallet address are part of the payment hash. Each wallet has its own salt | Covered differently |
| Storage: a signature flag, the sequence number, `wallet_id`, the public key and the dictionary of extensions | See [contract state](#contract-state). It holds no owner key and no list of other contracts | Covered differently |
| Get-methods `is_signature_allowed`, `seqno`, `get_subwallet_id`, `get_public_key` and `get_extensions` | Wallet apps that expect these cannot use this wallet. [wallet.md](wallet.md) describes what it offers instead | Not in version 0 |
| Plain deposits are accepted silently. Bounced messages and internal messages with a bad signature are ignored | See [wallet.md](wallet.md) for how incoming messages are handled | Covered differently |
| Support in wallet apps and libraries (not checked for this document) | None | Not in version 0 |

### What this design has that W5 lacks

- The owner is hidden. A wallet stores a salted pointer to a policy and no public key of the owner.
- One policy change in the registry changes the key of all of an owner's wallets.
- A gas key that can pay for processing but cannot move funds to anyone.
- A proof-system id and a verification-key hash in every wallet, which are part of each approval.
- Reserved space for a hash-based exit key. The exit itself is not built.

It also has costs that W5 does not have: a proof on the user's device, a shared registry, a trusted setup and an extra message through the registry for every payment.

### Why W5 is not reused as it is

1. The stored public key links wallets that share a key.
2. The dictionary of extensions is public. It links wallets that share an extension address.
3. An extension can move funds without a proof.
4. An extension can add further extensions and switch signature authentication on again.
5. An existing wallet keeps its history, which may already link it to its owner and to other wallets.

Points 3 and 4 break the first of the [properties to test](#properties-to-test-before-an-audit).

### The two options

**Option (a): an extension of W5, with signatures switched off.** This was not designed in detail and nothing of it was prototyped.

- It keeps an existing address and reuses W5's action format.
- With signatures switched off, W5 rejects every signed request before it agrees to pay for gas. The W5 wallet therefore cannot receive the external message. The extension would have to accept external messages itself, pay the gas from its own balance and then send a message to the wallet. This adds one step, and two contracts must be funded and pay rent.
- An extension used by one wallet only adds no link by itself. A shared extension links its wallets, or becomes one contract that controls all of them.
- A bug that leaves no working extension locks the wallet.

**Option (b): a new wallet that copies W5's action-list format, without general extensions.**

- There is one contract. The proof is checked in the transaction that receives it, an external message can be the entry point and no owner key is visible.
- It does not work with existing W5 tools or with relayers that expect the W5 format.

**Option (b) was chosen**, because the purpose of this design is privacy and a single rule for spending. Option (a) remains possible later as an opt-in for people who would rather keep their address than have privacy.

### What is lost

- Existing wallet apps, libraries and W5 gasless relayers do not work with the new wallet without changes.
- Owners of existing wallets must move their funds. The transfer publicly links the old wallet to the new one.

## First version

The first version supports only the hash-preimage policy and runs in the sandbox and on testnet. The order puts the riskiest questions first.

1. Build the spending circuit with SHA-256, generate the Tolk verifier and measure both.
2. Measure proof time and memory on ordinary phones, including a mid-range Android phone.
3. Decide on the tree hash and the tree depth from these measurements. Version 0 uses Poseidon nodes and depth 20, decided from measurements on a laptop.
4. Build the wallet contract ([wallet.md](wallet.md)) with the action list, both counters, both gas paths and a gas-key change. It has no extensions, and the post-quantum fields are reserved without an exit path. It is tested against a small mock registry and against the real one. Test replays, invalid proofs and failed sends.
5. Build the registry ([registry.md](registry.md)) with registration, queue, checkpoints and rent reserve, together with the policy-change and batch circuits.
6. Test whether a deleted contract can be deployed again with its original state. It can.
7. Choose and build the exit key, then test the emergency exit.
8. Build the open-source indexer, batch prover and a simple client, then run the whole system on testnet.
9. Before any use with real funds: independent audits, a public setup ceremony and a decision on the post-quantum TODO.

## Open questions

- [ ] **Phone proving time.** How long does a proof take on a mid-range phone, and how much memory does it need? No published benchmark for BLS12-381 on phones was found. The rapidsnark prover has offered BLS12-381 since version 0.1.0, released on 14 December 2026.
- [ ] **Exit-key scheme.** Which hash-based scheme is safe with backups and several devices? One-time keys are cheap but must never be reused. SLH-DSA-SHA2-128s has no such state but costs about 827,000 gas.
- [ ] **Hardware-wallet signing.** Which policy scheme could keep the key off the proving device? The Ledger TON app supports only Ed25519, which is very large inside a circuit. Other vendors were not checked.
- [ ] **Registry parameters.** Which fee, batch size, checkpoint interval and grace period keep key changes fast during a spam attack? Approvals have reserved places in the queue, but an attacker can pay for approvals too. [registry.md](registry.md#parameters) has example values, but no attack has been simulated.
- [ ] **Larger batches.** Is a larger setup, or another way to bind the queue, worth it? See [registry.md](registry.md#batch-size).
- [ ] **Hard-fork coverage.** Would TON Core's hard-fork plan cover custom contracts such as this wallet? This needs a direct question to TON Core.
- [ ] **Licence of the generated verifier.** Does the GPL apply to it? See [below](#licences-of-the-tools).
- [x] **Deletion and redeployment.** Yes, in the sandbox both return with their original state. See [Rent reserve](#rent-reserve-a-fund-safety-requirement).
- [x] **Full cost.** In the sandbox at live prices, a payment on path A costs about 0.0093 GRAM on top of the amount. A policy change costs its fee plus about 0.008 GRAM. See [registry.md](registry.md#measured-gas). Nothing was measured on testnet or mainnet.
- [ ] **Gas key before first use.** Should the wallet store only a hash of its gas key until the first payment, to expose less to a quantum attacker?
- [x] **Existing wallets.** Decided: the wallet is its own contract that reuses the action-list format of Wallet V5, without extensions. See [Comparison with Wallet V5](#comparison-with-wallet-v5).
- [ ] **Relayers.** Can relayers built for W5 gasless payments support this wallet, and what would a shared request format look like?
- [ ] **Extensions under the exit key.** Could a restricted form of extensions be added later, controlled only by the exit key, without linking wallets or weakening the spending rule?
- [ ] **Wallet apps.** Which get-methods and which client support do wallet apps need to show and use this wallet?
- [ ] **Extension-based variant.** Is an opt-in Wallet V5 extension worth designing for people who want to keep an address?

## Licences of the tools

[prototype.md](prototype.md#licences) lists every tool, its licence and whether its code is in this repository. This is a technical summary, not legal advice.

The generated verifier contract is not in this repository. It is written to the `build/` folder, which git ignores.

In general, the GPL of a program [does not cover the program's output](https://www.gnu.org/licenses/gpl-faq.html#WhatCaseIsOutputGPL). It can cover output that contains substantial parts of the program itself. A generated verifier is that kind of case, because the template is part of the GPL program. No exception for generated code was found in the project's README or in its Groth16 template for Tolk.

Until this is settled, treat the generated verifier, and any contract that includes it, as GPL-3.0 code. The options are to choose a licence compatible with the GPL, to ask the author for an exception, or to write a separate verifier. This repository is licensed under GPL-3.0-only (see [LICENSE](../LICENSE)), which is compatible.

## Sources

### The idea

- [Private account abstraction](https://ethresear.ch/t/private-account-abstraction/26517), Vitalik Buterin, Ethereum Research
- [Announcement on X](https://x.com/VitalikButerin/status/2135383223748407527), Vitalik Buterin
- [Draft ERC: Private Policy Keystore](https://github.com/ethereum/ERCs/pull/2413)
- [EIP-8288: In-mempool signature and proof aggregation](https://eips.ethereum.org/EIPS/eip-8288), draft
- [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141), the transaction format that lets accounts pay their own gas

### TON

- [Blockchain limits](https://docs.ton.org/foundations/limits). Its gas prices are out of date
- Live network configuration: [parameter 21, gas](https://toncenter.com/api/v2/getConfigParam?config_id=21) and [parameter 8, version](https://toncenter.com/api/v2/getConfigParam?config_id=8)
- [Accepting external messages and committing state](https://docs.ton.org/tvm/accept)
- [Gas prices of TVM instructions](https://docs.ton.org/tvm/gas)
- [Send modes](https://docs.ton.org/foundations/messages/modes)
- [Internal messages and bounces](https://docs.ton.org/foundations/messages/internal)
- [Account states, freezing and deletion](https://docs.ton.org/foundations/status)
- [State proofs](https://docs.ton.org/foundations/proofs/overview) and the [example code that was measured](https://github.com/tact-lang/dex)
- [Limits on on-chain libraries](https://docs.ton.org/foundations/serialization/library)
- [TVM version history](https://github.com/ton-blockchain/ton/blob/master/doc/GlobalVersions.md)
- [Wallet V5 source](https://github.com/ton-blockchain/wallet-contract-v5/blob/main/contracts/wallet_v5.fc), which shows the commit and ignore-errors rules in use and is the source of the action-list approach (MIT licence)

### Proofs and circuits

- [Groth16 examples](https://docs.ton.org/contracts/techniques/groth16-examples), TON Docs. Its gas figures are out of date
- [Current gas snapshots of the same examples](https://github.com/zk-examples/zk-ton-examples)
- [export-ton-verifier](https://github.com/mysteryon88/export-ton-verifier)
- [circomlib](https://github.com/iden3/circomlib)
- [ed25519-circom](https://github.com/Electron-Labs/ed25519-circom), the source of the Ed25519 circuit figures
- [rapidsnark releases](https://github.com/iden3/rapidsnark/releases)
- [Ledger TON app build file](https://github.com/LedgerHQ/app-ton/blob/develop/Makefile)

### Post-quantum

- [TEP-911: Post-Quantum Backup Commitments for TON Wallets](https://github.com/ton-blockchain/TEPs/blob/master/text/0911-post-quantum-backup-commitments.md)
- [TON Core on its emergency plan](https://t.me/toncore/139)
- [Proposal for an ML-DSA-44 instruction](https://github.com/ton-blockchain/ton/pull/2671)
- [Quantum attacks on elliptic-curve systems, including trusted setups](https://arxiv.org/html/2603.28846)
- [Zero-knowledge property of a Groth16 variant](https://www.ncbi.nlm.nih.gov/pmc/articles/PMC11364802/)
- [Zcash ZIP 2005](https://zips.z.cash/zip-2005)
- Experimental wallets: [pqc-wallet](https://github.com/EmelyanenkoK/pqc-wallet), [ton-xmss-wallet](https://github.com/egor-ml-research/ton-xmss-wallet), [ton-slhdsa-wallet](https://github.com/awesome-doge/ton-slhdsa-wallet), [pq-ton-wallet](https://github.com/roshnicdave/pq-ton-wallet)
