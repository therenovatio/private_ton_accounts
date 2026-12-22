# Version 0 registry

**This is an unaudited experiment. Do not use it with real funds.** The trusted setup is a throwaway: whoever runs it could forge proofs, and with a forged batch proof they could replace every policy.

The registry is the one contract that all wallets share. It commits to everyone's policies with a single tree root. [design.md](design.md#the-registry) explains why it works the way it does. This document defines the version 0 registry precisely.

## Contents

1. [Status](#status)
2. [Contract](#contract): storage, parameters, messages, flows, exit codes, invariants, gas and known gaps
3. [Layouts](#layouts): byte layouts of the queue, the approvals and the public inputs
4. [Circuits](#circuits): what the two proofs show, their tests, their size and proving time

## Status

| Part | State |
| --- | --- |
| Approval circuit and batch circuit | Built, tested, and proven with a throwaway setup |
| Reference implementation of all layouts | Built, in `scripts/lib/registry.mjs` |
| Verifiers in Tolk | Generated into `build/verifier/`, and tested on TVM next to the spend verifier |
| Registry contract | Built, and tested with real proofs in a local sandbox, alone and together with the wallet |
| Indexer, batch prover and app | Not built. The tests contain a model that does the work of an indexer |
| Testnet, audit | Not done |

The tree, the leaves and the spending circuit are unchanged. [prototype.md](prototype.md#byte-layouts) defines them.

```bash
npm run build -- approval              # also: batch_d20_n2
npm run setup -- approval              # reuses the shared part of the poseidon_d20 setup
npm run prove -- approval              # witness and proof for dummy secrets
npm run verify -- approval
npm run export-verifier -- approval    # writes build/verifier/approval_verifier.tolk
npm run test:registry                  # tests of this document, about 6 minutes after the setup
npm run test:e2e                       # the real wallet with the real registry
```

## Contract

| File | Contents |
| --- | --- |
| `contracts/registry.tolk` | The logic, entry points and get-methods |
| `contracts/registry-types.tolk` | Storage, messages, limits and exit codes |
| `scripts/lib/registry-contract.mjs` | The same layouts in JavaScript, and a model that rebuilds the complete state from public messages |
| `scripts/lib/registry-sandbox.mjs` | Runs the contract next to the model for the tests |
| `tests/registry.test.mjs` | Tests of the contract with real proofs |
| `tests/e2e.test.mjs` | Tests of the real wallet with the real registry |

The registry has no owner and no admin. No message can change its code or its parameters. It never holds user funds: a payment passes its value on in the same transaction.

### Storage

All integers are unsigned and big-endian. `^` marks a reference to another cell. A `map` takes one bit, plus a reference if it is not empty. `coins` take 4 to 124 bits.

| Field | Type | Meaning |
| --- | --- | --- |
| `formatVersion` | uint8 | Always 0 |
| `nextSlot` | uint32 | The next free slot |
| `root` | uint256 | Root of the policy tree after all applied entries |
| `checkpointRoot` | uint256 | The current checkpoint |
| `checkpointTime` | uint32 | When it was due to become the current one. See [Checkpoints](#checkpoints) |
| `replacedCheckpoints` | map uint256 to uint32 | Earlier checkpoints, each with the time from which it is refused |
| `queue` | `^` | See below |
| `params` | `^` | See [Parameters](#parameters). Never changes |

| Field in `queue` | Type | Meaning |
| --- | --- | --- |
| `appliedCount` | uint64 | Number of entries that batches have processed since the deployment |
| `appendedCount` | uint64 | Number of all entries since the deployment |
| `appliedChain` | uint256 | Chain value after `appliedCount` entries |
| `lastChain` | uint256 | Chain value after `appendedCount` entries |
| `waiting` | map uint64 to uint256 | Chain value after each waiting entry. The first entry ever has number 1 |
| `usedApprovals` | map of 288-bit keys to nothing | Approvals that were used and have not expired. The key is `expiry` (32 bits) followed by the change hash (256 bits) |
| `usedApprovalCount` | uint16 | Size of that map |

**Initial data.** All counters, times and chain values are 0 and all maps are empty. `root` and `checkpointRoot` are the root of the empty tree. The address therefore depends only on the code and the parameters.

**Why one chain value for each waiting entry.** A prover needs time, and new entries arrive meanwhile. The registry has to recognise the chain value that was the last one when the prover started. It keeps the value after each waiting entry and deletes it when a batch has processed that entry. A new entry changes none of the stored values, so it cannot invalidate a proof. A prover cannot name a chain value of its own, because the contract looks it up by its number.

**Limits.** They are constants in `contracts/registry-types.tolk`.

| Limit | Value | What happens above it |
| --- | ---: | --- |
| Waiting entries at which registrations stop | 875 | Exit code 717 for registrations. Entries of both kinds count |
| Waiting entries at which approvals stop | 1,750 | Exit code 704 |
| Remembered approvals | 1,750 | Exit code 709 |

- **The largest state must fit into one message**, because that is the only way to [restore a frozen registry](#freezing-and-deletion). TON allows [8,192 cells for a message](https://docs.ton.org/foundations/limits), and 65,536 for an account.
- **Half of the queue is reserved for approvals.** Registrations are cheap to create and need no proof. They cannot take the last 875 places, so they alone cannot block key changes.
- On the masterchain the limit for an account is only 2,048 cells, so the registry must be deployed in workchain 0.

A map with `n` values takes up to `2n - 1` cells. This is the largest possible state, counted in a test:

| Part | Cells |
| --- | ---: |
| Main cell, queue, parameters and key hashes | 4 |
| 1,750 waiting entries | 3,499 |
| 1,750 remembered approvals | 3,499 |
| 12 replaced checkpoints | 23 |
| **Stored data** | **7,025** |
| Code | 58 |
| State and message around them | 2 |
| **Message that restores the registry** | **7,085** |
| Left of the 8,192 cells | 1,107 (13.5%) |

The same message has 957,859 bits, and TON allows 2,097,152. The cells are therefore what limits the size.

### Parameters

They are part of the initial data and never change. The numbers below are **examples** for tests, not recommendations.

| Field | Type | Example | Reason for the example |
| --- | --- | ---: | --- |
| `proofSystemId` | uint8 | 0 | Groth16. With any other value the contract refuses approvals and batches |
| `checkpointInterval` | uint32 | 60 s | Bounds the length of the checkpoint list |
| `gracePeriod` | uint32 | 600 s | Time to create and deliver a proof, counted from the moment when a newer root was due. A longer time also helps a thief who has an old key |
| `maxApprovalLifetime` | uint32 | 3,600 s | Bounds how long a used approval has to be remembered. An approval only has to reach the registry in this time, not the end of the queue |
| `registrationFee` | coins | 0.1 GRAM | Using up all 1,048,576 slots would cost about 105,000 GRAM |
| `updateFee` | coins | 0.05 GRAM | The reward, and 0.03 GRAM that stays in the registry |
| `rewardPerEntry` | coins | 0.02 GRAM | A batch with one entry costs its sender about 0.008 GRAM |
| `forwardFee` | coins | 0.0005 GRAM | Eight payments pay the rent of a small registry for one year |
| `rentReserve` | coins | 5 GRAM | See [Rent](#rent) |
| `verifierKeys` | `^` | | Two uint256 values: the hashes of the approval key and of the batch key, calculated as in [wallet.md](wallet.md#storage) |

The contract does not check its own parameters. `checkParams` in `scripts/lib/registry-contract.mjs` does, and it refuses these:

- An interval of 0, or a grace period of more than 12 intervals. One message then might have to remove too many expired checkpoints.
- A `maxApprovalLifetime` of 0. No approval could ever be used.
- A reward above one of the two fees. Someone could then drain everything above the reserve.

A deployer should check that `parameters` and `embeddedVerifierKeyHashes` report the same two key hashes. The contract does not compare them.

**A new proof system or a new circuit means a new registry.** A wallet stores the address of its registry and would have to move with its own exit path. That path does not exist in version 0, so a version 0 wallet stays with its registry forever.

### Messages

Anyone can send any of these messages. They are ordinary internal messages.

| Message | Opcode | Fields after the opcode |
| --- | --- | --- |
| Register a leaf | `0x50414140` | `leaf` uint256 |
| Approve a change | `0x50414141` | `slotIndex` uint32, `oldLeaf` uint256, `newLeaf` uint256, `expiry` uint32, `^` proof |
| Apply a batch | `0x50414142` | `appliedCount` uint64, `k` uint8, `newRoot` uint256, `rewardReceiver` address (267 bits, `addr_std` without anycast), `^` proof |
| Publish a checkpoint | `0x50414143` | None |
| Request from or for a wallet | `0x50414131` | See [wallet.md](wallet.md#request-to-the-registry) |

A proof has the same cell layout as in the wallet's payload. `appliedCount` is the value that the registry had when the proof was made.

| Message that the registry sends | Opcode | Fields after the opcode |
| --- | --- | --- |
| Entry queued, to the sender | `0x50414148` | `entryNumber` uint64, `slotIndex` uint32 |
| Batch applied, to the sender | `0x50414149` | `appliedCount` uint64, `reward` coins |
| Reward, to `rewardReceiver` | `0x5041414b` | `appliedCount` uint64 |
| Checkpoint published, to the sender | `0x5041414a` | `root` uint256 |
| Forward, to a wallet | `0x50414132` | See [wallet.md](wallet.md#forward-from-the-registry-to-the-wallet) |

All of them are non-bounceable. The three answers to the sender return the value that was not used. The `reward` in the answer to a batch is only information: the reward itself travels in its own message.

| Other incoming message | Reaction |
| --- | --- |
| Empty body, or a body that starts with 32 zero bits (a text comment) | The value is kept as a donation. This is how anyone can top up the reserve |
| Bounced message | The value is kept. The content is not read |
| Any other opcode, or fewer than 32 bits | Exit code 65535, and the value returns if the message is bounceable |

Data after the last field of a known message is ignored.

### Flows

**Register a leaf.** The contract checks the attached value, refuses an empty leaf, assigns the next free slot and adds the entry "slot: empty leaf to this leaf" to the queue. It refuses the registration if 875 or more entries wait, because the other places are for approvals. No proof is needed. The answer contains the slot. Two slots may hold the same leaf. This does not help anyone, because an approval and a wallet both name one slot.

**Approve a change.** The contract checks the following, in this order:

1. The attached value and the proof system.
2. The new leaf is not empty, and the slot has been assigned.
3. The approval has not expired, and it expires at most `maxApprovalLifetime` from now.
4. This change hash was not used before, and neither of the two lists has reached its limit of 1,750.
5. The proof is valid for the change hash that the contract calculates itself.

It then remembers the change hash and adds the entry to the queue. It does not know whether the old leaf is in the slot.

**Apply a batch.** The contract takes the current root and the chain value before the batch from its storage, and looks up the chain value `k` entries later. If the proof is valid for these values, the new root and the receiver of the reward in the message, it replaces the root, deletes the `k` entries and pays the reward. If two provers race, the message of the second one has an old `appliedCount`. It is refused before the expensive proof check and gets its value back.

**Who gets the reward.** The prover chooses the receiver when they create the proof, and the proof is valid for this receiver only. The message repeats the address, and the contract puts it into the public input. Someone who copies a proof can only send it with the original receiver. They then pay the gas, and the honest prover gets the reward.

- The reward goes to the receiver, and the unused value returns to the sender. These are two messages, also if both are the same account. If the reward is 0, only the unused value is sent.
- There is no value that means "whoever sends this". A prover who wants the reward at the sending address must know that address before proving, and names it as the receiver.
- The message fee of the reward comes out of the reward. If the reward cannot be delivered, for example because it is smaller than this fee or because its workchain does not exist, it stays in the registry and the batch still counts.
- The contract does not check that the receiver exists. A wrong address loses the reward.

**Forward a request.** The contract checks that the root is a checkpoint and sends the payload to the wallet, together with all remaining value and the time of the check. It does not open the payload. If the root is refused, or if the forward cannot be sent, the value returns to the sender. In path A the sender is the wallet.

### Checkpoints

A checkpoint is a root that wallets may use.

- A new root is **due** as soon as a batch has applied it and at least `checkpointInterval` has passed since the previous checkpoint was due. At most one root becomes due per interval.
- A root that is due counts as the current checkpoint from that moment on, whether or not anyone sends a message. The next accepted message of the five kinds above writes this down and stores the due time, not its own time. The current checkpoint, its time and all roots that have not expired are then the same as if somebody had sent a message in time. Only the expired roots that are still in the list can differ, because the contract removes them when it publishes a root. Someone who restores a frozen registry needs the exact data, so they must calculate it from the accepted messages and their times, as `RegistryModel` does. Before that, the contract calculates it for each request.
- The current checkpoint never expires while no newer root is due.
- A replaced checkpoint is refused from `gracePeriod` after the due time of its replacement on. This also holds if the request is the first message after a long silence.
- If a batch arrives when the root before it is due but not written down yet, that root becomes a checkpoint first. It then has its own full grace period.
- Two due times are at least one interval apart. The list therefore never holds more unexpired roots than the grace period divided by the interval, rounded up. Expired roots are removed at each publication. No valid root is ever removed to make room.
- If a root comes back and is replaced a second time, the later expiry time counts.

The message that only publishes a checkpoint is optional. It has no influence on which roots are valid.

| Time for which an old key works, counted from the batch that applied the change | With the example parameters |
| --- | --- |
| Usual case, also if nobody sends a message | At most one interval and the grace period, 660 seconds |
| The message from the registry to the wallet is delayed as well | Up to 600 seconds more, because a wallet accepts a registry check that long |

#### Which root to use

**A payment that was proven under the last published root can be refused if a newer root is due.** In a quiet registry, the root in `checkpoints` can therefore be out of date without any message that announces this. An app must calculate which root to use, from three get-methods:

1. Read `root` from `registryState`, the current root and its time `since` from `checkpoints`, and `checkpointInterval` and `gracePeriod` from `parameters`.
2. If `root` equals the current root, use it. It has no expiry time yet.
3. Otherwise the new root is due at `since + checkpointInterval`. From that time on, use `root`. The current root in `checkpoints` is still accepted until `since + checkpointInterval + gracePeriod`, and refused from that second on.
4. Before that time, use the current root. The same expiry time applies to it.

`isRootAccepted` gives the answer for one root at this moment and follows the same rules, but it does not say how long the answer stays true. If the current root has no expiry time yet, a batch could still be applied right after the check. The payment then has at least one full grace period. Time means the time of the block that contains the registry's transaction, so an app should leave a margin.

### Fees and value

**The sender pays for all gas and message fees on top of the fee.** After an accepted message, the balance of the registry is exactly the balance before it, plus the fee or minus the reward. Everything else is sent out. The contract ensures this with TON's reserve action, and for a batch by returning only what is left of the incoming value. It therefore holds at any gas price.

| Message | Change of the registry's balance | Smallest value to attach |
| --- | --- | ---: |
| Register a leaf | plus `registrationFee` | 0.1031 GRAM |
| Approve a change | plus `updateFee` | 0.0615 GRAM |
| Apply a batch | minus the reward | 0.0115 GRAM |
| Publish a checkpoint | none | 0.0025 GRAM |
| Forward | plus `forwardFee` | 0.0030 GRAM, plus the message fee of the request, plus what the wallet needs |
| Donation | plus the value, minus the gas | None |
| Any refused message | none if it is bounceable, otherwise plus the value, minus the gas | |

The smallest values hold for the example parameters, the gas price of 22 December 2026 and a sender in workchain 0. A sender in the masterchain needs more, because messages there cost more. They include a margin for full lists, and the unused part comes back. `requiredValues` returns the current numbers.

One known exception: if an answer or a reward cannot be delivered, its value stays in the registry, and the accepted change still counts. The tests for this use a workchain that does not exist. No way was found to cause it with a real sender. The receiver of a reward is chosen by the prover, see [Flows](#flows).

### Rent

The reward is `k * rewardPerEntry`, but never more than the balance above `rentReserve`. If that is too little, the reward shrinks, down to zero, and the batch still counts. No message can spend the reserve. Only TON's rent reduces it.

| State of the registry | Cells, with code | Rent per year, live price | At the price in the [limits page](https://docs.ton.org/foundations/limits) |
| --- | ---: | ---: | ---: |
| Empty queue | 62 | 0.0040 GRAM | 0.030 GRAM |
| Both lists and the checkpoint list full all year | 7,083 | 0.46 GRAM | 2.2 GRAM |

The live prices come from [configuration parameter 18](https://toncenter.com/api/v2/getConfigParam?config_id=18), read on 22 December 2026: 135 nanoGRAM per cell and nothing per bit, for 65,536 seconds. A reserve of 5 GRAM pays for more than a thousand years with an empty queue, or for about 10 years with full lists. Prices can change. Filling the queue once brings in at least 52 GRAM after rewards.

A new registry has no reserve until someone sends it. The deployer should attach it to the deployment.

**The list that grows is paid for by the sender who makes it grow.** An entry leaves the list of waiting entries when a batch processes it. A used approval can be forgotten after its expiry time, and each new approval removes up to two such old ones.

### Freezing and deletion

These results come from the local sandbox. The tests use a rent price 100 times higher than the live one, because the clock of the sandbox ends before a small registry owes 1 GRAM.

| Situation | Result |
| --- | --- |
| The registry owes more than 0.1 GRAM | It is frozen. Requests return to their sender, so no wallet can spend |
| Someone sends the last state and enough value to a frozen registry | It works again. The original state is refused |
| The registry owes more than 1 GRAM and has no balance | It is deleted |
| Someone sends the original state to the address of a deleted registry | **It works again with an empty tree** |

After a deletion, anyone can register leaves in slots that wallets already use. The tests show the consequence: a thief who knows the salt of a wallet can then spend from it, and its owner cannot. This is why the reserve matters.

**Restoring a frozen registry.** The full state follows from the parameters and from the messages that the registry accepted, with their times. `RegistryModel` in `scripts/lib/registry-contract.mjs` calculates it. The tests compare the result with the stored data after every message, bit for bit, and one test restores a frozen registry from it. Anyone can do this, and it should happen before the debt reaches 1 GRAM.

**The limits of the two lists make this possible in every state.** The state has to arrive in one message, and TON allows 8,192 cells for a message. The largest state needs 7,085, see [Storage](#storage). One test fills both lists to their limits, freezes the registry, restores it with one message from a contract and then uses it again. The message fee was 0.11 GRAM. A control test with 2,100 entries in each list shows that TON refuses a message that is too large.

**A wallet cannot send a large state in one step.** An external message has at most [65,535 bytes](https://docs.ton.org/foundations/limits), and the largest state has about 153,000. By calculation, a state with up to about 1,400 entries in both lists together fits. For a larger one, somebody has to collect the state in a helper contract with several messages first. The test uses a contract that already holds the state. A tool for these steps has not been built.

### Exit codes

| Code | Meaning | Message |
| ---: | --- | --- |
| 9 | The message is too short, or a reference is missing | All |
| 258 | A proof point is malformed, at infinity or outside the subgroup | Approval, batch |
| 700 | The root is not a checkpoint, or it has expired | Request |
| 701 | The attached value is too small | All except donations |
| 702 | The new leaf is empty | Registration, approval |
| 703 | All slots are taken | Registration |
| 704 | 1,750 entries are waiting | Approval |
| 705 | The slot has not been assigned | Approval |
| 706 | The approval has expired | Approval |
| 707 | The approval expires too far in the future | Approval |
| 708 | The approval was already used | Approval |
| 709 | 1,750 approvals are remembered | Approval |
| 710 | The approval proof does not match | Approval |
| 711 | Another batch was applied first | Batch |
| 712 | `k` is 0 or above 2 | Batch |
| 713 | Fewer than `k` entries are waiting. Also for an empty queue | Batch |
| 714 | The batch proof does not match | Batch |
| 715 | The stored proof system is unknown | Approval, batch |
| 716 | There is no new root, or the interval has not passed | Publish |
| 717 | At least 875 entries are waiting. The other places are for approvals | Registration |
| 65535 | Unknown message | |

Too little value for the gas ends with TON's out-of-gas code (-14 in the sandbox), or the transaction runs no code. If a forward cannot be sent, for example to a workchain that does not exist, the action phase fails with TON's own code and the value returns.

### Get-methods

| Method | Returns, in this order |
| --- | --- |
| `registryState` | `formatVersion`, `nextSlot`, `root`, `appliedCount`, `appendedCount`, `appliedChain`, `lastChain`, `usedApprovalCount` |
| `checkpoints` | The current checkpoint as stored, the time when it was due, and the map of replaced checkpoints with their expiry times. The map can contain expired ones. A newer root can be due already, see [Which root to use](#which-root-to-use) |
| `isRootAccepted(root)` | Whether a request with this root would be forwarded now. This includes a root that is due but not published |
| `waitingChainValue(entryNumber)` | The chain value after this entry, or null if it is not waiting |
| `parameters` | All [parameters](#parameters) in the order of the table, then the approval key hash, the batch key hash and the largest `k` |
| `requiredValues` | The smallest values for a registration, an approval, a batch and a publication, and for a forward without the message fee of its request |
| `embeddedVerifierKeyHashes` | The hashes of the approval key and the batch key in the code |

The contract stores no leaves. An indexer has to read them from the messages: registrations get slots in the order in which they were accepted, and each batch applies the next `k` entries.

### Invariants

This is the checklist for an auditor. The third column names the tests in `tests/registry.test.mjs` that cover each point, by words from their titles.

In addition, every message in these tests goes through one function, `RegistrySandbox.send`. It checks that the stored data equals an independent model, that a refused message changes no stored bit, and that the balance changes by exactly the amount in [Fees and value](#fees-and-value).

| # | Invariant | Tests |
| ---: | --- | --- |
| 1 | The root changes only through a valid batch proof over the real queue, in order | "cover the real queue", "assigns slots in order" |
| 2 | An entry whose old leaf does not match its slot changes nothing, and it does not block the queue | "stale is queued" |
| 3 | A slot is assigned once, and only the contract chooses it | "assigns slots in order", "tree is full" |
| 4 | An entry that changes an assigned slot needs a proof by the owner of the old leaf for exactly this change, registry and network | "bound to the registry", "wrong time, slot, leaf or proof" |
| 5 | An approval is accepted at most once, also if its slot returns to the old leaf | "used approval" |
| 6 | Only a checkpoint is confirmed to a wallet. A root that was never the tree root, or that is not due yet, is refused | "never a checkpoint", "one per interval" |
| 7 | No sequence of messages makes a valid checkpoint expire early or pushes it out. The current one never expires while no newer root is due | "flood of updates", "comes back and is replaced", "one per interval", "does not expire while", "root that was due" |
| 8 | New entries never invalidate an approval or a batch proof that is on its way. Only an earlier batch invalidates a batch proof | "do not invalidate", "provers race", "proven ahead" |
| 9 | No message takes the balance below the rent reserve, or lowers it further if it is already below | "below the rent reserve" |
| 10 | Rewards never exceed the fees that were paid in, as long as the reward is not above the fees | "never exceed the fees" |
| 11 | A forward passes on all value except `forwardFee`, gas and message fees. The registry never pays for another account's gas | "forwarded with its value", "too little value", "exactly the required value", "message fee of its request", "masterchain", "unpaid rent", "gas bound were too low" |
| 12 | A refused message returns its value without the gas if it is bounceable. Otherwise the value stays in the registry | "is refused, and the value returns", "cannot be sent", "not bounceable" |
| 13 | The stored data is bounded, and the sender who makes it grow pays a fee for it | "limit of waiting entries", "expired checkpoints", "gas bounds cover" |
| 14 | Donations, bounced messages and unknown messages change no stored data | "only add to the balance", "unknown and malformed" |
| 15 | No message changes the code or the parameters | By construction. The contract has no such code |
| 16 | The complete state can be rebuilt from public messages, and the largest possible state fits into the message that [restores a frozen registry](#freezing-and-deletion) | "public data restores it", "at their limits can be restored", "without the limits", and every other test |
| 17 | Every public input is below 2^253 and therefore below the scalar order of BLS12-381 | By construction. See also the circuit tests |
| 18 | A replaced checkpoint is refused from the grace period after the due time of its replacement on, whether or not anyone sent a message | "quiet registry", "does not extend its grace period", "no difference to the accepted roots", "only skips entries", "client can compute" |
| 19 | Registrations alone can never make the registry refuse an approval | "reserved for policy changes" |
| 20 | The reward goes only to the receiver that the proof names, whoever sends it. The sender gets only the unused value | "copied batch proof", "cannot be delivered stays", "answer of a batch cannot be delivered". In `tests/registry-circuits.test.mjs`: "every byte of the receiver", "does not verify for another" |

### Measured gas

These numbers come from the local sandbox with the versions in [prototype.md](prototype.md#measurements). `npm run test:registry` and `npm run test:e2e` print them again.

| Case | Gas in the registry |
| --- | ---: |
| Registration | 9,483 |
| Approval | 112,824 |
| Batch with one entry | 111,791 |
| Batch with two entries | 114,541 |
| Batch that lost a race | 3,141 |
| Publish a checkpoint | 9,058 |
| Forward | 6,024 |
| Forward that also publishes a checkpoint | 9,776 |
| Forward that also removes 12 expired checkpoints | 29,319 |
| Last registration below its limit, with 1,749 remembered approvals | 14,183 |
| Approval with both lists full, which also forgets two old approvals | 130,068 |
| The same registration, which also removes 12 expired checkpoints | 36,662 |
| Approval with both lists full, which also forgets two old approvals and removes 12 expired checkpoints | 152,547 |
| Batch with both lists full, which also publishes two checkpoints and removes 12 expired ones | 150,010 |
| Publication that also removes 12 expired checkpoints | 28,601 |

A path A payment with the real registry costs the wallet 0.0093 GRAM on top of the amount that it sends. This includes the `forwardFee` of 0.0005 GRAM.

### Differences from the design

| Topic | What version 0 does | Reason |
| --- | --- | --- |
| Approval under a recent checkpoint | The approval names no root | It then never depends on a root, and other users cannot invalidate it. The batch circuit checks the old leaf |
| "An old approval does not match again later" | The contract remembers used approvals until they expire, and limits how far away the expiry time may be | The statement is only true if a leaf is never used twice in a slot. See [Replayed approvals](#replayed-approvals) |
| Constant size of the queue in storage | One chain value for each waiting entry | A batch proof must stay valid when new entries arrive |
| A flat fee that covers gas | The fee is flat, and the sender pays the gas on top | A fee fixed at deployment could become too small if the gas price rises |
| Receiver of the reward | The batch proof names it | Otherwise anyone could copy a proof and take the reward |
| Size of the checkpoint list | The list has no fixed size, but its rules bound it | A fixed size would need a decision about which root to remove |

### Known gaps

- **Only two entries fit into one batch**, see [Batch size](#batch-size). The queue is public, so provers can prove many batches ahead and in parallel. How fast a real queue drains was not measured.
- **An attacker can still delay key changes, but has to pay for it.** Payments continue during such an attack. The costs are estimates: the fees of the example parameters, and the measured gas at the price of 22 December 2026. No attack was simulated.
  - **Registrations alone cannot do it.** 875 of them cost about 88 GRAM. Then the registry refuses further registrations until batches make room, but it still accepts approvals.
  - **Approvals can.** 1,750 of them reach the limit of waiting entries and the limit of remembered approvals. They cost about 88 GRAM in fees and about 14 GRAM of gas, and need 1,750 proofs, which take about 18 minutes on the laptop used here. The list of remembered approvals then blocks key changes for up to one hour (`maxApprovalLifetime`), even if the queue is empty again. An attacker who repeats this pays about 100 GRAM per hour. There is no limit on how often they can repeat it.
  - **A mix costs more.** 875 registrations and 875 approvals fill the queue for about 139 GRAM, until batches make room.
- **The limits also apply without an attack.** The registry remembers at most 1,750 approvals at a time. If all of them have the longest lifetime of one hour, it accepts at most 1,750 key changes per hour. An app should choose an expiry time that is as short as is practical.
- **An accepted key change can wait behind paid entries.** At most 1,749 entries are in front of it, and later entries cannot overtake it. With a full queue this takes 875 batches in order. At about 1 second for each proof, one laptop needs about 15 minutes. Behind 875 registrations it takes about 7 minutes. The old key works during that time and the time described in [Checkpoints](#checkpoints). These times are estimates from the proving times below. They were not measured.
- **An app can use an outdated root.** A payment is refused if its root was replaced too long ago, even if no message has announced the new root. See [Which root to use](#which-root-to-use).
- **Restoring a large frozen registry needs a helper contract** that nobody has built yet. See [Freezing and deletion](#freezing-and-deletion).
- **A small batch beats a large one.** A prover who submits one entry first makes a proof for two entries useless.
- **An approval can be used up too early.** Anyone can send an approval as soon as it is public. If an owner publishes "B to C" before "A to B" is in the queue, a stranger can send the second one first. It is skipped and cannot be used again. The owner then needs a new approval with another expiry time. Apps should publish one change at a time.
- **The first change wins.** A thief who has the old secrets can change the policy before the owner does.
- **The registry must keep its reserve.** Nothing on TON sends a warning before an account is frozen. Someone has to watch the balance.
- **Extra currencies** that are attached to a message are not passed on. This was not tested.
- **No migration.** There is no way to move slots to a new registry.
- **Not tested:** testnet or mainnet, real network congestion, and several messages in one block that compete with each other. The contract has not been audited.

## Layouts

The conventions are those of [prototype.md](prototype.md#byte-layouts): `||` joins bytes, all integers are big-endian, and a tag is ASCII text padded on the right with zero bytes to 16 bytes. Slot numbers are always written as 32 bits. "253 bits" means that the top three bits of a SHA-256 output are set to zero.

### Queue entry

An entry asks to replace the leaf in one slot. A registration is an entry whose old leaf is the empty leaf, which is 32 zero bytes.

| Field | Length |
| --- | ---: |
| `slotIndex` | 4 bytes |
| `oldLeaf` | 32 bytes |
| `newLeaf` | 32 bytes |

An entry has no type and no expiry time. The entries are not stored: anyone can read them from the messages of the registry. The registry checks the expiry time of an approval before it adds the entry. After that, the entry waits in the queue until a batch reaches it, however long that takes.

### Queue chain

The chain value covers every entry since the registry was deployed, in order. An empty queue that never had an entry has a chain value of 32 zero bytes.

```
chain' = SHA-256(tag("paa.queue.v0") || chain || slotIndex || oldLeaf || newLeaf)
```

The input has 116 bytes, which SHA-256 processes as two blocks. Two blocks are the minimum for a chain that has a value after each entry: the previous value and the two leaves alone are 96 bytes, and one block holds at most 55. The tag fits into the space that is left.

### Change hash

The change hash is what the owner approves with an approval proof. It is the representation hash of one cell without references. The cell contains 1,011 bits, in this order:

| Field | Bits |
| --- | ---: |
| `tag("paa.change.v0")` | 128 |
| Network global id, signed | 32 |
| Registry address, in the standard form `addr_std` without anycast | 267 |
| `slotIndex` | 32 |
| `oldLeaf` | 256 |
| `newLeaf` | 256 |
| `expiry`, in Unix seconds | 32 |
| Proof-system id, 0 for Groth16 | 8 |

The hash does not contain the hash of the verification key. It does not need to, because the key hashes are part of the registry's initial data, and the registry address depends on that data.

### Public inputs

Each circuit has one public input, which the contract computes again from values that it knows.

| Circuit | SHA-256 input, before the cut to 253 bits | Length |
| --- | --- | ---: |
| Approval | `tag("paa.approve.v0")` \|\| `oldLeaf` \|\| `changeHash` | 80 bytes |
| Batch | `tag("paa.batch.v0")` \|\| `oldRoot` \|\| `newRoot` \|\| `chainBefore` \|\| `chainAfter` \|\| `k` as 4 bytes \|\| `receiver` | 181 bytes |

- `receiver` is the address that gets the reward, as 33 bytes: the workchain as a signed 8-bit number, then the 32 bytes of the account id. The masterchain is `ff`. SHA-256 processes the 181 bytes as three blocks, which hold at most 183 bytes. The receiver therefore needs no additional block.
- The batch input has 1,448 bits and does not fit into one cell. A contract can hash two builders together with the TVM instruction `HASHEXT_SHA256`, as `contracts/registry.tolk` does.
- `k` is the number of queue entries that the batch processes, including those that it skips.
- A root is accepted only in its encoding below the field modulus. The batch circuit produces no other encoding.

### Test vectors

These use the dummy values of [prototype.md](prototype.md#test-vectors), where `count(n)` is the 32 bytes `n`, `n+1`, … `n+31`.

| Leaf | Slot | `policySalt` | `sk` |
| --- | ---: | --- | --- |
| A | `0xa5c36` | `count(0x20)` | `count(0x40)` |
| B | `0xa5c37` | `count(0xc0)` | `count(0xe0)` |
| C | 1 | `count(0x80)` | `count(0xa0)` |
| A' | `0xa5c36` | `count(0x11)` | `count(0x33)` |
| B' | `0xa5c37` | `count(0x55)` | `count(0x77)` |

- **Approval:** A becomes A'. The global id is -3, the registry address is workchain 0 with the account id `count(0x01)`, the expiry time is 1800000000 and the proof-system id is 0.
- **Chain from an empty queue:** the first entry registers leaf A in slot 0.
- **Batch 1:** the tree contains A, B and C, `chainBefore` is `count(0x91)` and `k` is 2. The receiver of the reward is workchain 0 with the account id `count(0xb1)`. Entry 1 changes A to A'. Entry 2 changes B to B'.
- **Batch 2:** the same, but entry 2 names C as the old leaf of slot `0xa5c37`. It is skipped. `oldRoot`, `chainBefore`, the receiver and entry 1 are those of batch 1.

```
empty root              6078609225a66aa6ca1a6ca668c226183cc1c310c5062b6a81e0f529398f2d29
leaf A                  d2b94a68e7c81f0fff0c7d428d7a2ab6bcf1b8c975e5a4eab56d3af3e87e58f3
leaf B                  e1fa4fa476acbb00e2f4d7cf0e47a5656460443e03601ef938e289279ac4ad2e
leaf C                  fb05055ab276a9fdf5a188cbf1453b1144fa3957c68a103343ac2926b35c0ab4
leaf A'                 f8d72983db52506b5b349a348cc214e68baaef003f44d598b870288960b41edf
leaf B'                 db4f2ca76ceb74d4047f2da52c403d0f12ae33eaf78876f8efaca9f0e692d3c8

Approval
changeHash              6167192dbd59846cbeea29fc510e5deba0342928e488b113a733bea7a2baf287
approval pubHash        16e7f462d585970c3f2d135fd988c80a29c534b02675d0096c425b7e48a402c1

Chain from an empty queue
chain after entry 1     1ec9118c338592aaca793650cf913c78fc744dafe27c53a5cf057eef84bc0e01

Batch 1, both entries applied
oldRoot                 4131ae5ed35fe4092064ddb6d3e4ec022910a81638cfb5c3f1383a9c0457206b
newRoot                 70ef1e99b42dbf250644c71cc760296cee83a5a11f409fff4cd6d00babacdac2
chainBefore             9192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0
chain after entry 1     a8e02353a9fac35af504b538b310e4f0123beb3e6d9330fa5fa915abf2fa5c17
chainAfter              7e50336e5033e37ae62f97362307da71f8fcb7d1a6155d4b0e0786415d87bab9
batch pubHash           157c0f84a9292f7060192a7f9ed70a2bcbf92b8575d90fea4e730826ca1920f8

Batch 2, second entry skipped
newRoot                 70fd23468de64c97f87ec4b75f8b026e5130e8cfb4a8fd8182543d62f227ef72
chainAfter              270f53ae4f75466c589bfc4ccd4c6bf9987d68b997d1a48c12df2c749e019e36
batch pubHash           18ea3290e1ab571cd07ab0acc37929f853ec8c5b9e958fca2a29443465393f16
```

`npm run test:registry` fails if this listing is out of date. The test also lets TVM compute the hashes for the approval and for batch 1. All values except the roots were computed once more with a separate Python script. The roots come from the reference implementation and are checked against the circuit only.

## Circuits

| Circuit | File | Constraints | SHA-256 blocks |
| --- | --- | ---: | ---: |
| `approval` | `circuits/approval.circom` | 148,751 | 5 |
| `batch_d20_n2` (depth 20, at most 2 entries) | `circuits/batch.circom` | 232,932 | 7 |

Both fit the 2^18 setup that the spending circuit uses, whose limit is 262,144.

A change in one of these circuits needs a new setup, new verifiers and a new registry. [prototype.md](prototype.md#run-it) explains why, and how the scripts notice an old setup.

### Approval circuit

It proves this statement: "I know the policy salt and the signing secret behind `oldLeaf`, and I approve the change with this change hash."

- `keyCommit` and `oldLeaf` are computed exactly as in the spending circuit, with scheme 0.
- The change hash is an opaque value for the circuit, as the payment hash is for the spending circuit. The contract must compute it from the message and take the same `oldLeaf` for the change hash and for the public input.
- The proof does not mention a root or say that the leaf is in the tree. No other user can therefore invalidate an approval. An approval for a slot that holds another leaf is valid, but the batch circuit skips its entry.

[design.md](design.md#updates-without-contention) describes an approval under a recent checkpoint. Version 0 leaves that out on purpose.

### Batch circuit

It proves this statement: "Applying the `k` queue entries between `chainBefore` and `chainAfter`, in order, moves the tree from `oldRoot` to `newRoot`, and `receiver` gets the reward." Nothing in it is secret, so anyone can create this proof from public data.

The receiver has no influence on the tree. The circuit only checks that its 264 values are bits and hashes them into the public input. A proof for one receiver is therefore not valid for another one.

For each entry, the prover supplies the leaf that is stored in the slot, and the Merkle path. The circuit then checks the following:

1. The stored leaf and the path lead to the current root. A false stored leaf would need a Poseidon collision.
2. The entry is applied if its old leaf equals the stored leaf, if the slot is inside the tree, and if the entry is one of the first `k`. The circuit computes this decision, so the prover cannot choose it.
3. The next root is computed from the same slot bits and the same siblings. The leaf is the new one if the entry is applied, and otherwise the stored one, which gives the same root again.
4. The chain value moves on for each of the first `k` entries, whether they are applied or skipped.

`k` is between 1 and N. The witness always has N entries. Those after the first `k` are padding: they need a valid Merkle path, but they change neither the root nor the chain value.

**Every entry can be processed.** The circuit accepts any slot number of 32 bits and any two leaves. It skips a slot number outside the tree. No entry can therefore block the queue, even if the contract added one that it should have refused.

### What the contract must do

The circuits do not check these points, so [the contract](#contract) does:

- Take `oldRoot` and `chainBefore` from its own state, and `chainAfter` from its record of the chain value `k` entries later. A `chainAfter` from the message would let a prover invent entries. With such a record, new entries at the end of the queue do not invalidate a proof that is being created.
- Take the receiver of the reward from the message, use it for the public input, and pay the reward to this address only.
- Compute `changeHash` from its own address, the network's global id and its own proof-system id, and check the expiry time.
- Assign each slot at most once. The circuit only checks that a slot is empty.
- Refuse an empty new leaf and a slot number of 2^20 or more. Neither would harm other users, but the sender would pay for a useless entry. The contract is stricter and refuses every slot that it has not assigned.

### Replayed approvals

An approval is public, so anyone can send it again. The circuits do not prevent this. What a copy would do depends on the slot when a batch reaches it:

- **The change was already applied, and the slot has a different leaf now.** The old leaf does not match, and the copy is skipped.
- **The slot went back to the old leaf.** The copy matches and would be **applied again**. If an owner changes from A to B and then back to A, the first approval fits once more. This is dangerous if the owner left B because someone else knows its secrets.

The argument that a used approval never matches again is therefore only true if a leaf is never used twice in a slot. The contract does not rely on that. It remembers the change hash of each accepted approval until it expires, and refuses it with exit code 708 until then and with 706 afterwards. It also refuses an approval that expires more than `maxApprovalLifetime` from now, so that the list stays short. One circuit test shows that the circuit would apply the copy, and one contract test shows that the contract refuses it.

**A wallet app must still choose a new random `policySalt` for every policy change**, also when it keeps the signing secret. If the same leaf returns to a slot, everyone can see that the owner went back to an earlier policy.

### What the tests cover

- Valid witnesses agree with the reference implementation, for applied and skipped entries, neighbouring slots, repeated changes of one slot, registrations and the empty tree.
- Wrong secrets, a change of any field in the change hash, false public values, another order of entries, wrong siblings, another receiver of the reward, values that are not bits and a `k` outside the range are rejected. Each test names the constraint that must fail.
- Cheating provers are simulated with a changed witness generator and unchanged constraints. They try to skip a matching entry, to apply one that does not match, to claim that different leaves are equal, to use other siblings for the new root, and to add an entry after the first `k` to the chain.
- Each value in a valid witness is changed, one at a time, and a constraint must fail. The only exception is the helper value inside circomlib's `IsZero` when its input is zero. It has no effect on the result.
- A program follows the constraints of each circuit, before the compiler simplifies them, and checks that the private inputs determine every other signal, including the public input. This finds a forgotten constraint that the previous test misses, for example `<--` instead of `<==`. The exception is the same helper value.
- Real proofs of all three circuits are checked on TVM by three verifiers in one contract. Each verifier accepts its own proof and rejects the other two. A real batch proof for one receiver does not verify for another.

None of this proves that the circuits are sound.

### Verifiers

| Circuit | Generated file | Function |
| --- | --- | --- |
| `approval` | `build/verifier/approval_verifier.tolk` | `approvalGroth16VerifyArray` |
| `batch_d20_n2` | `build/verifier/batch_verifier.tolk` | `batchGroth16VerifyArray` |
| `poseidon_d20` | `build/verifier/groth16_verifier.tolk` | `groth16VerifyArray` |

The export adds a prefix to every top-level name of the first two files, because the generated code uses the same names each time. The functions take proof points A, B and C as slices and an array with the public input. They return false for a wrong proof and stop with exit code 258 for a malformed one. Called as a getter in the local sandbox, each used about 101,000 gas.

### Batch size

Each entry costs 70,770 constraints. The rest of the circuit costs 91,392, mostly for the three SHA-256 blocks of the public input. Of the cost of one entry, about 59,000 constraints are for the two SHA-256 blocks of its chain value and about 10,000 for the two Merkle paths. The hash chain is therefore what limits the batch size, not the tree.

| N | Constraints | Setup needed | Status |
| ---: | ---: | ---: | --- |
| 1 | 162,162 | 2^18 | Compiled only |
| **2** | **232,932** | **2^18** | **Chosen, proven** |
| 3 | 303,702 | 2^19 | Compiled only |
| 4 | 374,472 | 2^19 | Compiled only |
| 16 | 1,223,712 | 2^21 | Compiled only |
| 64 | 4,620,672 | 2^23 | Calculated from the numbers above |

The compiled sizes other than 2 were single runs, and no test covers them. To repeat one, for example N = 16, save these lines as `build/batch_d20_n16.circom`:

```
pragma circom 2.1.9;
include "../circuits/batch.circom";
component main {public [pubHash]} = Batch(20, 16);
```

```bash
circom build/batch_d20_n16.circom --r1cs --O2 --prime bls12381 -l node_modules/circomlib/circuits -o build
```

The command prints the number of constraints as `non-linear constraints`.

N = 2 is the largest size that fits the 2^18 setup. The largest sizes for bigger setups are 6 for 2^19, 13 for 2^20, 28 for 2^21 and 57 for 2^22.

**Estimates, not measurements:** if time grows in proportion to the size of the setup, one proof with rapidsnark would take about 4 seconds for N = 16 and about 16 seconds for N = 64 on the machine below. The shared part of a local setup would take about 4 hours and about 16 hours. The compiler needed 34 seconds for N = 16.

Two changes could make batches larger with the same setup. Neither was built.

- `chainBefore` could be left out of the public input, because `chainAfter` already commits to it. That saves one block, about 29,600 constraints, which is still not enough for N = 3.
- The registry could store the waiting entries themselves instead of one chain value for each. A batch would then hash all its entries as one long message, with little more than one block per entry. By a rough calculation, N = 4 would fit.

### Proving time

Machine and tools are those of [prototype.md](prototype.md#measurements). Times are medians of three runs of `npm run measure`. The setup times are single runs.

| Circuit | Witness (WebAssembly) | Proof, snarkjs | Proof, rapidsnark | Setup for this circuit | Proving key |
| --- | ---: | ---: | ---: | ---: | ---: |
| `approval` | 0.31 s | 2.44 s | 0.31 s | 74 s | 123 MB |
| `batch_d20_n2` | 0.48 s | 5.43 s | 0.51 s | 85 s | 178 MB |

The witness and proof times of `batch_d20_n2` were measured before the receiver of the reward was added, with 232,176 instead of 232,932 constraints. A later run on a busy machine gave no comparable numbers. The setup time is that of the current circuit.

### Not measured

- Proofs for any N other than 2, and any setup larger than 2^18.
- Memory use of the provers for these two circuits.
- Proving on a phone or in a browser.
- Anything on testnet or mainnet.
