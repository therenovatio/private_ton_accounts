# Version-0 wallet contract

**This is an unaudited experiment. Do not use it with real funds.** It is meant for local tests and testnet only. So far it has only run in a local sandbox.

This document describes `contracts/wallet.tolk`: what it stores, which messages it accepts, what it checks and what it cannot do. [design.md](design.md) explains the whole system, and [prototype.md](prototype.md) describes the circuit behind the proofs.

## Contents

1. [Status](#status)
2. [Terms](#terms)
3. [Storage](#storage)
4. [Messages](#messages)
5. [Hashes](#hashes)
6. [Flows](#flows)
7. [Action list](#action-list)
8. [Other messages](#other-messages)
9. [Exit codes](#exit-codes)
10. [Get-methods](#get-methods)
11. [Invariants](#invariants)
12. [Measured cost](#measured-cost)
13. [Differences from the design](#differences-from-the-design)
14. [Known gaps](#known-gaps)

## Status

- The wallet pays when it receives a valid zero-knowledge proof. No owner key is visible on-chain.
- **There is no emergency exit.** The storage has room for an exit key, but the contract has no code that uses it. If Groth16 breaks, or if the owner loses the signing secret, the wallet salt or the policy salt, the funds cannot be recovered. The contract also cannot be upgraded, so a wallet that is deployed today can never gain an exit.
- **The registry is an experiment too.** [registry.md](registry.md) describes it. Most wallet tests use a small mock contract with a fixed set of roots. `tests/e2e.test.mjs` runs the wallet with the real registry.
- The verification key comes from a throwaway local setup. Whoever ran that setup could forge proofs.
- The contract has no extensions, and no message can change its code, its verifier or its registry address.
- **It is not Wallet V5 (W5) and is not compatible with it.** It reuses W5's idea of sending a ready-made action list, and `checkOutList` is adapted from `verify_c5_actions` in the [W5 source](https://github.com/ton-blockchain/wallet-contract-v5) (MIT licence, see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)).

| File | Contents |
| --- | --- |
| `contracts/wallet.tolk` | The logic, entry points and get-methods |
| `contracts/wallet-types.tolk` | Storage, messages, limits and exit codes |
| `scripts/lib/wallet.mjs` | The same layouts in JavaScript, for clients and tests |
| `tests/wallet.test.mjs` | Tests with real proofs. Run them with `npm run test:wallet` or `npm test` |
| `tests/contracts/mock-registry.tolk` | The mock registry, for tests only |
| `tests/e2e.test.mjs` | Tests with the real registry. Run them with `npm run test:e2e` |

## Terms

- **Root:** the hash that commits to all policies in the registry.
- **Payload:** the part of a request that travels through the registry unchanged. It holds the action and the proof.
- **Path A:** the wallet pays the gas. The request starts as an external message signed by the gas key.
- **Path B:** the sender pays the gas. The request starts as an ordinary message from any account to the registry.
- **Payment counter:** goes up by one with every accepted proof.
- **Gas counter:** goes up by one with every accepted external message.

## Storage

All integers are unsigned and big-endian unless the table says otherwise. An `address` is a standard internal address and takes 267 bits. The root cell has 860 bits and one reference.

| Field | Bits | Meaning | Can change? |
| --- | ---: | --- | --- |
| `formatVersion` | 8 | Layout of this storage. Always 0 | No |
| `groth16Disabled` | 1 | If set, the wallet refuses both paths. Reserved for the exit key | No, nothing can set it in version 0 |
| `gasCounter` | 32 | Next expected gas counter | Yes |
| `paymentCounter` | 32 | Next expected payment counter | Yes |
| `proofSystemId` | 8 | 0 means Groth16 with one public input. The wallet refuses to work with any other value | No |
| `gasPublicKey` | 256 | Ed25519 public key of the gas key | Yes, by proof |
| `walletCommitment` | 256 | Salted pointer to the owner's slot, see [prototype.md](prototype.md#byte-layouts) | No |
| `registry` | 267 | The only address that may confirm a root | No |
| `fixed` | reference | A cell with the three fields below | No |

| Field in `fixed` | Bits | Meaning |
| --- | ---: | --- |
| `verifierKeyHash` | 256 | Hash of the verification key, see below |
| `exitKeyCommitment` | 256 | Reserved for the exit key. Not used in version 0 |
| `exitCounter` | 32 | Reserved for the exit key. Always 0 |

The wallet address is the hash of the code and the initial data. In the initial data both counters are 0. Every field is therefore covered by the address.

`verifierKeyHash` is the SHA-256 hash of the compressed curve points alpha, beta, gamma, delta, IC[0] and IC[1], joined in this order (48 + 96 + 96 + 96 + 48 + 48 = 432 bytes). The contract does not compare the stored value with the key in its code. A wrong value does not weaken the checks, but it gives false information. The get-method `embeddedVerifierKeyHash` returns the correct one.

**Rules for clients that create wallets.** Three fields must be different for each wallet of one owner, or they link the wallets: `walletCommitment`, `gasPublicKey` and `exitKeyCommitment`. The salts and keys behind them must be different too. The exit-key scheme has not been chosen, so there is no real value for `exitKeyCommitment` yet. Use 32 random bytes for each wallet. The other fields are the same for every user of the same version and registry.

## Messages

`^` marks a reference to another cell.

### Payload

| Field | Bits | Meaning |
| --- | ---: | --- |
| `paymentCounter` | 32 | Must equal the stored counter |
| `validUntil` | 32 | Unix time. The payment is refused from this second on |
| `action` | see below | What the owner approved |
| `proof` | `^` | Cell with points A and C (384 bits each) and a reference to a cell with point B (768 bits), all compressed |

| Action | Kind, 8 bits | Content |
| --- | ---: | --- |
| Payment | `0x00` | `minBalance` in nanoGRAM, 4 to 124 bits, and `^` action list |
| Gas-key change | `0x01` | New Ed25519 public key, 256 bits |

`minBalance` is the lowest balance at which the wallet may make this payment. The balance includes the value that arrives with the forward. See [Minimum balance](#minimum-balance) for how to choose it.

### Request to the registry

Any account can send this message. In path A the wallet sends it.

| Field | Bits |
| --- | ---: |
| Opcode `0x50414131` | 32 |
| `wallet`, the address that receives the payload | 267 |
| `root` | 256 |
| `payload` | `^` |

### Forward from the registry to the wallet

| Field | Bits |
| --- | ---: |
| Opcode `0x50414132` | 32 |
| `checkedAt`, the time when the registry checked the root | 32 |
| `root` | 256 |
| `payload` | `^` |

The registry must send this message as non-bounceable and must attach all remaining value.

### External message, path A

| Field | Bits |
| --- | ---: |
| Opcode `0x50414133` | 32 |
| `signature` by the gas key | 512 |
| `gasCounter` | 32 |
| `validUntil` of this request, separate from the one in the payload | 32 |
| `forwardValue` in nanoGRAM | 4 to 124 |
| `root` | 256 |
| `payload` | `^` |

### Exit request

The opcode `0x50414134` is reserved. The wallet refuses every message that starts with it.

## Hashes

A tag is ASCII text, padded on the right with zero bytes to 16 bytes. Both hashes below are cell representation hashes, which are SHA-256 hashes over the cell's data and the hashes of its references.

### paymentHash

`paymentHash` is the hash of this cell. For a payment the cell has between 767 and 887 bits, depending on the size of `minBalance`, and one reference. For a gas-key change it has 1,019 bits.

| Field | Bits | Source |
| --- | ---: | --- |
| Tag `paa.pay.v0` | 128 | Constant |
| Global id of the network, signed | 32 | Blockchain configuration |
| Address of this wallet | 267 | The wallet itself |
| `paymentCounter` | 32 | Storage |
| `validUntil` | 32 | Payload |
| `proofSystemId` | 8 | Storage |
| `verifierKeyHash` | 256 | Storage |
| `action`, encoded exactly as in the payload, including its kind | 8 + 4 to 124 + `^`, or 8 + 256 | Payload |

The proof has one public input:

```
pubHash = SHA-256(root || walletCommitment || paymentHash), top three bits set to zero
```

`root` comes from the registry's message, and `walletCommitment` comes from the wallet's storage. This is the same calculation as in `contracts/harness.tolk`.

### Hash signed by the gas key

| Field | Bits |
| --- | ---: |
| Tag `paa.gas.v0` | 128 |
| Global id of the network, signed | 32 |
| Address of this wallet | 267 |
| `gasCounter`, `validUntil` | 32 each |
| `forwardValue` | 4 to 124 |
| `root` | 256 |
| `payload` | `^` |

The payload is covered through its reference, so the signature also covers the action and the proof.

### Test vectors

These vectors use dummy values, where `count(n)` is the 32 bytes `n`, `n+1`, … `n+31`. In all three, the global id is -239, the wallet address is `count(0x90)` in workchain 0 and `validUntil` is 1800000000.

- **Both `paymentHash` values:** `paymentCounter` is 5, `proofSystemId` is 0 and `verifierKeyHash` is `count(0x10)`. The payment has a `minBalance` of 1 GRAM and an empty action list, which is an empty cell. The gas-key change has the new key `count(0x50)`.
- **Hash signed by the gas key:** `gasCounter` is 7, `forwardValue` is 0.1 GRAM, `root` is `count(0x30)` and `payload` is an empty cell.

```
paymentHash, payment          2adfed2cbd86131bdf2b8a1652d461691c3e4e9babaa5f3c65422875c7f1229f
paymentHash, gas-key change   6cb97c9d7b73fc8d364213cf163eedec69e10eaaee392f17007ddf2295eb8c12
hash signed by the gas key    4df13084edbc8b0da860c7f269af6fbf1aa6d36d8bb49577a452f3ad11e8eba3
```

`npm run test:wallet` fails if this listing is out of date. The vectors were also computed with a separate Python script.

## Flows

### Path A: the wallet pays the gas

**Transaction 1, the external message.** The wallet does the following, in this order:

1. It reads the message and its storage.
2. It checks that Groth16 is not disabled, that the request has not expired and that the gas counter matches.
3. It checks the signature of the gas key.
4. It checks that `forwardValue` is at most 0.5 GRAM, and that the balance covers the reserve of 0.1 GRAM, the forwarded value and 15,000 gas at the price of the wallet's own workchain.
5. It accepts the message, which means that it agrees to pay.
6. It raises the gas counter, stores it and commits.
7. It sends the payload to the registry with `forwardValue`. The forwarding fees come out of this value. The message is bounceable and uses the ignore-errors mode. If the value does not cover the fees, the message is skipped and the gas counter stays used up.

If one of the steps 1 to 4 fails, TON drops the message. There is no transaction and the wallet pays nothing. These steps must fit in the 10,000 gas that TON grants before a contract accepts. The whole transaction takes 5,332 gas, whatever the payload contains, because the wallet does not open the payload here.

**Transaction 2, in the registry.** The registry checks that the root is recent and forwards the payload. If it refuses, the value bounces back to the wallet.

**Transaction 3, in the wallet.** This is the common part below.

### Path B: the sender pays the gas

A relayer or any other account sends the request to the registry with enough value attached. The gas key and the gas counter are not involved. The wallet must already be deployed.

### Common part: the forwarded request

The attached value pays for this transaction. The wallet never accepts gas costs from its own balance here.

1. The sender must be the stored registry address.
2. Groth16 must not be disabled, and the proof system must be known.
3. The registry's check must not be older than 600 seconds.
4. The payment must not have expired, and its counter must match.
5. For a payment, the action list must pass the [checks below](#action-list), and the balance must be at least the approved `minBalance`.
6. The wallet calculates `paymentHash` and `pubHash` and verifies the proof.
7. The wallet raises the payment counter. It then either installs the action list or stores the new gas key.

If a step fails, nothing changes. The attached value stays in the wallet, because the forward is non-bounceable.

### Deploying

A wallet can receive funds before it is deployed. There are two ways to deploy it:

- Send the first path A message together with the code and initial data. The wallet pays from the funds it already has.
- Let any account send a message that carries the code and initial data.

### Changing the gas key

A proof approves the new key. Use path B if the old key was stolen, so that the thief cannot interfere through the gas counter. The gas counter keeps its value. Requests signed by the old key stop working at once.

### Cancelling a payment

A payment with an empty action list is valid. It only raises the payment counter, so it cancels every other approval for the same counter value.

## Action list

The list has the format that TON uses for output actions (register c5):

```
out_list_empty$_ = OutList 0;
out_list$_ {n:#} prev:^(OutList n) action:OutAction = OutList (n + 1);
action_send_msg#0ec3c86d mode:(## 8) out_msg:^(MessageRelaxed Any) = OutAction;
```

The wallet accepts a list only if all of this is true:

- Every entry is a send-message action. Actions that change the code, reserve funds or change libraries are refused.
- There are at most 255 entries.
- Every send mode includes `+2` (ignore errors). This applies to both paths.
- A send mode uses no flags other than 1, 2, 64 and 128, and does not combine 64 with 128.

The wallet does not look inside the messages. Every message is allowed, including jetton transfers, contract calls and deployments.

**A message that cannot be sent is skipped.** The other messages are still sent, and the payment counter still goes up. The usual reason is a balance that is too low. The owner then has to approve a new payment. A suitable `minBalance` prevents this case.

**Mode `+64` lets a stranger choose the amount.** It adds the value that is left from the forward, and whoever delivers the payload decides how much that is. An approved jetton transfer or contract call in mode 64 can therefore arrive with almost no value, and the counter is used up. The proof covers only the mode, not the value. Clients should write a fixed amount into the message, use mode 3 (flags 1 and 2) and cover the amount with `minBalance`.

**Mode `+32` is refused** because, together with mode 128, it deletes an empty account. A wallet that is deployed again would start with counter 0, and old approvals that have not expired could be used again. Mode 128 without `+32` is allowed. It sends the whole balance and keeps the account.

### Minimum balance

The payload is public, so a stranger can deliver an approved payment at a moment of their choice. Path A creates such a moment itself: up to 0.5 GRAM of the wallet's balance is on its way to the registry and back. If the wallet paid at that moment, it could send the first messages of a list, skip the rest and use up the counter.

The owner therefore approves a `minBalance` with every payment. While the balance is lower, the wallet refuses the payment with exit code 417. Nothing changes, and the same proof works later, until it expires.

Clients should set `minBalance` to at least the sum of all amounts in the list, plus the forwarding fees of these messages, plus the gas for checking the proof. In path A the wallet pays for one failed attempt if the balance is too low, so the client should compare the balance first.

A `minBalance` of 0 switches the check off. The wallet then sends what it can afford and skips the rest.

## Other messages

| Incoming message | Reaction |
| --- | --- |
| Empty body, a comment or an unknown opcode | The value is kept and nothing else happens, as in W5 |
| Bounced message | The value is kept. The content is not read |
| Forward opcode from an address that is not the registry | Exit code 401. The value returns if the message is bounceable |
| Exit opcode | Exit code 410. The value returns if the message is bounceable |
| External message with an unknown opcode | Not accepted, no transaction |

## Exit codes

| Code | Meaning | Where |
| ---: | --- | --- |
| 9 | The message is too short or has missing references | Both |
| 63 | Unknown opcode in an external message, or unknown action kind | Both |
| 258 | A proof point is malformed, at infinity or outside the subgroup | Forward |
| 400 | The proof does not match this wallet and request | Forward |
| 401 | The sender is not the registry | Forward |
| 402 | The registry's check is older than 600 seconds | Forward |
| 403 | The payment has expired | Forward |
| 404 | Wrong payment counter | Forward |
| 405 | The action list has an entry that is not a send-message action | Forward |
| 406 | More than 255 actions | Forward |
| 407 | A send mode without `+2` | Forward |
| 408 | A send mode with a forbidden flag, or 64 together with 128 | Forward |
| 409 | Groth16 is disabled | Both |
| 410 | The exit path does not exist | Exit message |
| 411 | Wrong gas counter | External |
| 412 | Wrong gas-key signature | External |
| 413 | The balance does not cover the reserve, the forwarded value and the gas | External |
| 414 | `forwardValue` is above 0.5 GRAM | External |
| 415 | The stored proof system is unknown | Both |
| 416 | The external request has expired | External |
| 417 | The balance is below the `minBalance` that the owner approved | Forward |

Too little attached value ends with TON's out-of-gas code (-14 in the sandbox), or the transaction runs no code at all.

## Get-methods

| Method | Returns |
| --- | --- |
| `walletState` | `formatVersion`, `groth16Disabled`, `gasCounter`, `paymentCounter`, `proofSystemId`, `gasPublicKey`, `walletCommitment`, `registry`, `verifierKeyHash`, `exitKeyCommitment`, `exitCounter`, in this order |
| `embeddedVerifierKeyHash` | The hash of the verification key in the contract's code |

The W5 get-methods do not exist, so ordinary wallet apps do not recognise this contract.

## Invariants

This is the checklist for an auditor. The third column names the tests in `tests/wallet.test.mjs` that cover each point, by words from their titles.

| # | Invariant | Tests |
| ---: | --- | --- |
| 1 | No payment leaves and no gas key changes without a valid proof for exactly this wallet, network, payment counter, expiry time, action and root. Fees of path A and storage rent are the only other costs | "bound to the wallet", "bound to the network", "bound to the action list", "bound to the proof", "verifier key hash that the wallet stores", "exactly that key" |
| 2 | A proof works at most once, on one wallet and one network. The proof bytes play no role in this, only the counter | "used proof", "later counter", "bound to", "empty action list" |
| 3 | A refused forward, or an external message that is not accepted, changes no stored bit | Every test that uses `assertRejected` |
| 4 | Only the stored registry address can confirm a root, and only for 600 seconds | "comes from the registry address", "must be recent" |
| 5 | The payment counter rises only after a valid proof, and in the same transaction as the payment | "failing proof", "used proof" |
| 6 | Nobody can make the wallet spend gas without a signature by the gas key for this wallet and network | "does not accept", "does not pay for gas" |
| 7 | An accepted external message uses up its gas counter, even if a later step fails. The commit protects against a failure in the code. The ignore-errors mode of the forward protects against a failed send, which would undo the commit | "committed before", "forward that cannot be sent", "cannot be replayed" |
| 8 | Path A never takes the balance below 0.1 GRAM, even if all of the forwarded value is lost | "below the reserve", "reserve holds", "gas price of the masterchain" |
| 9 | A holder of only the gas key cannot send funds to anyone except the registry, at most 0.5 GRAM at a time, and cannot raise the payment counter or block path B | "stolen gas key" |
| 10 | Junk proofs from strangers cost the wallet nothing and block nothing | "bound to the action list", "too little attached value" |
| 11 | Only send-message actions can be installed, and no action can delete the wallet or change its code | "action list may not contain" |
| 12 | Deposits, bounced messages and unknown opcodes change only the balance | "deposits, bounced messages" |
| 13 | The exit message is always refused | "exit path does not exist" |
| 14 | A payment is not made while the balance is below the `minBalance` that the owner approved, and the refusal changes nothing | "waits until the balance", "cannot split a payment" |
| 15 | `pubHash` is below 2^253 and therefore below the scalar order of BLS12-381 | By construction. See also the harness tests |

Invariant 9 depends on a correct registry. The registry receives the forwarded value and has to pass it on.

## Measured cost

These numbers come from the local sandbox with the versions listed in [prototype.md](prototype.md#measurements). The sandbox's gas and message prices matched the mainnet configuration on 22 December 2026. The mock registry charges no fee. With the [real registry](registry.md#measured-gas) and its example fee, path A with one transfer costs 0.0093 GRAM. The figure of 0.0097 GRAM below is not directly comparable, because it includes the deployment of the wallet. `npm run test:wallet` prints the numbers again.

| Case | Gas in the wallet |
| --- | ---: |
| Path B, one GRAM transfer | 107,146 |
| Path B, one jetton transfer | 107,146 |
| Path B, three actions | 109,912 |
| Path B, gas-key change | 105,149 |
| Path A, one transfer | 5,332 + 107,146 |
| Path A, 255 actions | 5,332 + 458,428 |

| Total cost for the wallet's balance | GRAM |
| --- | ---: |
| Path A, one transfer, on top of the amount sent | 0.0097 |
| Path A with an invalid proof and an ordinary payload | 0.0085 |
| Path A with a junk payload, message of 65,335 bytes | 0.2161 |

The last figure comes from a one-off run that is not in the repository. It is an average over three messages. The fees depend on the size of the payload, and TON limits an external message to 65,535 bytes.

The unused part of the forwarded value returns to the wallet, so a client can attach more than it needs. The tests use 0.1 GRAM for one transfer and 0.5 GRAM for 255 actions.

## Differences from the design

These are the places where [design.md](design.md) left a choice open, or where this contract does something else.

| Topic | What this contract does | Reason |
| --- | --- | --- |
| Malformed messages | They are skipped, like a transfer without enough balance | The [TON page on send modes](https://docs.ton.org/foundations/messages/modes) says that `+2` does not cover malformed messages. Since [global version 8](https://github.com/ton-blockchain/ton/blob/master/doc/GlobalVersions.md) it does. The tests confirm it for a false source address and for a message cell that cannot be read |
| `+2` on path B | Required, although W5 requires it only for external messages | The wallet cannot tell which path a forward came from. The rule also prevents an old payment from staying open after a failed transfer |
| Balance check before paying | The owner approves a minimum balance. The wallet does not add up the amounts itself | Send modes 64 and 128 and the fees make the exact sum unknown before the action phase. See [Minimum balance](#minimum-balance) |
| Mode `+32` and unknown modes | Refused, although any message is allowed | See [Action list](#action-list) |
| Bounce rule for the message from the wallet to the registry | Bounceable | The design only fixes the second message, from the registry to the wallet. If the first one were not bounceable, the registry would keep the value whenever it refuses a root |
| Amount for the forward | Chosen in each request, signed by the gas key and limited to 0.5 GRAM | The design asks for a limited amount. A fixed amount could become too small if prices change |
| Age limit for the registry's check | 600 seconds | The design gives no number. The limit adds to the registry's own grace period |
| Minimum balance | 0.1 GRAM, for path A only | A proof may spend the whole balance, because the owner approved it |
| Unknown opcodes | Accepted as deposits | This follows W5. Refusing them would return transfers that carry a comment |

## Known gaps

- **No exit, no upgrade.** See [Status](#status).
- **An emptied wallet can be deleted in the end.** If a wallet cannot pay its storage rent for a long time, TON freezes it and may later delete it. After a new deployment its counters start at 0, and a payment that has not expired can be made again. A sandbox test confirms this. Use short expiry times, and keep the reserve in the wallet.
- **Anyone can deliver an approved payment.** The payload is public as soon as it is sent. Another person can deliver it earlier, or with less value attached. The approved `minBalance` protects against a delivery at a moment when the balance is too low. If a client sets it to 0 or too low, a stranger can still cause a payment that is only partly made and uses up the counter. The amount that a message in mode 64 carries is never protected. A payment should therefore not depend on value that a relayer promises to attach.
- **A stolen gas key wastes gas.** It can use up everything above the reserve in fees. A single message with a large junk payload cost the wallet 0.216 GRAM in a sandbox run, and there is no limit on how many messages the key can send. At that rate, 100 GRAM would last for about 460 messages (an estimate). The remedy is a gas-key change through path B.
- **Payments go one at a time.** Each proof names the next payment counter, so two payments cannot wait side by side. One payment can hold up to 255 messages.
- **The wallet trusts the registry address completely.** A wrong address in the initial data locks the funds. So does a wrong `proofSystemId` or a wrong `walletCommitment`.
- **The commit is tested on a modified copy.** No known input makes the code after the commit in path A stop with an error. The test for the commit therefore uses a copy of the contract with an added failure. A forward that cannot be sent is a different case, and it is tested on the real contract.
- **Not tested:** testnet or mainnet, congestion, and very large messages near TON's limits.
- **Wallets on the masterchain are only partly tested.** The contract works in any workchain and uses the gas price of its own workchain for the reserve, which is tested. Complete payments were only tested in workchain 0.
- **The verification key is compiled into the code.** Every new setup gives a new code and new addresses.
- The generated verifier is GPL template code and is not in this repository. The compiled wallet contains it. See [Licences](prototype.md#licences).
