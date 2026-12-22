# Private account abstraction on TON

One hidden policy controls many TON wallets, and nothing on-chain states that those wallets share an owner. A policy is the rule that decides who may spend, for example "whoever knows this key". Each wallet stores only a salted hash that points to its policy. To spend, the owner supplies a zero-knowledge proof that the hidden policy approved this exact payment.

## Status

**This is an unaudited experiment. Do not use it to hold real funds.**

- It is meant for local tests and TON testnet only.
- The proving keys come from a throwaway local setup. Whoever runs such a setup could forge proofs.
- It is **not quantum-safe yet**. A large enough quantum computer could forge the proofs used here. No quantum-safe replacement for the private proof is known to run on TON today, so the design keeps the proof system replaceable for each wallet and tracks the question as an [open TODO](docs/design.md#post-quantum-security-open-todo).
- The design document describes more than the prototype builds. The circuits, a version 0 wallet and a version 0 registry exist and run together in a local sandbox. There is no emergency exit, no indexer, no app and no way to move to a new registry.

## Credit

The idea is Vitalik Buterin's, published for Ethereum as [Private account abstraction](https://ethresear.ch/t/private-account-abstraction/26517) on 22 December 2026, joint work with [@ncsgy](https://x.com/VitalikButerin/status/2135383223748407527). This repository adapts it to TON. Neither of them has reviewed or endorsed this version.

## Documentation

- [docs/design.md](docs/design.md): the system design, its security and privacy limits, the post-quantum plan and the open questions.
- [docs/prototype.md](docs/prototype.md): the circuit and the verifier, how to run everything, exact byte layouts and measurements.
- [docs/wallet.md](docs/wallet.md): the version 0 wallet contract, its layouts, flows, exit codes, costs and known gaps.
- [docs/registry.md](docs/registry.md): the version 0 registry that all wallets share, its contract, its two circuits, costs and known gaps.

## Repository layout

| Path | Contents |
| --- | --- |
| `circuits/` | Zero-knowledge circuits, written in Circom |
| `contracts/` | The version 0 wallet ([docs/wallet.md](docs/wallet.md)), the version 0 registry ([docs/registry.md](docs/registry.md)) and a separate harness for measuring gas, all written in Tolk. The proof verifiers they need are generated into `build/` and not committed |
| `tests/` | Tests |
| `scripts/` | Build and setup scripts |
| `docs/` | Design, wallet, registry and prototype documentation |

## Licence

This repository is licensed under the GNU General Public License, version 3 (GPL-3.0-only). See [LICENSE](LICENSE). The wallet contract contains adapted code from Wallet V5 (MIT), see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The licences of the tools it uses are listed in [Licences](docs/prototype.md#licences).
