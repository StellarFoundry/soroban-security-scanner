# Third-party corpus entries

Each subdirectory is one real-world contract and must carry a `PROVENANCE.toml`.
The policy is in [`docs/corpus-provenance.md`](../../docs/corpus-provenance.md)
and is enforced by `crates/soroban-scan-core/tests/corpus_provenance.rs`. Corpus
scanning and expected-findings checks live in
`crates/soroban-scan-core/tests/third_party_corpus.rs`.

| Entry | Source | License | Pinned commit | Expected findings |
| --- | --- | --- | --- | --- |
| `soroban-examples-atomic-swap` | [stellar/soroban-examples atomic_swap](https://github.com/stellar/soroban-examples/blob/2c482d3eafba836731fcde04569bf07aeac0aeaa/atomic_swap/src/lib.rs) | Apache-2.0 | `2c482d3` | `expected.toml` — unverified (no findings guessed) |
| `soroban-examples-liquidity-pool` | [stellar/soroban-examples liquidity_pool](https://github.com/stellar/soroban-examples/blob/2c482d3eafba836731fcde04569bf07aeac0aeaa/liquidity_pool/src/lib.rs) | Apache-2.0 | `2c482d3` | `expected.toml` — unverified (no findings guessed) |
| `soroban-examples-single-offer` | [stellar/soroban-examples single_offer](https://github.com/stellar/soroban-examples/blob/2c482d3eafba836731fcde04569bf07aeac0aeaa/single_offer/src/lib.rs) | Apache-2.0 | `2c482d3` | `expected.toml` — unverified (no findings guessed) |
| `openzeppelin-fungible-vault` | [OpenZeppelin/stellar-contracts fungible-vault](https://github.com/OpenZeppelin/stellar-contracts/blob/fccc8857c02a8a6255e2ee9525c772da6565fedd/examples/fungible-vault/src/contract.rs) | MIT | `fccc885` | `expected.toml` — unverified (no findings guessed) |
| `openzeppelin-fungible-merkle-airdrop` | [OpenZeppelin/stellar-contracts fungible-merkle-airdrop](https://github.com/OpenZeppelin/stellar-contracts/blob/fccc8857c02a8a6255e2ee9525c772da6565fedd/examples/fungible-merkle-airdrop/src/contract.rs) | MIT | `fccc885` | `expected.toml` — unverified (no findings guessed) |
| `openzeppelin-timelock-controller` | [OpenZeppelin/stellar-contracts timelock-controller](https://github.com/OpenZeppelin/stellar-contracts/blob/fccc8857c02a8a6255e2ee9525c772da6565fedd/examples/timelock-controller/src/contract.rs) | MIT | `fccc885` | `expected.toml` — unverified (no findings guessed) |

## Expected findings status

The expected-findings manifests for these entries record
`status = "unverified"` and `findings = []`. No scanner run was recorded when
the entries were added, so per the provenance policy ambiguity is documented
rather than invented. Promote an entry to `status = "verified"` only after
running the scanner, reviewing each finding, and recording the verified rule
id, severity, count, and confidence in its `expected.toml`.
