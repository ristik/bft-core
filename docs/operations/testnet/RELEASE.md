# Unicity testnet release

This network starts from a fresh genesis. Use fresh keys and test UCT only. Old balances, contracts, validator identities and seats do not carry over. A reset can erase all test assets.

## Verify the release

**Draft for launch.** Fill in the marked fields and remove this notice before publication.

Compare these values with the authenticated announcement. Follow the [release checks](NEXT-NETWORK.md) before using the RPC or starting a validator.

| Value | Published release |
|---|---|
| Release directory | `{{RELEASE}}` |
| SHA-256 of `SHA256SUMS` | `{{RELEASE_DIGEST}}` |
| SHA-256 of `validator-container/SHA256SUMS` | `{{BUNDLE_DIGEST}}` |
| Chain ID | `{{CHAIN_ID}}` |
| Block-zero hash | `{{GENESIS_HASH}}` |
| Trust-base genesis EntryID | `{{PIN}}` |
| RPC | `{{RPC}}` |
| Validator image ID | `{{IMAGE_ID}}` |
| Node revision | `{{HANDOFF_REVISION}}` |
| Root network ID | `{{NETWORK_ID}}` |
| Validator registry | `{{REGISTRY}}` |
| Seal registry | `{{SEAL_REGISTRY}}` |
| Stake custody | `{{CUSTODY}}` |
| Election | `{{ELECTION}}` |
| Reward pool | `{{REWARD_POOL}}` |
| Election interval | `{{CADENCE_ROUNDS}}` root rounds and `{{CADENCE_SECONDS}}` certified seconds |
| Wallet | {{ORIGIN}}/demo/ |
| Validator page | {{ORIGIN}}/demo/pos.html |
| Faucet | {{ORIGIN}}/faucet/ |
| Checkpoint catalog | {{RELEASE}}/checkpoints/index.json |
| Problem reports | [Unicity Labs Discord](https://discord.gg/PGzNZT5uVp) or [GitHub issues](https://github.com/ristik/bft-core/issues) |

The [verified manifest](NEXT-NETWORK.md) gives the remaining deployment details. The wallet verifies the bridge addresses against the certified genesis table.

## Testers

Open the wallet in Firefox or Chromium. Get test UCT from the faucet. Review the fee budget before a return. The validator registry shows stake, votes and election results. See the [upgrade instructions](UPGRADE.md#developers) for existing applications.

Proof verification needs the stake-weighted checks and signed committee history in SDK 4.0.0. SDK 3.0.1 counts signatures and cannot verify these proofs.

SDK 4.0.0 is not released yet, and testing does not need to wait for it. For JavaScript install `@unicitylabs/state-transition-sdk@4.0.0-rc.4152485` from npm; the suffix is the Git commit. For Java and Rust build the `main` branch of [state-transition-sdk-java](https://github.com/unicitynetwork/state-transition-sdk-java) or [state-transition-sdk-rust](https://github.com/unicitynetwork/state-transition-sdk-rust). The browser demo needs no SDK.

## Validator operators

The previous network has been stopped, so an old validator has no duties left and can be stopped. Follow the [install and join guide](UPGRADE.md#validator-operators) with a new volume and identity. Verify the checkpoint selected from the catalog above against the genesis EntryID. The minimum bond starts at 100 UCT and the voting limit at 200 UCT. Check the current values on the validator page above before funding. The Foundation can change both. The container defaults to the current minimum. Allow another 1 UCT for gas. Joining requires an election.
