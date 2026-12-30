# Unicity testnet release

This network starts from a fresh genesis. Use fresh keys and test UCT only. Old balances, contracts, validator identities and seats do not carry over. A reset can erase all test assets.

## Verify the release

Compare these values with the authenticated announcement. Follow the [release checks](NEXT-NETWORK.md) before using the RPC or starting a validator.

| Value | Published release |
|---|---|
| Release directory | `https://pos.staging.unicity.network/release` |
| SHA-256 of `SHA256SUMS` | `197bef8eed020aab7f19f739c2a49968b360f903e83299b60a7058c94cac2e00` |
| SHA-256 of `validator-container/SHA256SUMS` | `98ab3873aad342531fd5473dee38ea0c0932e750be5cf5db95fdb998fe217f03` |
| Chain ID | `435413691` |
| Block-zero hash | `0x58d7005b6d9bd95513a372a4d54d9af23fb307ecd36ec3b0251bed2ccdc2e1f0` |
| Trust-base genesis EntryID | `0xd6b4de659e58707018fb638993ebdfd5e136c41af60e19be617060cfd264cb7e` |
| RPC | `https://pos.staging.unicity.network/rpc/435413691` |
| Validator image ID | `sha256:100fc233fd1ff5df2e9e6ce3708105a54a9b123d024f5187b371aba63f349ded` |
| Node revision | `41a510db51d880c6f518b49da1c183f6781d4c09` |
| Root network ID | `3` |
| Validator registry | `0xff00000000000000000000000000000000000003` |
| Seal registry | `0xff00000000000000000000000000000000000002` |
| Stake custody | `0xc399A50Da6437b10e26AEf8DB67EB7f79f8f1D93` |
| Election | `0x051A08C2e5262403690784A4FF712809d55A53c3` |
| Reward pool | `0x0b53591d38dcc0367938D4B2738a9BFC27eE7b48` |
| Election interval | `600` root rounds and `1200` certified seconds |
| Wallet | https://pos.staging.unicity.network/demo/ |
| Validator page | https://pos.staging.unicity.network/demo/pos.html |
| Faucet | https://pos.staging.unicity.network/faucet/ |
| Checkpoint catalog | https://pos.staging.unicity.network/release/checkpoints/index.json |
| Problem reports | [Unicity Labs Discord](https://discord.gg/PGzNZT5uVp) or [GitHub issues](https://github.com/ristik/bft-core/issues) |

The [verified manifest](NEXT-NETWORK.md) gives the remaining deployment details. The wallet verifies the bridge addresses against the certified genesis table.

## Testers

Open the wallet in Firefox or Chromium. Get test UCT from the faucet. Review the fee budget before a return. The validator registry shows stake, votes and election results. See the [upgrade instructions](UPGRADE.md#developers) for existing applications.

Proof verification needs the stake-weighted checks and signed committee history in SDK 4.0.0. SDK 3.0.1 counts signatures and cannot verify these proofs.

SDK 4.0.0 is not released yet, and testing does not need to wait for it. For JavaScript install `@unicitylabs/state-transition-sdk@4.0.0-rc.4152485` from npm; the suffix is the Git commit. For Java and Rust build the `main` branch of [state-transition-sdk-java](https://github.com/unicitynetwork/state-transition-sdk-java) or [state-transition-sdk-rust](https://github.com/unicitynetwork/state-transition-sdk-rust). The browser demo needs no SDK.

## Validator operators

The previous network has been stopped, so an old validator has no duties left and can be stopped. Follow the [install and join guide](UPGRADE.md#validator-operators) with a new volume and identity. Verify the checkpoint selected from the catalog above against the genesis EntryID. The minimum bond starts at 100 UCT and the voting limit at 200 UCT. Check the current values on the validator page above before funding. The Foundation can change both. The container defaults to the current minimum. Allow another 1 UCT for gas. Joining requires an election.
