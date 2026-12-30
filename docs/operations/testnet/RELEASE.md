# Unicity testnet release

This network starts from a fresh genesis. Use fresh keys and test UCT only. Old balances, contracts, validator identities and seats do not carry over. A reset can erase all test assets.

## Update of 30 December 2026

New volunteers can now apply to join after a full replay. The node logs fewer routine messages. You can still [build your own binaries](../validator-handbook.md#optional-operator-builds).

Existing validators can keep using the old package. The chain, balances, keys and release digest stay the same. See [how to update a validator](UPGRADE.md#update-a-validator-on-the-same-network).

## Verify the release

Compare these values with the authenticated announcement. Follow the [release checks](NEXT-NETWORK.md) before using the RPC or starting a validator.

| Value | Published release |
|---|---|
| Release directory | `https://pos.staging.unicity.network/release` |
| SHA-256 of `SHA256SUMS` | `197bef8eed020aab7f19f739c2a49968b360f903e83299b60a7058c94cac2e00` |
| SHA-256 of `validator-container/SHA256SUMS` | `1bed48dba8e53925dbd2e8f4fc5efdd7c73878ce2c462852ee5969c8fe794400` |
| Chain ID | `435413691` |
| Block-zero hash | `0x58d7005b6d9bd95513a372a4d54d9af23fb307ecd36ec3b0251bed2ccdc2e1f0` |
| Trust-base genesis EntryID | `0xd6b4de659e58707018fb638993ebdfd5e136c41af60e19be617060cfd264cb7e` |
| RPC | `https://pos.staging.unicity.network/rpc/435413691` |
| Validator image ID | `sha256:8263ec9e7f145583fe738d59e12977e28c1229ac51cae9d10afae42a4e8432c4` |
| Node revision | `cafca777b7e836683b9c4f5b991dd12c64cae6c1` |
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
