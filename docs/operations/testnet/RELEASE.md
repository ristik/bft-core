# Unicity testnet release

This network starts from a fresh genesis. Use fresh keys and test UCT only. Old balances, contracts, validator identities and seats do not carry over. A reset can erase all test assets.

## Verify the release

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

## Testers

Open the [wallet]({{ORIGIN}}/demo/) in Firefox or Chromium. Get test UCT from the [faucet]({{ORIGIN}}/faucet/). Review the fee budget before a return. The [validator registry]({{ORIGIN}}/demo/pos.html) shows stake, votes and election results. See the [upgrade instructions](UPGRADE.md#developers) for existing applications.

Proof verification needs the stake-weighted checks and signed committee history in SDK 4.0.0. SDK 3.0.1 counts signatures and cannot verify these proofs.

SDK 4.0.0 is pending. Use the pinned release candidate `4.0.0-rc.4152485` or the browser demo.

## Validator operators

If you serve the old network, keep it running until your duties end. Follow the [install and join guide](UPGRADE.md#validator-operators) with a new volume and identity. Verify the checkpoint selected from the [catalog]({{RELEASE}}/checkpoints/index.json) against the genesis EntryID. The default bond is 100 test UCT. Allow another 1 UCT for gas. Joining requires an election.
