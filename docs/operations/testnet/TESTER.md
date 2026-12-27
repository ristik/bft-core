# Unicity public testnet: instructions for an external tester

**Test value only.** UCT here is disposable gas. The network operator may reset the network at any time, without notice, compatibility or migration, and
every balance and transaction is then gone ([NOTICE](../../../deploy/testnet/NOTICE.txt)). Never use a key that guards anything valuable; make a new one for this network.
There is a single aggregator, and the root trusts its signature: it does not verify the aggregator's tree (no consistency proof).

## Public testnet (current generation)

| Field | Value |
|---|---|
| Generation | `tn-public-regen12` |
| RPC | `https://pos.staging.unicity.network/rpc/1451541132` |
| Faucet | [Get test UCT](https://pos.staging.unicity.network/faucet/) |
| EVM chain ID | `1451541132` (`0x5684c28c`) |
| EVM block-zero hash | `0x750fe4c6e92e067101d428d1a753b9bf027e76dd78c556d7b3052f85e49bba4b` |
| Signed UTB genesis EntryID | `0xeccee8b870b02a78a8fb24f4e71e51a74b95cb6e55e51a39e086577485fd6d69` |
| NB2 release SHA-256 | `5a54561deae6b96f0f84cf347984e9f02faff9341632a9dfd6de8a73c653e13d` |
| EVM block interval | 1 s target and 1 s certified minimum |
| [Validator container inventory](https://pos.staging.unicity.network/release/validator-container/SHA256SUMS) SHA-256 | `6904a4206799f0817584e4e8a761c517b9ea40dd01fb8566387336b6255d2678` |
| Validator image ID | `sha256:dbd0212f280327e3750ad4ab627ea04322147be3f28b6d515634e4b2dfdd0f27` |
| Checkpoint runtime revision | `f5d99402854afc436ef753f18a4acfa6b226c449` |
| PoS election cadence | 1,334 units of certified progress and 1,200 seconds of certified time |

Compare the [validator announcement](https://pos.staging.unicity.network/release/validator-container/announcement.json), [public manifest](https://pos.staging.unicity.network/release/manifest.json) and [NB2 release digest](https://pos.staging.unicity.network/release/SHA256SUMS) with the operator’s authenticated announcement. Stop on any mismatch. After a reset, obtain fresh pins and add a new wallet profile with the generation-specific RPC above.

For the next network, use the [release values](NEXT-NETWORK.md) and [upgrade instructions](UPGRADE.md#developers). The examples below use the current network. Start with a new account and compare the chain ID and block-zero hash before sending anything.

## 1. Check that the endpoint is the published network

Run from the bft-core checkout.

```bash
export ETH_RPC_URL=https://pos.staging.unicity.network/rpc/1451541132
python3 deploy/testnet/tester-check.py --rpc "$ETH_RPC_URL" --chain-id 1451541132 \
  --genesis-hash 0x750fe4c6e92e067101d428d1a753b9bf027e76dd78c556d7b3052f85e49bba4b
```

It needs only Python 3 and sends no transaction. `ok` on chain ID, `net_version` and block-zero hash means the endpoint serves the published network. Exit status 1
and a line starting `FAIL` means it does not (a wrong URL, or the network was reset since you copied the values): stop and do not sign anything for it. Exit status 2 means the
endpoint or the values could not be read. Add `--wait 30` to require a new block within 30 seconds. Certification and handoffs can delay block production past the target.
The check proves identity, not safety: it cannot tell a malicious endpoint that repeats the published values from the real one, so take the values from the operator's channel, not from the endpoint.

## 2. Make a wallet for this network

Any EVM wallet works. Add a custom network with:

| field | value |
|---|---|
| network name | Unicity testnet 1451541132 |
| RPC URL | `https://pos.staging.unicity.network/rpc/1451541132` |
| chain ID | `1451541132` |
| currency symbol | `UCT` (18 decimals) |

Create a **new** account for it. The gateway does not serve `eth_feeHistory`, so a wallet that cannot estimate fees without it needs a legacy (gas-price) transaction: choose that option, or set the gas price by hand (`eth_gasPrice` returns it). A wallet that pinned a previous generation's chain ID or block-zero hash is wrong after a reset; remove that network and add it again.

With command-line tools (Foundry's `cast`):

```sh
cast wallet new                      # prints an address and a private key; keep the key private
cast chain-id                        # must print 1451541132
cast block 0 --field hash            # compare with the block-zero hash above
```

## 3. Get test UCT

Open the [faucet](https://pos.staging.unicity.network/faucet/), connect a wallet on the current generation, solve the captcha and claim. New generations also offer a recipient address field for claiming without connecting a wallet. A claim gives 200 test UCT, once per address every 24 hours, subject to
availability. The faucet verifies the address, chain ID and block-zero hash. If MetaMask reports an RPC conflict when adding the network, remove the old entry named in the error. The legacy faucet used the name `Unicity testnet` and the unversioned `/rpc` URL. Wait for the transaction
it reports to have a successful receipt:

```bash
read -rp 'Faucet transaction hash: ' TX_HASH
read -rp 'Wallet address: ' WALLET_ADDRESS
cast receipt "$TX_HASH"                     # status 1 (success)
cast balance "$WALLET_ADDRESS"
```

## 4. Send a transaction

```bash
read -rp 'Recipient address: ' RECIPIENT
cast send "$RECIPIENT" --value 1000000000000000wei --legacy --interactive
```

`--legacy` is needed: without it `cast` estimates EIP-1559 fees with `eth_feeHistory`, which the gateway does not allow (it serves `eth_gasPrice` instead), and the send fails.

The gateway accepts the ordinary read methods and `eth_sendRawTransaction`; it refuses signing, admin and Engine methods, batches and bodies over 16 KiB (a raw
transaction, `eth_call` or `eth_estimateGas` may be up to 4.5 MiB, so a bridge redemption fits), and answers `429`
above 10 requests per second per client IP, and the gateway also has a 100 requests per second budget for everyone together, so a busy network can answer `429` below your own 10 per second. Wait a second and retry. A receipt with status 1 means the transaction is in a block. To check that the block is certified by the network, compare a
block's hash on your endpoint with the operator's status page for the same height.

Explorers and indexers: the protocol's own calls at the start of a block have no receipt, so events emitted during them (for example `OutputReserved` or `ModuleStalled` of the validator registry) are not in `eth_getLogs`, receipts or the logs bloom. Events of ordinary transactions are. See [registry events that no log shows](../validator-handbook.md#registry-events-that-no-log-shows) for what to read instead.

## 5. What to report

Report to the operator's published reporting channel (the incident owner role answers it): the chain ID and block-zero hash you used, the UTC time, the transaction hash
or request you sent, the response you got, and the output of `tester-check.py`. Do not send private keys.

## 6. If the network runs the proof-of-stake profile

Regen12 runs the `vr-pos16` profile. The release manifest lists the contract addresses under `pos`. Everything in [NOTICE](../../../deploy/testnet/NOTICE.txt) applies, and **stake and reward credits are test value that vanishes on reset**.

The following commands read the current contracts without registering a validator. To run your own validator, follow the [validator handbook](../validator-handbook.md#public-testnet-current-generation).

```bash
POS=$(curl -fsS https://pos.staging.unicity.network/release/manifest.json | jq -e --arg genesis \
  0x750fe4c6e92e067101d428d1a753b9bf027e76dd78c556d7b3052f85e49bba4b \
  'select(.genesis_hash == $genesis) | .pos')
REG=0xff00000000000000000000000000000000000002
CUSTODY=$(jq -er .custody <<< "$POS")
ELECTION=$(jq -er .election <<< "$POS")
REWARD_POOL=$(jq -er .rewardPool <<< "$POS")
cast call "$REG" 'progress()(uint64)'                 # ordinary root rounds
cast call "$REG" 'recordCount()(uint64)'              # root records
cast call "$CUSTODY" 'recordCursor()(uint64)'         # applied records
cast call "$ELECTION" 'thresholds()(uint256,uint256)' # round and UC second
cast call "$ELECTION" 'openResult()(bytes32)'         # open election result
cast call "$REWARD_POOL" 'available()(uint256)'       # funded balance yet to allocate
cast balance "$REWARD_POOL"
```

A `progress` that stops rising, or `recordCursor` staying below `recordCount` for long, is worth reporting (section 5). Anyone can call the reward pool's permissionless `closeInterval()` (it closes the next interval and credits the committee's payees; it fails with `NothingToDo` when none is due); only a payee can claim its credit, so a tester cannot claim anyone's reward. For staking, retirement and withdrawal see the [validator handbook](../validator-handbook.md#4-apply-stake-and-join).


## 7. Integrate with the wallet or NB2

Only SDK 4.0.0 can verify proofs on the next network. See the [release page](RELEASE.md) for availability and the [pinned SDK revisions](../../../deploy/testnet/sdk-clients/pins.json) for the acceptance clients.
The JavaScript acceptance client and the demo use commit `4152485abd609b9fb6937289088a83f1a3ac37a6`. The demo uses the npm release candidate `4.0.0-rc.4152485`.
SDK 3.0.1 can send requests and decode proofs, but it cannot verify them on this network because it counts signatures while the network weights votes by stake.
It also cannot verify the signed history of root committee changes across epochs.

The [reference wallet pinned by the package](../../../deploy/testnet/bridge/pins.json)
verifies the vault, recovery and ERC20 factory against the certified genesis
table. Keep the release SHA-256 for the transaction limits and the UTB pin for
the chain. See the [operator checks](../validator-handbook.md#native-bridge).

Use the [browser wallet](https://pos.staging.unicity.network/demo/) or the [pinned NB2 CLI setup](https://github.com/ristik/native-bridge-plugins/blob/6e7a9d16f38932215a877bda5d3966022b975845/docs/nb2-wallet-guide.md#connect-the-cli-to-the-public-testnet). Use the SHA-256 and UTB EntryID above to pin the [NB2 manifest](https://pos.staging.unicity.network/release/nb2-release.json) and trust history. The [aggregator endpoint](https://pos.staging.unicity.network/aggregator) and [UTB history endpoint](https://pos.staging.unicity.network/api/v1/trustbases) share the RPC origin.
