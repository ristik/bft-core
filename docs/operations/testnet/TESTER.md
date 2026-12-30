# Unicity public testnet: instructions for an external tester

**Test value only.** UCT here is disposable gas. The network operator may reset the network at any time, without notice, compatibility or migration, and
every balance and transaction is then gone ([NOTICE](../../../deploy/testnet/NOTICE.txt)). Never use a key that guards anything valuable; make a new one for this network.
There is a single aggregator. In every round the roots verify a consistency proof that it only added entries to its tree and changed or removed none. It can still delay or refuse requests.

## Public testnet (current generation)

Start with the [release checks](NEXT-NETWORK.md). Use the same shell for the commands below. The checked manifest supplies the chain ID, block-zero hash, RPC URL, trust pin and contract addresses. Compare them with the [release page](RELEASE.md). After a reset, start again with a fresh account and a new wallet profile.

## 1. Check that the endpoint is the published network

Set `PACKAGE` to the checkout of the published package. From the directory holding the checked manifest, run:

```bash
export ETH_RPC_URL="$RPC"
# Set PACKAGE to the checked-out bft-core repository at the release revision.
python3 "$PACKAGE/deploy/testnet/tester-check.py" --rpc "$ETH_RPC_URL" --manifest manifest.json
```

It needs only Python 3 and sends no transaction. `ok` on chain ID, `net_version` and block-zero hash means the endpoint serves the published network. Exit status 1
and a line starting `FAIL` means it does not (a wrong URL, or the network was reset since you copied the values): stop and do not sign anything for it. Exit status 2 means the
endpoint or the values could not be read. Add `--wait 30` to require a new block within 30 seconds. At launch expect an EVM block about every 9 s. The 8 s minimum separates certifications. Once a block is ready, finality typically takes under 2 s. A transaction can wait for the next block, and handoffs can take longer.
The check proves identity, not safety: it cannot tell a malicious endpoint that repeats the published values from the real one, so take the values from the operator's channel, not from the endpoint.

The Foundation can change the pace after 2,000 units of root progress and one hour of certified time. The roots switch together when they acknowledge the change. All validators use the new interval from the next EVM block. You can keep using the same wallet and RPC. To see the current settings with Foundry's `cast`, use the validator registry from the checked manifest.

```bash
cast call "$(jq -er .pos.registry manifest.json)" \
  'parameters()((uint64,uint64,uint64,uint64),uint32,uint64,uint64)' --rpc-url "$ETH_RPC_URL"
```

Read the first four numbers in milliseconds. At launch these are 800 for a root round, 500 for its earliest end when a request is waiting, 8000 for the EVM interval and 18000 for the shard timeout (T2). The remaining numbers give the record version, change ID and first EVM block using the settings. The last two are zero at genesis.

## 2. Make a wallet for this network

Any EVM wallet works. Add a custom network with:

| field | value |
|---|---|
| network name | Unicity testnet followed by the chain ID |
| RPC URL | `$RPC` from the checked manifest |
| chain ID | Decimal `$CHAIN_ID` |
| currency symbol | `UCT` (18 decimals) |

Create a **new** account for it. The gateway does not serve `eth_feeHistory`, so a wallet that cannot estimate fees without it needs a legacy (gas-price) transaction: choose that option, or set the gas price by hand (`eth_gasPrice` returns it). A wallet that pinned a previous generation's chain ID or block-zero hash is wrong after a reset; remove that network and add it again.

With command-line tools (Foundry's `cast`):

```sh
test "$(cast chain-id)" = "$CHAIN_ID"
test "$(cast block 0 --field hash)" = "$GENESIS_HASH"
```

## 3. Get test UCT

Open the faucet at `${RELEASE%/release}/faucet/`. Use the recipient address field or connect a wallet on this network. Solve the captcha and claim. The default is 200 test UCT per address every 24 hours, subject to the daily limit and available balance. If the wallet reports an RPC conflict, remove the old network entry. Wait for the transaction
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
when a rate limit is reached. The sustained RPC budgets are 20 requests per second per address and 400 overall. Logs, block receipts, account proofs and block history proofs also share a limit of 4 per address and 40 overall. Wait a second and retry. A receipt with status 1 means the transaction is in a block. To check that the block is certified by the network, compare the receipt's block hash with the block at that height and check that the finalized head has reached it.

Explorers and indexers: the protocol's own calls at the start of a block have no receipt, so events emitted during them (for example `OutputReserved` or `ModuleStalled` of the validator registry) are not in `eth_getLogs`, receipts or the logs bloom. Events of ordinary transactions are. See [registry events that no log shows](../validator-handbook.md#registry-events-that-no-log-shows) for what to read instead.

## 5. What to report

Report problems on the [Unicity Labs Discord](https://discord.gg/PGzNZT5uVp) or as a [GitHub issue](https://github.com/ristik/bft-core/issues). Include the chain ID and block-zero hash you used, the UTC time, the transaction hash
or request you sent, the response you got, and the output of `tester-check.py`. Do not send private keys.

## 6. If the network runs the proof-of-stake profile

The governed network uses the `vr-pos16` profile. The verified manifest lists the contract addresses under `pos`.

The following commands read the current contracts without registering a validator. To run your own validator, follow the [validator handbook](../validator-handbook.md#quick-start-with-the-validator-container).

```bash
POS=$(jq -e --arg genesis "$GENESIS_HASH" 'select(.genesis_hash == $genesis) | .pos' manifest.json)
REG=$SEAL_REGISTRY
CUSTODY=$(jq -er .custody <<< "$POS")
ELECTION=$(jq -er .election <<< "$POS")
REWARD_POOL=$(jq -er .rewardPool <<< "$POS")
cast call "$REG" 'progress()(uint64)'                 # ordinary root rounds
cast call "$REG" 'ucTime()(uint64)'                   # certified seconds
cast call "$REG" 'recordCount()(uint64)'              # root records
cast call "$CUSTODY" 'recordCursor()(uint64)'         # applied records
cast call "$ELECTION" 'thresholds()(uint256,uint256)' # round and UC second
cast call "$ELECTION" 'openResult()(bytes32)'         # open election result
cast call "$REWARD_POOL" 'available()(uint256)'       # funded balance yet to allocate
cast balance "$REWARD_POOL"
```

The election requires both thresholds. The reward rate is in UCT per 1,000 certified seconds. The pool divides rewards by installed voting weight.

A `progress` that stops rising, or `recordCursor` staying below `recordCount` for long, is worth reporting (section 5). Anyone can call the reward pool's permissionless `closeInterval()` (it closes the next interval and credits the committee's payees; it fails with `NothingToDo` when none is due); only a payee can claim its credit, so a tester cannot claim anyone's reward. For staking, retirement and withdrawal see [install and join](UPGRADE.md#validator-operators).


## 7. Integrate with the wallet or NB2

Proof verification requires the stake-weighted checks in SDK 4.0.0. See the [release page](RELEASE.md) for availability and the [pinned SDK revisions](../../../deploy/testnet/sdk-clients/pins.json) for the acceptance clients.
The JavaScript acceptance client and the demo use commit `4152485abd609b9fb6937289088a83f1a3ac37a6`. The demo uses the npm release candidate `4.0.0-rc.4152485`.
SDK 3.0.1 can send requests and decode proofs, but it cannot verify them on this network because it counts signatures while the network weights votes by stake.
It also cannot verify the signed history of root committee changes across epochs.

The [reference wallet pinned by the package](../../../deploy/testnet/bridge/pins.json)
verifies the vault, recovery and ERC20 factory against the certified genesis
table. Keep the release SHA-256 for the transaction limits and the UTB pin for
the chain. See the [operator checks](../validator-handbook.md#native-bridge).

Open `${RELEASE%/release}/demo/` or follow the [wallet CLI guide](https://github.com/ristik/native-bridge-plugins/blob/4e5a00fd50bfe18027dbef0de3c6a07083f033f9/docs/nb2-wallet-guide.md). Use the `nb2-release.json` digest from `release.sums` and `$PIN` for trust history. The aggregator at `/aggregator` and signed history at `/api/v1/trustbases` share the RPC origin.
