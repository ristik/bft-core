# From regen12 to regen13

**Regen13 is not live yet.** This page is a draft. Every value written as `<regen13 ...>` is still unknown. Keep your regen12 validator running until the operator announces the switch (`<regen13 launch date>`, `<regen13 announcement>`).

## What changes

- Regen13 starts from a fresh genesis with a new random chain ID. Balances, contracts, stake, seats and validator identities do not carry over.
- Every participant needs new software and new configuration. Validators keep no keys, databases or volumes from regen12.
- There is no periodic renewal of your application. The network measures your service from certified data and can remove an unreliable validator. Poor service costs no stake.
- Seat rules, vote weights and the status output change. See [Seats, stake and service on regen13](../validator-handbook.md#seats-stake-and-service-on-regen13).
- The order of root leaders varies from cycle to cycle. There is nothing to configure.
- A validator started from a checkpoint can take part in ordinary root rounds while some registry records are still waiting to be applied.
- The EVM block minimum interval stays at 1 second. Expect about 2.3 seconds per block, as measured in a private trial.

## Developers

Add a new wallet network with chain ID `<regen13 chain ID>` and RPC URL `<regen13 RPC URL>`, and remove the regen12 entry. Get new test UCT from `<regen13 faucet URL>`. Redeploy your contracts. Get new values for any pinned genesis hash, trust-base EntryID or contract address. Do not reuse a private key that guards anything of value.

## Validator operators

The commands below are for the validator container. Run them only after the announcement.

### 1. Stop and delete regen12

If you also run a follower, stop it too. Check the volume names before deleting: this removes the regen12 keys, payee account and databases for good.

```bash
docker stop --time 60 unicity-node && docker rm unicity-node
docker stop --time 60 unicity-authority && docker rm unicity-authority
docker volume rm unicity-validator
docker rm -f unicity-follower; docker volume rm unicity-follower   # only if you ran a follower
```

Also remove the old image (`docker image rm`), the downloaded release files and any key backups. If you installed manually, stop `ureth`, the root, the shard node and the signing authority through your supervisor, then delete the validator home (`$UBFT_HOME`) and the old `ubft`, `unicity-reth` and `handoff-ubft` binaries. Never reuse a regen12 key.

### 2. Get the new release

Follow [Verify the release and image](../validator-handbook.md#verify-the-release-and-image) in an empty directory, with these values in place of the regen12 ones. Compare them with the operator's authenticated announcement and stop on any mismatch.

```bash
RELEASE='<regen13 release URL>'
BUNDLE="$RELEASE/validator-container"
CHAIN_ID='<regen13 chain ID>'
GENESIS_HASH='<regen13 block-zero hash>'
PIN='<regen13 UTB genesis EntryID>'
RELEASE_DIGEST='<regen13 release SHA-256>'
BUNDLE_DIGEST='<regen13 validator bundle SHA-256>'
IMAGE_ID='<regen13 image ID>'
HANDOFF_REVISION='<regen13 handoff revision>'
```

### 3. Start

You need the same kind of host and open ports as before. Unless the announcement says that your validator is part of the new genesis, you join as a new validator.

```bash
read -rp 'Public IPv4 address for the P2P listeners: ' PUBLIC_P2P_IP
docker volume create unicity-validator
timeout 10m docker run --rm --network host -v unicity-validator:/data "$IMAGE" \
  init --announce-addresses "/ip4/$PUBLIC_P2P_IP" \
  --seed-url "$RELEASE/checkpoints" --utb-genesis-id "$PIN"
docker run -d --name unicity-authority --restart=no --network host \
  -v unicity-validator:/data "$IMAGE" authority
docker run -d --name unicity-node --restart=no --network host \
  -v unicity-validator:/data "$IMAGE" run
```

Fund the new payee printed by `init` from `<regen13 faucet URL>` or a funded account. Then join. Read [stake](../validator-handbook.md#stake-and-votes) first: the container's `join` bonds one bond unit, and you cannot add to it later. Check that one unit meets the minimum stake (`<regen13 minimum stake>`).

```bash
timeout 45m bash -c 'until curl -fsS --max-time 4 http://127.0.0.1:29452/ 2>/dev/null | jq -e ".ready == true and (.followOnly // false) == false" >/dev/null; do sleep 10; done'
timeout 45m docker exec unicity-node ubft-validator join --yes
```

A free seat is filled at an election (`<regen13 election cadence>`), and only a limited number of seats change at each one. If the command times out, check status and resume with the same volume.

### 4. Check that it works

```bash
timeout 30s docker exec unicity-node ubft-validator status
```

- `generation.genesisHash` equals `<regen13 block-zero hash>`.
- `member` is `true`, `seat` is set and `rootEpoch` matches the public network.
- `quality.identityOffer.removals` is `0`.
- `certifiedTip` advances between two calls and `lastSignedUC` shows a certificate signed by your node.

Also compare a finalized block with the public RPC, as in [Join and check activation](../validator-handbook.md#join-and-check-activation), using port 18552 locally and `<regen13 RPC URL>`. Keep watching the node for the first few elections.
