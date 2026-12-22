# From regen12 to regen13

**Regen13 is not live yet.** This page is a draft. Every value written as `<regen13 ...>` is still unknown. Keep your regen12 validator running until the operator confirms that its regen12 duties have ended (`<regen13 announcement>`). A launch date (`<regen13 launch date>`) alone is not a signal to stop.

## What changes

- Regen13 starts from a fresh genesis with a new random chain ID. Balances, contracts, stake, seats and validator identities do not carry over.
- Every participant needs new software and new configuration. Regen13 uses no keys, databases or volumes from regen12.
- There is no periodic renewal of your application. The network measures your service from certified data and can remove an unreliable validator. Poor service costs no stake.
- Seat rules, vote weights and the status output change. See [Seats, stake and service on regen13](../validator-handbook.md#seats-stake-and-service-on-regen13).
- The order of root leaders varies from cycle to cycle. There is nothing to configure.
- A validator started from a checkpoint can take part in ordinary root rounds while some registry records are still waiting to be applied.
- The EVM block minimum interval stays at 1 second. Expect about 2.3 seconds per block, as measured in a private trial.

## Developers

Add a new wallet network with chain ID `<regen13 chain ID>` and RPC URL `<regen13 RPC URL>`, and remove the regen12 entry. Get new test UCT from `<regen13 faucet URL>`. Redeploy your contracts. Get new values for any pinned genesis hash, trust-base EntryID or contract address. Do not reuse a private key that guards anything of value.

## Validator operators

The commands below are for the validator container.

### 1. Get and verify the new release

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

### 2. Stop regen12

1. Confirm that the operator has ended regen12 duties. Until then, keep serving.
2. List what is running and what it mounts. Check every host. If a path or volume is unclear, stop here.

   ```bash
   docker ps -a
   docker inspect --format '{{.Name}} {{json .Mounts}}' unicity-node unicity-authority
   ```

3. Turn off automatic restarts in your supervisor. Stop the node and any follower first, and the authority last.

   ```bash
   docker stop --time 60 unicity-node
   docker stop --time 60 unicity-follower   # only if you ran one
   docker stop --time 60 unicity-authority
   docker ps   # none of them may be listed
   ```

4. Remove the stopped containers, so that their names are free: `docker rm unicity-node unicity-authority`. This keeps the volume.

For a manual installation, stop the node processes and then the signing authority through your supervisor, and check that no process is left.

**Keep the old data.** Keep the `unicity-validator` volume (or your validator home), the signing records, the authority's `lifetime` marker and any wallet or withdrawal records private and offline. Never mount them on regen13. Delete only data that you know is disposable, such as downloads and follower data, when you no longer need it. Never delete a shared volume or home, a wallet or all your backups.

### 3. Start on a new volume

If your validator is part of the regen13 genesis, follow the operator's genesis instructions and skip the rest of this page. Otherwise you join as a new validator, on the same kind of host and ports as before.

1. Pick a new volume name. This command must fail with "no such volume". If it succeeds, choose another name.

   ```bash
   docker volume inspect unicity-validator-regen13
   ```

2. Create it and initialize once. Use this volume in all the commands below.

   ```bash
   read -rp 'Public IPv4 address for the P2P listeners: ' PUBLIC_P2P_IP
   docker volume create unicity-validator-regen13
   timeout 10m docker run --rm --network host -v unicity-validator-regen13:/data "$IMAGE" \
     init --announce-addresses "/ip4/$PUBLIC_P2P_IP" \
     --seed-url "$RELEASE/checkpoints" --utb-genesis-id "$PIN"
   ```

   Stop on any error. If the command was interrupted or timed out, check with `docker ps` that its container has exited before you run it again on the same volume. Record the payee that a successful `init` prints.

3. Start the authority, then the node.

   ```bash
   docker run -d --name unicity-authority --restart=no --network host \
     -v unicity-validator-regen13:/data "$IMAGE" authority
   docker run -d --name unicity-node --restart=no --network host \
     -v unicity-validator-regen13:/data "$IMAGE" run
   ```

From now on:

- The handbook's commands name the volume `unicity-validator`. On regen13, replace it with `unicity-validator-regen13` in every command, including authority loss. The old name holds your regen12 data.
- Keep the authority running across node restarts, and keep the volume with its signing records and authority marker.
- If the authority exits, stop signing and follow [Authority loss](../validator-handbook.md#authority-loss).
- Never copy the volume, restore a signing key from a backup, or run two nodes or authorities with the same key, even on different hosts.

### 4. Check before you pay

1. Wait until the node is ready.

   ```bash
   timeout 45m bash -c 'until curl -fsS --max-time 4 http://127.0.0.1:29452/ 2>/dev/null | jq -e ".ready == true and (.followOnly // false) == false" >/dev/null; do sleep 10; done'
   timeout 30s docker exec unicity-node ubft-validator status
   ```

   In the status, `generation.genesisHash` must equal `<regen13 block-zero hash>`.

2. Compare a finalized block of your node with the public RPC. The last command must print `true`.

   ```bash
   read_block() {
     curl -fsS -H 'Content-Type: application/json' --data \
       "$(jq -nc --arg tag "$2" '{jsonrpc:"2.0",id:1,method:"eth_getBlockByNumber",params:[$tag,false]}')" "$1" |
       jq -e '.result | select(.number and .hash)'
   }
   LOCAL=$(read_block http://localhost:18552 finalized)
   REMOTE=$(read_block '<regen13 RPC URL>' "$(jq -r .number <<<"$LOCAL")")
   jq -en --argjson a "$LOCAL" --argjson b "$REMOTE" '$a.number == $b.number and $a.hash == $b.hash'
   ```

3. Repeat after a minute. The block number must have grown. Stop if a check fails or the blocks differ.

### 5. Fund and join

1. Read [Stake and votes](../validator-handbook.md#stake-and-votes) and choose your bond. It is 100 UCT unless you add `--bond <UCT>`, a multiple of 100. You can change the amount only until `join` starts to apply, and you cannot top it up later. Check that it meets the minimum stake (`<regen13 minimum stake>`).
2. Fund only the new payee, from `<regen13 faucet URL>` or a funded account. The container waits for your bond plus 1 UCT for gas: 101 test UCT by default.
3. Join.

   ```bash
   timeout 45m docker exec unicity-node ubft-validator join --yes
   ```

   For a larger bond, add for example `--bond 300` to this command.

   A free seat is filled at an election (`<regen13 election cadence>`), and only a limited number of seats change at each one. The timeout does not necessarily stop the command inside the container. Before you run it again, check the status and that the first run has ended. Resume only with the same volume.

### 6. Check membership and signing

```bash
timeout 30s docker exec unicity-node ubft-validator status
```

- `member` is `true`, `seat` is set and `rootEpoch` matches the public network.
- `quality.identityOffer` is present and its `removals` is `0`.
- `certifiedTip` advances between two calls and `lastSignedUC` shows a certificate signed by your node.

Keep watching the node for the first few elections.
