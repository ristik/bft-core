# Install or move a validator

A new operator can join from a separate machine with the published release and validator bundle. The previous testnet has been stopped. If you still run a validator for it, stop that one first. On a network that is still running, keep serving until your duties end.

## Update a validator on the same network

This update is optional. It lets a new validator apply after full replay using its own certified state. It also brings the updated node software to existing operators.

If you started with full replay on the old package and have not joined, use the new package with a new volume and fund its new payee. The running authority lacks the standing consent policy it needs to apply. Keep the old volume private. Its operator key stays there. If you already funded the old payee, use that key to send the unspent balance to the new payee in a plain transfer, leaving enough for gas.

Follow the [installation steps](#validator-operators) with a fresh volume name. For full replay, replace `--seed-url` and `--utb-genesis-id` and their values with `--full-replay` at initialization. Checkpoint starts and joined validators can use the same-volume update below.

1. Use the new authenticated announcement and [step 1](#1-get-and-verify-the-new-release) in an empty directory. Check that the release digest, chain ID, genesis hash and trust-base pin match your existing network. Compare the new bundle digest, image ID and revision with the announcement.
2. Keep `unicity-authority` running. Check the existing volume, image and launch options. Pause any supervisor that could restart the node. Save the old image ID for rollback.

   ```bash
   docker inspect --format '{{.Name}} {{.State.Running}} {{.Image}} {{json .Mounts}}' unicity-node unicity-authority
   OLD_IMAGE=$(docker inspect --format '{{.Image}}' unicity-node)
   VOLUME=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' unicity-node)
   test -n "$VOLUME"
   test "$VOLUME" = "$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' unicity-authority)"
   docker exec unicity-node ubft-validator status > before.json
   ```

3. Replace only the node. Use the same volume and preserve your original flags if they differ from the standard command. Skip initialization and joining.

   ```bash
   docker stop --time 60 unicity-node
   docker rm unicity-node
   docker run -d --name unicity-node --restart=no --network host -v "$VOLUME:/data" "$IMAGE" run
   docker exec unicity-node ubft build-info --json | jq -e --arg rev "$HANDOFF_REVISION" '.revision == $rev'
   timeout 45m bash -c 'until curl -fsS --max-time 4 http://localhost:29452/ 2>/dev/null | jq -e ".ready == true and (.followOnly // false) == false" >/dev/null; do sleep 10; done'
   timeout 30s docker exec unicity-node ubft-validator status > after.json
   jq '{id, authorityFingerprint, height: .certifiedTip.height}' before.json after.json
   ```

4. Repeat the status check after catch-up. Confirm the same identity and authority fingerprint and an advancing certified height. If you have a seat, check for a fresh signed certificate. If the replacement fails, stop and remove only the node and repeat the run command with `"$OLD_IMAGE"`. Keep the authority and signing records intact.

## What changes

- The next network starts from a fresh genesis with a new random chain ID. Balances, contracts, stake, seats and validator identities do not carry over.
- Every participant needs new software and new configuration. Use fresh keys, databases and volumes.
- There is no periodic renewal of your application. The network measures your service from certified data and can remove an unreliable validator. Poor service costs no stake.
- Seat rules, vote weights and the status output change. See [Seats, stake and service on the next network](../validator-handbook.md#seats-stake-and-service-on-the-next-network).
- The order of root leaders varies from cycle to cycle. There is nothing to configure.
- A validator started from a checkpoint can take part in ordinary root rounds while some registry records are still waiting to be applied.
- The public launch sets an 8 s minimum between certified EVM blocks. Expect about 9 s between blocks, with finality typically under 2 s once a block is ready.
- The Foundation can change the root round, its early end, the EVM interval and the shard timeout (T2) after the governance delay. All validators follow the same block boundary automatically. Keep the release flags and remove any local `--target-block-interval` override. See [how to check the current values](OPERATOR.md#5-verify-before-opening-to-the-public).

## Developers

Use the [release values](NEXT-NETWORK.md). Add the new chain ID and RPC URL to your wallet and create a fresh account. Use the faucet for test UCT. Redeploy contracts and update any pinned genesis hash, trust-base EntryID and contract addresses. Keep your old account records separate.

## Validator operators

Use a Linux amd64 host with Docker, Python 3.11 or later, Bash, curl, jq and GNU coreutils. Synchronize the clock and use a persistent local SSD. Follow the [BBR setup](../validator-handbook.md#tcp-congestion-control) before starting. Check the [CPU requirements](../validator-handbook.md#quick-start-with-the-validator-container) and [disk speed](../validator-handbook.md#disk-speed). Allow outbound HTTPS and peer connections. Make TCP ports 27652 and 29252 reachable on your public IPv4 address. Keep the operator, execution and Engine listeners private. The containers use host networking.

### 1. Get and verify the new release

Run [the release checks](NEXT-NETWORK.md) in an empty directory. In the same shell, download the bundle and check every file before running its loader. Use the local image ID printed by the loader for both containers.

```bash
mkdir validator
cp validator.json validator/manifest.json
cp bundle.sums validator/SHA256SUMS
(
  cd validator
  for name in load.py validator-image.tar.gz handoff-ubft root-peers.txt shard-peers.txt; do
    curl -fsS --connect-timeout 8 --max-time 900 "$BUNDLE/$name" -o "$name"
  done
  sha256sum -c SHA256SUMS
)
IMAGE=$(python3 validator/load.py "$PWD/validator" "$BUNDLE_DIGEST")
```

### 2. Stop your old validator if you have one

Skip this step if you have no old validator.

1. The previous testnet has been stopped, so its validators have no duties left. On a network that is still running, keep serving until its operator confirms the end of your duties.
2. List what is running and what it mounts. Check every host. If a path or volume is unclear, stop here.

   ```bash
   docker inspect --format '{{.Name}} {{json .Mounts}}' unicity-node unicity-authority
   ```

3. Turn off automatic restarts in your supervisor. Stop the node and any follower first, and the authority last.

   ```bash
   docker stop --time 60 unicity-node
   if docker container inspect unicity-follower >/dev/null 2>&1; then
     docker stop --time 60 unicity-follower
   fi
   docker stop --time 60 unicity-authority
   docker inspect --format '{{.State.Running}}' unicity-node unicity-authority  # both false
   ```

4. Remove the stopped containers, so that their names are free: `docker rm unicity-node unicity-authority`. This keeps the volume.

For a manual installation, stop the node processes and then the signing authority through your supervisor, and check that no process is left.

**Keep the old data.** Keep the `unicity-validator` volume (or your validator home), the signing records, the authority's `lifetime` marker and any wallet or withdrawal records private and offline. Never mount them on the next network. Delete only data that you know is disposable, such as downloads and follower data, when you no longer need it. Never delete a shared volume or home, a wallet or all your backups.

### 3. Start on a new volume

If your validator is in the new genesis, follow the operator's genesis instructions and skip the rest of this page. Otherwise join as a new validator. Use your own address and fresh keys. The image obtains its peers and network settings from the release.

1. Use a new volume named for the verified chain ID. If this volume already exists, stop and check its contents before continuing.

   ```bash
   VOLUME="unicity-validator-$CHAIN_ID"
   if docker volume inspect "$VOLUME" >/dev/null 2>&1; then
     echo "Volume already exists: $VOLUME" >&2
     exit 1
   fi
   ```

2. Create it and initialize once. Use this volume in all the commands below.

   ```bash
   read -rp 'Public IPv4 address for the P2P listeners: ' PUBLIC_P2P_IP
   docker volume create "$VOLUME"
   timeout 10m docker run --rm --network host -v "$VOLUME:/data" "$IMAGE" \
     init --announce-addresses "/ip4/$PUBLIC_P2P_IP" \
     --seed-url "$RELEASE/checkpoints" --utb-genesis-id "$PIN"
   ```

   Record the payee that a successful `init` prints. If interrupted, check that the container has exited before repeating `init` with the same volume. It keeps completed downloads. If a checkpoint is refused, see [snapshot recovery](../validator-handbook.md#start-from-a-snapshot).

3. Start the authority, then the node.

   ```bash
   docker run -d --name unicity-authority --restart=no --network host \
     -v "$VOLUME:/data" "$IMAGE" authority
   docker run -d --name unicity-node --restart=no --network host \
     -v "$VOLUME:/data" "$IMAGE" run
   docker logs --tail 50 unicity-node
   ```

From now on:

- Record the value of `$VOLUME` with the release details. Use that same volume for every restart and upgrade on this network.
- Keep the authority running across node restarts, and keep the volume with its signing records and authority marker.
- If the authority exits, stop signing and follow [Authority loss](../validator-handbook.md#authority-loss).
- Never copy the volume, restore a signing key from a backup, or run two nodes or authorities with the same key, even on different hosts.

### 4. Check before you pay

1. Wait until the node is ready.

   ```bash
   timeout 45m bash -c 'until curl -fsS --max-time 4 http://localhost:29452/ 2>/dev/null | jq -e ".ready == true and (.followOnly // false) == false" >/dev/null; do sleep 10; done'
   timeout 30s docker exec unicity-node ubft-validator status > startup.json
   jq -e --arg hash "$GENESIS_HASH" --arg pin "$PIN" '
     .generation.genesisHash == $hash and .generation.utbGenesisId == $pin and
     .rootProgress.voteCoverage.disabled == false
   ' startup.json
   docker exec unicity-node handoff-ubft validator doctor --root-rpc http://127.0.0.1:26852
   ```

   In the status, `generation.genesisHash` must equal `$GENESIS_HASH`. The readiness listener can answer before the status RPC is available. If status reports a refused connection, wait for the local listeners and run status again. Keep the authority running. Check the node log if the error persists.

   The doctor may still report a follower while the node is completing startup. Wait for the shard to admit duty and run the doctor again. The doctor can warn that ports are in use when this node owns them. Check the listeners and confirm host clock synchronization if the container cannot read it. If the disk check fails, stop before funding. Address the storage problem and repeat the check. A slow catch-up alone is no reason to restart a node that is making progress.

   The shard repairs gaps in signed history in the background. Check the [shard status](../validator-handbook.md#signed-history-after-a-checkpoint) if catch-up stalls. The root records votes by default. Allow about 2.8 GiB of disk for the default 1 GiB encoded budget at the measured allocation ratio. Check [vote recording](../validator-handbook.md#disk-space-for-long-epochs) if the journal is disabled or the retained span is short.

2. Compare a finalized block of your node with the public RPC. The last command must print `true`.

   ```bash
   read_block() {
     curl -fsS -H 'Content-Type: application/json' --data \
       "$(jq -nc --arg tag "$2" '{jsonrpc:"2.0",id:1,method:"eth_getBlockByNumber",params:[$tag,false]}')" "$1" |
       jq -e '.result | select((.number | test("^0x[0-9a-fA-F]+$")) and .hash)'
   }
   LOCAL=$(read_block http://localhost:18552 finalized)
   REMOTE=$(read_block "$RPC" "$(jq -r .number <<<"$LOCAL")")
   jq -en --argjson a "$LOCAL" --argjson b "$REMOTE" '$a.number == $b.number and $a.hash == $b.hash'
   ```

3. Save the first height and repeat after a minute. Both hashes must match at the new height.

   ```bash
   FIRST=$(jq -er .number <<<"$LOCAL")
   sleep 60
   LOCAL=$(read_block http://localhost:18552 finalized)
   REMOTE=$(read_block "$RPC" "$(jq -er .number <<<"$LOCAL")")
   jq -en --argjson a "$LOCAL" --argjson b "$REMOTE" '$a.number == $b.number and $a.hash == $b.hash'
   SECOND=$(jq -er .number <<<"$LOCAL")
   test "$(( SECOND ))" -gt "$(( FIRST ))"
   ```

### 5. Fund and join

1. Read [Stake and votes](../validator-handbook.md#stake-and-votes) and choose your bond. Check the validator page for the current minimum and voting limit. The container uses the current minimum when you start `join`. To bond more, add `--bond` with an amount in whole UCT divisible by 10. You can change the amount until `join` starts applying. To raise your stake later, use [validator top-up](../validator-handbook.md#4-apply-stake-and-join) with the live principal.
2. Fund only the new payee printed by `init`. Use the recipient field at `${RELEASE%/release}/faucet/` or a funded account. The container waits for your bond plus 1 UCT for gas. At launch the minimum is 100 UCT, so the default needs 101 UCT.
3. Join.

   ```bash
   docker exec unicity-node ubft-validator join --yes
   ```

   For example, with a 100 UCT minimum, add `--bond 150` to bond 150 UCT. If the minimum rises while you wait for funds, `join` stops before applying if your bond is too small. Fund the difference and retry with a sufficient `--bond`.

   A free seat can be filled at an eligible election, and only a limited number of seats change at each one. The command submits the application, consent, delegation and bond, then waits for election and activation. No separate approval is needed. If interrupted, check status and confirm the first command ended before repeating it on the same volume.

### 6. Check membership and signing

```bash
timeout 30s docker exec unicity-node ubft-validator status
```

- `member` is `true`, `seat` is set and `rootEpoch` matches the acknowledged `quality.rootEpoch`.
- `quality.identityOffer` shows the offer and any prior removals.
- `certifiedTip` advances between two calls and `lastSignedUC` shows a certificate signed by your node.

Keep watching the node for the first few elections. Both the progress and certified time floors must pass. Check `quality.dueProgress`, `quality.dueTime` and `quality.now` in the status. An eligible offer can wait through an unchanged election. Check the EVM leader turns separately. A signature on a certificate does not show who proposed its block. Read the shard epoch from the signed certificate, then fetch the corresponding configuration from your own root. The progress command checks it against the certified hash.

```bash
docker exec unicity-node ubft-validator status > status.json
SHARD_EPOCH=$(jq -er .lastSignedUC.shardEpoch status.json)
EVM_NODE=$(jq -er .evmNodeId status.json)
CONF="/tmp/shard-$SHARD_EPOCH.json"
docker exec unicity-node handoff-ubft q3 shard-conf --root-rpc http://127.0.0.1:26852 --epoch "$SHARD_EPOCH" --out "$CONF"
docker exec unicity-node handoff-ubft validator progress --execution http://127.0.0.1:18552 \
  --history "${RELEASE%/release}" --utb-genesis "$PIN" --execution-genesis "$GENESIS_HASH" \
  --shard-conf "$CONF" --format json > progress.json
jq --arg node "$EVM_NODE" '.epochs[] | {epoch, evm, missedByThisNode: .evm.byLeader[$node]}' progress.json
```

The report counts missed turns. To check a led block, look for a submitted certification request marked `leader: true` in the node log. Match its round to an accepted certificate and check the block hash. A missing entry in the report alone does not establish leadership.

```bash
docker logs --since 10m unicity-node 2>&1 | grep -E 'submitting block certification request|accepted certificate'
```

The pool pays by certified time. Its initial rate is 2 UCT per 1,000 certified seconds for the committee, divided by installed voting weight. Check the payee's settled credit in wei. The amount can stay at zero until the pool settles an interval.

```bash
POOL=$(jq -er .pos.rewardPool manifest.json)
PAYEE=$(jq -er .payee status.json)
docker exec unicity-node cast call "$POOL" 'credits(address)(uint256)' "$PAYEE" --block finalized --rpc-url http://127.0.0.1:18552
```

A settlement can take several transactions. If the pool has only settled earlier seats, repeat the credit check after the first interval that includes your seat closes. Anyone can settle a due interval. To do so with your operator account, verify the deployment and use the operator's own node. This spends gas. The key stays in the volume.

```bash
fetch_checked "$RELEASE" deployment.json release.sums
jq -e --arg pool "$POOL" --arg chain "$CHAIN_ID" '
  select(.rewardPool == $pool and (.chainId|tostring) == $chain) |
  {networkWord,chainId:(.chainId|tostring),custody,custodyCodeHash,registry,registryCodeHash,
   election,electionCodeHash,rewardPool,rewardPoolCodeHash} | select(all(.[];.!=null))
' deployment.json > reward.json
docker cp reward.json unicity-node:/tmp/reward.json
docker exec unicity-node ubft pos-relayer tx reward settle --eth-rpc http://127.0.0.1:18552 \
  --pos-deployment /tmp/reward.json --sender-key /data/operator/key --max-steps 10
```

For a planned node restart, keep the authority running and use the same volume. Check membership and a fresh signed certificate after the restart.

```bash
docker restart --timeout 60 unicity-node
timeout 30s docker exec unicity-node ubft-validator status
```


### 7. Retire and reclaim the bond

Read [retirement and maturity](../validator-handbook.md#check-pos-retirement-and-maturity) before requesting retirement. Keep the node and authority running through exclusion. At some committee sizes you may need a replacement. Check `stake.reason` in status for `exit pending` and the reason. Keep serving and earning rewards until exclusion takes effect. A replacement uses a fresh identity and volume.

```bash
docker exec unicity-node ubft-validator status > before-exit.json
ID=$(jq -er .id before-exit.json)
PAYEE=$(jq -er .payee before-exit.json)
RPC_URL=$RPC
CUSTODY=$(jq -er .pos.custody manifest.json)
ELECTION=$(jq -er .pos.election manifest.json)
docker exec unicity-node ubft-validator exit --yes
docker exec unicity-node ubft-validator status
```

Use the saved `ID` and `PAYEE` in the handbook checks. Run the public RPC queries on your host and use `docker exec unicity-node ubft-validator status` for the status checks. The follower's status can omit the identity. The downloaded `validator.json` describes the image. Use the saved ID for the custody checks.

Wait for zero live exposures and the holder retirement record, then preview the claim.

```bash
docker exec unicity-node ubft validator claim --dry-run
```

If the preview lists a term anchor, run `docker exec unicity-node ubft-validator exit --claim --yes` to submit it. Check the receipt. An anchor starts a new hold. The command can then stop at the maturity check. Read the floors again after the anchor lands.

The preview can show just the number of lots. Read the custody generation from the saved offer and look up its lot IDs on your node.

```bash
docker exec unicity-node cast call "$CUSTODY" 'generationLots(uint64,uint64)(uint256[])' \
  "$ID" "$(jq -er .quality.identityOffer.generation before-exit.json)" --block finalized --rpc-url http://127.0.0.1:18552
docker exec unicity-node ubft-validator status | jq '.quality.now | {progress,ucTime}'
```

Check the floors for each lot. Progress must exceed its floor. Certified time must reach or exceed its floor. Check the preview and the receipts.

```bash
docker exec unicity-node ubft validator claim --dry-run
docker exec unicity-node ubft-validator exit --claim --yes
```

If the withdrawal succeeded and the final check is pending, repeat only `docker exec unicity-node ubft-validator exit --check-stop`. Stop the node and then the authority once the check confirms that all duties have ended.
