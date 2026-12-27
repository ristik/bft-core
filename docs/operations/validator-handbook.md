# Validator handbook

A logical validator runs a Consensus validator (the root node), an EVM Engine API protocol adapter (the EVM shard node), an EVM Execution node (ureth) and a signing authority for the shard certification key. This guide covers the Validator Registry (VR) and P85 proof-of-stake contracts.

## Public testnet (current generation)

Regen12 (`tn-public-regen12`) uses chain `1451541132`, root network `3` and signed trust-base history (UTB protocol revision 4). The public RPC is `https://pos.staging.unicity.network/rpc/1451541132`. The PoS election requires both 1,334 units of certified progress and 1,200 seconds of certified time. Allow additional time for handoff and activation.

Use disposable test keys and test UCT only. Confirm the pins below against the operator’s authenticated release announcement. Stop on any mismatch. Use a new identity and volume after a network reset.

[Network identity and RPC check](testnet/TESTER.md#public-testnet-current-generation) · [Release manifest](https://pos.staging.unicity.network/release/manifest.json) · [Signed history](https://pos.staging.unicity.network/api/v1/trustbases) · [Checkpoint catalog](https://pos.staging.unicity.network/release/checkpoints/index.json) · [Manual installation](#1-install-the-release)

For the next network, start with the [release values](testnet/NEXT-NETWORK.md) and [upgrade instructions](testnet/UPGRADE.md). The current network examples below use regen12.

## Quick start with the validator container

Use a Linux amd64 Docker host with Bash, Python 3.11 or later, curl, jq and GNU coreutils. Forward the root and shard P2P ports (TCP 27652 and 29252) if the host is behind a router. Keep the operator, execution and Engine API listeners on loopback. The image uses the host network. Check that the ports are free before starting.

The minimum supported CPU for a portable release is **x86-64-v2** (for example, Intel Nehalem or Ivy Bridge). ADX, BMI2 and AVX2 are optional. The launcher warns and continues if `/proc/cpuinfo` omits the flags or lacks x86-64-v2 features. It refuses to start if any CPU exposes ADX without BMI2. The older Regen12 image pinned below still needs ADX and BMI2 for its bundled `unicity-reth` and predates the operator build options.

### Verify the release and image

Start in an empty directory. The [release inventory](https://pos.staging.unicity.network/release/SHA256SUMS) and [validator inventory](https://pos.staging.unicity.network/release/validator-container/SHA256SUMS) have different digests. The [validator manifest](https://pos.staging.unicity.network/release/validator-container/manifest.json) binds the image and handoff binary to the release. Confirm the pinned digest against the operator's [image announcement](https://pos.staging.unicity.network/release/validator-container/announcement.json) and verify the inventory before running the loader. For a private rehearsal, substitute the pins from the operator's authenticated export. If the operator supplied them separately, omit the two commands that fetch and check `announcement.json`.

```bash
set -euo pipefail
RELEASE=https://pos.staging.unicity.network/release
BUNDLE="$RELEASE/validator-container"
CHAIN_ID=1451541132
GENESIS_HASH=0x750fe4c6e92e067101d428d1a753b9bf027e76dd78c556d7b3052f85e49bba4b
PIN=0xeccee8b870b02a78a8fb24f4e71e51a74b95cb6e55e51a39e086577485fd6d69
RELEASE_DIGEST=6483afa08c25a4086cb1252a51712e9636b94a4679cd23834c78abac189e8a15
BUNDLE_DIGEST=6904a4206799f0817584e4e8a761c517b9ea40dd01fb8566387336b6255d2678
IMAGE_ID=sha256:dbd0212f280327e3750ad4ab627ea04322147be3f28b6d515634e4b2dfdd0f27
HANDOFF_REVISION=f5d99402854afc436ef753f18a4acfa6b226c449
curl -fsS --connect-timeout 8 --max-time 30 "$BUNDLE/announcement.json" -o announcement.json
jq -e --arg sha "$BUNDLE_DIGEST" --arg image "$IMAGE_ID" --arg rev "$HANDOFF_REVISION" \
  '.bundleSha256 == $sha and .imageId == $image and .handoffUbftRevision == $rev' announcement.json
curl -fsS --connect-timeout 8 --max-time 30 "$BUNDLE/SHA256SUMS" -o SHA256SUMS
printf '%s  SHA256SUMS\n' "$BUNDLE_DIGEST" | sha256sum -c -
for name in manifest.json load.py validator-image.tar.gz handoff-ubft root-peers.txt shard-peers.txt; do
    curl -fsS --connect-timeout 8 --max-time 900 "$BUNDLE/$name" -o "$name"
done
sha256sum -c SHA256SUMS
jq -e --argjson chain "$CHAIN_ID" --arg genesis "$GENESIS_HASH" \
  --arg pin "$PIN" --arg release "$RELEASE_DIGEST" \
  --arg handoff "$HANDOFF_REVISION" --arg image "$IMAGE_ID" '
    .format == "unicity.validator-container.v1" and .platform == "linux/amd64" and
    .chainId == $chain and .genesisHash == $genesis and .utbGenesisId == $pin and
    .sourceReleaseSha256 == $release and
    .handoffUbftRevision == $handoff and .imageId == $image
  ' manifest.json
IMAGE=$(python3 load.py "$PWD" "$BUNDLE_DIGEST")
```

The loader checks the archive and OCI platform before importing the image. Use the local ID it prints for both roles. Docker can resolve the verified manifest ID or the configuration ID, depending on its image store.

### Optional operator builds

Use an image with operator build support. Verify the base image as above. From the authenticated **release** `manifest.json`, check out the exact `artifacts.sources.ureth` or `artifacts.sources.bft` commit. Build for Linux amd64 on Debian 12 or with a compatible glibc. For a portable release, use the compiler settings in [release_cpu.py](../../deploy/testnet/release_cpu.py). Use `cargo build --locked --release -p unicity-reth` for ureth. For `ubft`, reproduce the release's `make build` flags, including its checkpoint voting generations, and compare `ubft build-info --json` with the original.

For example, put only your tested `unicity-reth` in an empty build directory. Run these commands there with `IMAGE` set by the loader.

```bash
docker image tag "$IMAGE" validator-base:verified
SHA=$(sha256sum unicity-reth | cut -d' ' -f1)
docker build --build-arg SHA="$SHA" -t validator-local:tested -f - . <<'EOF'
FROM validator-base:verified
COPY --chmod=755 unicity-reth /usr/local/bin/unicity-reth
ARG SHA
ENV VALIDATOR_UNICITY_RETH_SHA256=$SHA
EOF
IMAGE=$(docker image inspect -f '{{.Id}}' validator-local:tested)
```

For `ubft`, copy it to `/usr/local/bin/ubft` and set `VALIDATOR_UBFT_SHA256` to its own digest. Each variable takes exactly 64 hex digits. Omit it to keep the release checksum for that binary. Use the derived image for every new container. Startup logs and `ubft-validator status` (`operatorBuildsSha256`) identify the overrides. The release checks for genesis, trust base and seed stay in force. You are responsible for the build's provenance, CPU compatibility and consensus behavior. Repeat verification, build and pinning for each new image.

Your `ubft` covers only part of a checkpoint node because the released `handoff-ubft` still runs the signing authority, shard node and voting root. To replace it too, rebuild the validator manifest’s `handoffUbftRevision` using [`build_handoff`](../../deploy/testnet/validator-container/build.py), verify its digest separately and add `COPY --chmod=755 handoff-ubft /usr/local/bin/handoff-ubft` to the derived image. Your own `handoff-ubft` has a different SHA-256 digest from the one in the manifest, so compare the binary in the derived image with the digest you recorded for your own build.

### Start a candidate from a checkpoint

For an observer without a seat or a signing authority, skip to [Start from a snapshot](#start-from-a-snapshot). To join, use a fresh, private volume. Supply the public IPv4 address of your host. Pass the **catalog directory** to `--seed-url`. The client appends `index.json` itself. Omitting `--seed-url` on a fresh `init` selects full replay.

```bash
read -rp 'Public IPv4 address for the P2P listeners: ' PUBLIC_P2P_IP
docker volume create unicity-validator
timeout 10m docker run --rm --network host -v unicity-validator:/data "$IMAGE" \
  init --announce-addresses "/ip4/$PUBLIC_P2P_IP" \
  --seed-url "$RELEASE/checkpoints" --utb-genesis-id "$PIN"
```

Record the payee printed by a successful `init`. The refreshed image backs off when the checkpoint server sends HTTP 429, including when restoring a long activation history. If the limit persists after bounded retries, wait before retrying on the same volume or use an operator-provided mirror of the same catalog with the same genesis pin. [Download retry fix](https://github.com/ristik/bft-core/pull/1704)

Start the authority once. Keep it running through node restarts and upgrades. A replacement node must use the same volume. If the authority process exits, preserve its state and see [Authority loss](#authority-loss).

```bash
docker run -d --name unicity-authority --restart=no --network host \
  -v unicity-validator:/data "$IMAGE" authority
docker run -d --name unicity-node --restart=no --network host \
  -v unicity-validator:/data "$IMAGE" run
docker logs --tail 50 unicity-node
```

Wait for the node to finish checkpoint catch-up before checking the host,
including the [disk speed](#disk-speed). The first check can run before the
shard listener starts. Repeat it once the node is ready.

```bash
docker exec unicity-node handoff-ubft validator doctor
```

Startup takes as long as the disk, the CPU and the size of the state need. The log says what the node is waiting for, how far it is and, where it can tell, how long is left. A step past its usual time goes on while it works (CPU, disk reads or writes, and new blocks while catching up), says that it is longer than usual, and is stopped after up to five minutes without any movement. Status queries and waits for a fixed activation keep a fixed limit. The checkpoint download and a finished execution import are kept across restarts. An import that is interrupted starts again from the beginning, so do not stop the container while it says it is importing.

### Upgrade an existing checkpoint-started validator

In an empty directory, repeat [Verify the release and image](#verify-the-release-and-image) to obtain the new `IMAGE`. The f5d994028 release upgrades the root store format on first open. Older images cannot reopen the upgraded store. Keep `unicity-authority` running and retain the original `unicity-validator` volume. Replace only the node container.

```bash
docker stop --time 60 unicity-node && docker rm unicity-node
docker run -d --name unicity-node --restart=no --network host -v unicity-validator:/data "$IMAGE" run
timeout 30s docker exec unicity-node ubft-validator status
```

Wait for catch-up and repeat status until ready. Starting a replacement authority on the existing checkpoint volume is refused by the lifetime marker. If the authority process has exited, follow [Authority loss](#authority-loss). For a new network use a fresh volume, `init`, fund the new payee and `join`.

### Join and check activation

Watch the node logs during catch-up. The refreshed image pages the public gateway's registration log queries and reports the supported bridge receipt rule correctly before registration. [Status fixes](https://github.com/ristik/bft-core/pull/1705)

Compare the finalized block hash at the same height on the local execution RPC (loopback port 18552) and the public RPC. For example, take the height from your local finalized block and request that block from the public endpoint. Repeat after catch-up to confirm that the local head continues to advance.

```bash
read_block() {
  curl -fsS -H 'Content-Type: application/json' --data \
    "$(jq -nc --arg tag "$2" '{jsonrpc:"2.0",id:1,method:"eth_getBlockByNumber",params:[$tag,false]}')" "$1" |
    jq -e '.result | select(.number and .hash)'
}
LOCAL_BLOCK=$(read_block http://localhost:18552 finalized)
HEIGHT=$(jq -er .number <<<"$LOCAL_BLOCK")
PUBLIC_BLOCK=$(read_block "${RELEASE%/release}/rpc/$CHAIN_ID" "$HEIGHT")
jq -en --argjson local "$LOCAL_BLOCK" --argjson remote "$PUBLIC_BLOCK" \
  '$local.number == $remote.number and $local.hash == $remote.hash'
```

If the hashes differ, stop and check the deployment and local sync state. Fund the payee with 200 test UCT from the [faucet](https://pos.staging.unicity.network/faucet/) or a funded test account. For a new identity the container waits for at least 101 test UCT to cover the default 100 test UCT bond and gas.

Run the following command only when ready to register and bond. It waits for local checkpoint readiness, submits the [standing consent, delegation and bond](#4-apply-stake-and-join), and waits for election and activation. Keep both containers running. If the command times out, check status and resume with the same volume and identity.

```bash
timeout 45m bash -c 'until curl -fsS --max-time 4 http://127.0.0.1:29452/ 2>/dev/null | jq -e ".ready == true and (.followOnly // false) == false" >/dev/null; do sleep 10; done'
timeout 30s docker exec unicity-node ubft-validator status
timeout 45m docker exec unicity-node ubft-validator join --yes
timeout 30s docker exec unicity-node ubft-validator status
```

If the certified tip advances in root epoch 1 but the node keeps waiting for
the admitted shard, check the shard's duty endpoint on the validator host.

```bash
curl -sS --max-time 5 -H 'Content-Type: application/json' \
  http://127.0.0.1:29352/api/v1/checkpoint-duty
```

A pending validator that has caught up gets 200, also before the network's first
handoff. If it stays at 503 while the tip advances, keep the authority running and
report the epoch and response to the network operator.

Check `member`, `seat` and `rootEpoch` against the activated committee. Watch `certifiedTip` advance and look for `lastSignedUC` as evidence of a verified certificate signed by this node. Registration alone does not grant voting rights.

### Retire and stop

Request retirement once with `docker exec unicity-node ubft-validator exit --yes`. Keep both containers running through acknowledged exclusion, closure, import of the holder retirement record and [maturity](#check-pos-retirement-and-maturity). Follow progress with `docker exec unicity-node ubft-validator status`. If an election finds no feasible change, the retiring validator may need a replacement. Keep serving and check for a later acknowledged result.

After exclusion the checkpoint node can report `followOnly: true` without a seat or stake field. Check the installed committee and custody from the public RPC. Preview the next step with `docker exec unicity-node ubft validator claim --dry-run`. A claim attempt can anchor closed terms and then stop at a maturity gate. Keep the receipts and repeat the preview before retrying. Short election intervals leave the retirement holds in force.

When the bond is eligible, run `docker exec unicity-node ubft-validator exit --claim --yes`. The command records output in `/data/exit-logs/` and checks whether the successor committee has taken over. If the withdrawal succeeds but the check is still pending, repeat only `docker exec unicity-node ubft-validator exit --check-stop`. Stop the containers only after it confirms that all duties have ended. Keep the private volume for your keys and records.

## Start from a snapshot

For a seatless observer, use the verified image and UTB genesis EntryID from the [quick start](#quick-start-with-the-validator-container). Start on a fresh volume. The `follow` command defaults to the release’s `checkpoints` directory. To use a mirror, pass its catalog directory as `--seed-url`. Use a separate host or free ports if another node is already running.

```bash
docker run --rm --name unicity-follower --network host \
  -v unicity-follower:/data "$IMAGE" follow --utb-genesis-id "$PIN"
```

The command selects the highest published checkpoint that verifies. It checks the trust-base history and block certificate from your pin, checks the downloaded files against the manifest, and verifies the imported execution state against the certified block. The log shows download progress, import time, and time to the head once catch-up has a measurable rate. After an interruption, use the same volume, which holds the selected checkpoint and completed downloads. `init` with `--seed-url` and `run` are also available as separate stages.

A checkpoint follower runs without a signing authority and can serve its local execution RPC. To join as a validator, select the catalog with `init --seed-url URL --utb-genesis-id ID`, then use `authority`, `run` and `join --yes` as in the quick start. The node first follows from the verified checkpoint. It enables duties after the local execution state reaches a verified certified head and the installed shard configuration and finalized trust history agree with the active epoch. The paired signing authority must be ready before enrollment or voting.

Keep the root signing store and the surviving authority when restarting the same identity. A lost authority or missing signing store leaves duties closed. You can set `--freshness-rpc HTTPS_URL` at `init` as a fallback for comparing the local verified tip with an upstream finalized head. Use a fresh replay volume with `init --full-replay` when you choose full replay.

After the authority retires and exclusion is confirmed, the refreshed node transitions to a shard follower and a fenced root reader for `exit --check-stop`. The reader updates its installed trust history while waiting for the maturity and claim gates. A restart of the node on the same volume also selects this path. Keep the authority and node available until the withdrawal and successor safe-stop check succeed. [Retired reader fix](https://github.com/ristik/bft-core/pull/1707)

If the selected checkpoint becomes unavailable, `follow` keeps the download. Repeat on the same volume with `--seed-url` pointing to a mirror that still has it. Before the execution import completes or a BFT journal exists, `--new-checkpoint` discards the selection and chooses the newest verified checkpoint, skipping recently refused snapshots. If all the listed snapshots were refused, use another `--seed-url`. When the previous height is still verifiable and the replacement is older, the command shows both heights and the new snapshot’s age. Omit `--new-checkpoint` on retries to resume the new selection.

Before transferring state, the command shows the certified snapshot’s age and the number of blocks remaining when the reference RPC is available. It warns for snapshots older than a day. Use `--max-snapshot-age HOURS` to refuse older snapshots. The independent confirmation is a separate local check on the checkpoint’s trust-base EntryID. If the confirmation is missing or older than seven days, `follow` prints the `ubft trust-base utb-compare` command for that epoch. Compare an independently obtained EntryID across two independent mirrors and use `--confirmation-out /data/utb-confirmation.json`. The command can be run with `docker run --rm --entrypoint ubft -v unicity-follower:/data "$IMAGE" trust-base utb-compare ...`. Add `--max-pin-age DAYS` to require a recent confirmation before the download.

## Authority loss

**Checkpoint volumes.** The published image refuses `recover` on a checkpoint volume. Keep the volume and root signing store intact. If you lose the authority, suspend signing and coordinate recovery with the network operator. The container recovery procedure below is for a replay volume. Never create a second active signer for the same identity.

Keep the authority volume and its fail-stop marker intact. The marker is
the `lifetime` file the container writes before the authority first
starts; a volume that carries it never runs an authority again. Never
restore an authority from a backup or copy its volume. Determine the
identity's registration and bond state from certified chain data and
reconcile any submitted registration, delegation or bond transactions.

- If the identity is unregistered, unbonded and has no unresolved submissions,
  keep the original volume for diagnosis. Initialize a new identity in a
  separately named volume and fund its new payee before joining.
- If the identity is registered and bonded, first establish whether the deployment supports recovery. For a manual installation with an intact root key and operator wallet, use the verified `handoff-ubft validator recover` procedure. A new EVM key is a new EVM node identity: create a fresh shard node key (a
  new EVM node id), a new authority in a fresh volume and an empty shard
  data directory. The new shard node joins through the joiner path: it
  syncs, stays staging-only and activates at the boundary. The old node and
  authority stay stopped; their volumes and the marker are preserved and
  never reused. The root key, root node, payee and bond stay. The bond stays in
  its lots at custody's current generation, so nothing unbonds. Preserve the
  old volume and marker: recover requires the marker in the old volume
  (`--old-authority-home`) and refuses a new authority inside it, and it
  refuses a configured authority that still answers and holds its key. The
  probe uses the configured socket and credential, so an old volume whose
  node info was lost is still probed: a missing node info is not a loss.
  These checks do not prove the key is lost (every authority volume
  carries the marker from its first start): confirm that the old
  authority process is gone before you run `recover`.
- In-place recovery replaces one committee member's EVM binding, and the
  next election must pass the committee continuity check (removed = added =
  1, membership budget 2). A committee of three equal members, or an
  identity holding more than a third of the committee weight, cannot pass
  it, so the rotation never installs and the dead key stays in the
  committee. Such an identity takes the exit path below.

`recover` reads the certified (finalized) state first and refuses unless
the custody owner is the operator, the identity has open lots, has not
requested retirement and is not excluded. On a standing-consent deployment such as regen12, recovery stages a replacement with `offerStandingBinding`. The owner submits the new binding with fresh consent from its service keys. The new authority needs the standing deployment pin. Supply the new shard transport key file with `--new-evm-transport-keys` when using a new EVM authority. After confirmation the operator pins the authority’s PoS policy to this identity and admits the matching delegation at the current custody generation. A subsequent election can select that binding. Only an activated assignment and enrollment allow the new authority to certify.

Before the first transaction, recover also refuses a fresh authority whose
P85 signing would fail later: one running with a P85 source requires a
verified pin exactly as `--require-pos-policy` does, so an authority with a
source and no pin covering the identity needs `--pin-pos-policy` too, and an
authority whose existing pin names another deployment or identity is refused
(its first pin is final). A dry run checks readiness without requesting the authority’s signature or installing a pending pin.

Resume an interrupted recovery with the same configuration. The CLI checks the on-chain state and skips confirmed steps. If an open result has fixed the staged binding, wait for that result to resolve before replacing it. Keep the failed instance stopped and preserve its signing records.

A lost root key requires retirement and a fresh identity. With the owner wallet, request retirement once, wait for closure and the holder retirement record, then claim after maturity. If the owner wallet is unavailable, contact the network operator. Possession of a service key alone cannot authorize an exit.

**Container recovery on earlier replay deployments.** The following example assumes a replay deployment with the former registration policy. The published regen12 container provisions the standing policy and EVM transport key during checkpoint startup and refuses in-place recovery on that volume. Do not use this sequence for the regen12 quick start.

In this earlier procedure the old authority has already stopped. Keep `unicity-node` running with its volume mounted.

```bash
# 1: checks the marker and that the authority is gone; prepares authority-2 and evm-2 (a fresh shard node key)
docker exec unicity-node ubft-validator recover --yes
# keep the lost container for its logs; never start it again
docker rename unicity-authority unicity-authority-lost
docker run -d --name unicity-authority-2 --restart=no --network host \
  -v unicity-validator:/data "$IMAGE" authority
# 2: sends VR's binding, pins the fresh authority, sends the delegation; relinks; waits for the boundary, enrolls and advances
docker exec unicity-node ubft-validator recover --yes
docker exec unicity-node ubft-validator status
```

Each recovery slot has its own authority directory, shard home and
activation journal (`authority-k/`, `evm-k/`, `shard-active-k.json`;
`/data/node-slot` names the current one), and a marked slot is never
reused. The node restarts itself on the new slot, and its fresh shard joins
staging-only from the verified seed until the boundary. Step 2 resumes from
`/data/recover.json`. If it is interrupted or times out, run it again.
If `status` shows the recovery phase `activated` and the replacement
authority still holds its key, `recover --yes` resumes the membership
check. Use `status` to check current membership at any time. A replaced
`unicity-node` starts even while its authority is lost, so `recover` can
run. If another election activates before the one that carries the new key,
`recover` says so: remove `unicity-authority-2` and repeat the steps, which
prepares slot 3. `status` shows `authorityDirectory`, `shardHome` and the
recovery phase.

## Direct connections between validators

Votes and proposals go directly from one committee member to another. If two members cannot connect, the whole network slows down, although both look healthy to everybody else. `validator status` and `validator doctor` name the members this host cannot reach and since when, and `validator apply` (run by `join`) tests them before anything is bonded and warns. A member missing for less than a minute is only listed, as a restart takes that long; after that it is a warning. A member whose signature is on no recent certificate may be down for everybody (this is not proof, since a certificate holds only a quorum of signatures), so it is warned about only after ten minutes. A warning does not stop the command.

With the container, `status` needs no extra flags; for `doctor` name the local root:

```bash
docker exec unicity-node ubft-validator status
docker exec unicity-node handoff-ubft validator doctor --root-rpc http://127.0.0.1:26852
```

On a host installation give `--root-rpc` (or set `rootRpc` in `validator.json`) and `shardRpc`.

A member that is down is unreachable from everywhere, and nothing is wrong on your side. The report says whether a recent certificate carries the member's root signature. If it does, the member is running and the path between your two hosts is broken. If it does not, the member may be down for everybody (this is not proof, since a certificate holds only a quorum of signatures): ask its operator before changing anything. A root signature says nothing about the shard node: if only the shard connection is missing, the member's shard node may be down, or the path to its shard port blocked.

### Hosts in one provider subnet

Some providers block direct traffic between two of their customers' hosts in the same subnet, while both are reachable from everywhere else. Suspect this when the unreachable member is running and its address is in your subnet. Get the address and ports from its operator, and keep other operators' addresses out of anything you publish.

1. Test a TCP connection to its root and shard ports (27652 and 29252 with the container):

   ```bash
   for port in 27652 29252; do
     timeout 5 bash -c "exec 3<>/dev/tcp/$PEER_IP/$port" && echo "$port open" || echo "$port blocked"
   done
   ```

2. If it is blocked, send the traffic to that one host through the gateway instead of directly. Both operators do this, each for the other's address:

   ```bash
   ip route show default   # the gateway and the interface
   sudo ip route add "$PEER_IP/32" via "$GATEWAY" dev "$IFACE"
   ```

   Check that the route is used; the answer must name the gateway (`via ...`):

   ```bash
   ip route get "$PEER_IP"
   ```

   Then repeat the test. To undo the change:

   ```bash
   sudo ip route del "$PEER_IP/32"
   ```

   The route is lost at reboot: add it to your distribution's network configuration.

   A gateway may answer such traffic with ICMP redirects, which can send it back to the direct path. If `ip route get` shows the gateway but the test still fails, check whether the interface accepts redirects (`sysctl net.ipv4.conf.$IFACE.accept_redirects net.ipv4.conf.all.accept_redirects`).

3. If it still fails, one of the two hosts needs to move to another subnet. Ask the provider, or order the host elsewhere.

## Rehearsal shell

When rehearsing on a remote machine, use the assigned operator account and verify the host fingerprint through the operator’s authenticated channel. Keep services supervised across disconnects. Preserve the authority process, private volume and signing state through the acknowledged exclusion. If the authority process exits, follow [Authority loss](#authority-loss).

## 1. Install the release

Use a synchronized clock and persistent SSD storage. Allow inbound root and shard libp2p TCP and the release's ureth devp2p ports. Use outbound access to the public RPC, seed and peers. Keep operator RPC, metrics, Engine API and signing sockets on loopback or a private admin network. Archive replay needs the local ureth debug API for header witnesses. The reference host has 6 CPU cores / 12 threads, 64 GB RAM and two 1 TB NVMe drives. Size for your release and retention policy, and check `validator doctor`.

### Disk speed

`validator doctor` writes a temporary file in the data directory and measures it (`disk speed`):

| Measured | Warning | Too slow (check fails) |
|---|---|---|
| A flushed 4 KiB write (median) | over 20 ms | over 50 ms |
| Sequential write | under 100 MB/s | under 40 MB/s |

A local NVMe SSD stays inside the warning values, even while busy. Network volumes and spinning disks often do not. A validator on a slower disk starts slowly and can fall behind the network. These are floors for the check, not a promise that a disk just inside them keeps up.

Install the matching Linux amd64 `ubft` and `unicity-reth` from the release's checksum manifest. These examples use Bash, curl, jq, GnuPG and the GNU core utilities. Run them from a fresh login shell. Keep the same values when supervising services or starting another shell.

The values below pin the current public release (check them against the [public manifest](https://pos.staging.unicity.network/release/manifest.json) and its `SHA256SUMS`). For another generation or a rehearsal, replace the URLs, genesis EntryID and `SHA256SUMS` digest with the values from its authenticated release announcement.

```bash
umask 077
export UBFT_HOME="$HOME/validator"
export PATH="$HOME/.local/bin:$PATH"
install -d -m 700 "$UBFT_HOME" "$HOME/.local/bin"
cd "$UBFT_HOME"
RPC_URL=https://pos.staging.unicity.network/rpc/1451541132
RELEASE_URL=https://pos.staging.unicity.network/release
SEED_URL="$RELEASE_URL/seed"
GENESIS_PIN=0xeccee8b870b02a78a8fb24f4e71e51a74b95cb6e55e51a39e086577485fd6d69
RELEASE_DIGEST=6483afa08c25a4086cb1252a51712e9636b94a4679cd23834c78abac189e8a15
install -d -m 700 release logs
install_release() (
  set -eo pipefail
  curl -fsS "${RELEASE_URL%/}/SHA256SUMS" -o release/SHA256SUMS
  printf '%s  %s\n' "$RELEASE_DIGEST" release/SHA256SUMS | sha256sum -c -
  while read -r digest name; do
    mkdir -p "release/$(dirname "$name")"
    curl -fsS "${RELEASE_URL%/}/$name" -o "release/$name"
  done < release/SHA256SUMS
  (cd release && sha256sum -c SHA256SUMS)
  test "$(cat release/utb-genesis.id)" = "$GENESIS_PIN"
  jq -e --arg pin "$GENESIS_PIN" --arg rpc "$RPC_URL" \
    '.utb.genesis_id == $pin and .rpc_url == $rpc' release/manifest.json >/dev/null
  install -m 755 release/ubft release/unicity-reth "$HOME/.local/bin/"
  ubft validator --help
  unicity-reth --version
)
install_release
```

Continue after all manifest entries verify. The commands below use free local ports 26652 (root), 28152 (shard), 30303 (ureth devp2p), 8545 (Ethereum RPC), 8551 (Engine), 25852 (root status) and 28352 (shard status). Adapt the ports together if these are in use.

For a manual regen12 installation, the verified release binary provides the authority, application and recovery commands. Use it as the host signing CLI in sections 2–4. The validator image uses the separately checksummed `handoff-ubft` from the same source revision.

```bash
HANDOFF_UBFT="$HOME/.local/bin/ubft"
```

For a rehearsal or release that specifies a separate host signing CLI, obtain the validator bundle URL, SHA256SUMS digest and reviewed revision from its authenticated operator announcement. Use the release's `ubft` for the root and shard and install the bundle's `handoff-ubft` with the following block.

```bash
read -rp 'Validator bundle URL: ' VALIDATOR_BUNDLE_URL
read -rp 'Validator bundle SHA256SUMS digest: ' VALIDATOR_BUNDLE_DIGEST
read -rp 'Reviewed handoff-ubft commit SHA: ' HANDOFF_REVISION
HANDOFF_UBFT="$HOME/.local/bin/handoff-ubft"
install_handoff_ubft() (
  set -eo pipefail
  work=$(mktemp -d "$UBFT_HOME/handoff-cli.XXXXXXXX")
  trap 'rm -rf -- "$work"' EXIT
  cd "$work"
  for name in SHA256SUMS manifest.json handoff-ubft; do
    curl -fsS "${VALIDATOR_BUNDLE_URL%/}/$name" -o "$name"
  done
  printf '%s  SHA256SUMS\n' "$VALIDATOR_BUNDLE_DIGEST" | sha256sum -c -
  awk '$2 == "manifest.json" || $2 == "handoff-ubft"' SHA256SUMS | sha256sum -c -
  digest=$(jq -er --arg rev "$HANDOFF_REVISION" --arg release "$RELEASE_DIGEST" '
    select(.handoffUbftRevision == $rev and .sourceReleaseSha256 == $release) | .handoffUbftSha256 | select(test("^[a-f0-9]{64}$"))
  ' manifest.json)
  printf '%s  handoff-ubft\n' "$digest" | sha256sum -c -
  install -m 755 handoff-ubft "$HANDOFF_UBFT"
)
install_handoff_ubft
```

## 2. Create the operator identity and start the authority

The single-account commands in Sections 2–4 are for the isolated rehearsal. For an external deployment, put the authority and its operator socket, administrative credential and wallet in an administrative security boundary. Run root, shard and ureth as separate unprivileged services. Keep their homes, credentials and backups separate from the administrative files. Restrict the root to the PoP socket and `pop.cred`, and the shard to the certification socket and current `client.cred`. Ureth needs neither endpoint.

For separate Linux accounts, place the authority's operator, PoP and certification sockets in three distinct directories. The authority creates each socket owner-only and restricts its directory on startup. After the listeners are ready, have the supervisor grant the paired root UID traversal and connect access to the PoP directory and socket, and the paired shard UID those rights to the certification directory and socket, for example with per-user filesystem ACLs. Reapply the grants after each authority startup. Keep the operator socket and credential in an admin-only location. Deliver each service's own credential to its private directory and update the shard's copy when a session is replaced. Before starting services, verify from each service account that it can reach its own endpoint and read its own credential, and that access to the administrative credential and the other service's credential is denied. [Authority credential model](../design/f6c-signing-state-contract.md#the-authority-process-boundary-before-step-4)

Before creating the authority, get the confirmed successor shard epoch from the Foundation or the rehearsal operator log. The current root epoch alone cannot establish the shard epoch.

`validator init` creates the root key, the shard's local key file for peer identity, the ureth devp2p secret, the Engine JWT and the operator transaction key. The authority generates its own shard signing key in memory. It starts pending, with signing sessions disabled until enrollment. Create and hold the authority outside the shard's backup and restart scope. If its process is lost, its signing identity is lost. Arrange a new binding and enrollment before returning to service.

```bash
CHAIN_ID=$(jq -er '.config.chainId' release/genesis.json)
PROTOCOL_PIN=$(jq -r '.utb.protocol_config_id // empty' release/manifest.json)
NODE_UTB_PROTOCOL=()
AUTHORITY_UTB_PROTOCOL=()
if [[ -f release/utb-manifest.json ]] || [[ -n "$PROTOCOL_PIN" ]]; then
  ubft trust-base utb-manifest --check release/utb-manifest.json || exit 1
  if [[ -n "$PROTOCOL_PIN" ]]; then
    PROTOCOL_REVISION=$(jq -er '.utb.protocol_revision // 3' release/manifest.json) || exit 1
    RELEASE_UTB_GENESIS=$(jq -er '.utb.genesis_id' release/manifest.json) || exit 1
    jq -e --arg pin "$PROTOCOL_PIN" --arg genesis "$RELEASE_UTB_GENESIS" --argjson rev "$PROTOCOL_REVISION" '
      .derived | ($rev == 3 or $rev == 5) and .protocolRevision == $rev and
      .voteCodec == 4 and .signingScheme == 2 and .protocolConfigId == $pin and .utbGenesisEntryId == $genesis
    ' release/utb-manifest.json >/dev/null || exit 1
    NODE_UTB_PROTOCOL=(--utb-protocol-config-id "$PROTOCOL_PIN")
    AUTHORITY_UTB_PROTOCOL=(--lineage-protocol-config-id "$PROTOCOL_PIN")
  else
    jq -e '.derived | .protocolRevision == 3 and .voteCodec == 3 and .signingScheme == 2' \
      release/utb-manifest.json >/dev/null || exit 1
  fi
fi
NETWORK_WORD=$(jq -er '.networkWord' release/vr-deployment.json)
ELECTION=$(jq -er '.election' release/deployment.json)
CUSTODY=$(jq -er '.custody' release/deployment.json)
REGISTRY=0xff00000000000000000000000000000000000003
ubft validator init --rpc "$RPC_URL" --chain-id "$CHAIN_ID" --shard-rpc http://127.0.0.1:28352 --ports 26652,28152,30303
OPERATOR=$(jq -er '.payee' validator.json)
ROOT_EPOCH=$(ubft validator status --sample 0 --json | jq -er '.rootEpoch | select(. >= 1)')
read -rp 'Confirmed successor shard epoch: ' NEXT_SHARD_EPOCH
SHARD_NODE=$(ubft node-id --home "$UBFT_HOME/evm" | tail -n1)
install -d -m 700 authority
"$HANDOFF_UBFT" signing-authority credential --out authority/operator.cred
"$HANDOFF_UBFT" signing-authority credential --out authority/pop.cred
jq -e '.standingConsent == true' release/vr-deployment.json >/dev/null || exit 1
jq -n --arg network "$NETWORK_WORD" --argjson chainId "$CHAIN_ID" \
  --arg registry "$REGISTRY" --arg custody "$CUSTODY" --arg election "$ELECTION" \
  --slurpfile utb release/utb-manifest.json '
  {network:$network,chainId:$chainId,registry:$registry,authorized:[],
   standing:{rootNetwork:$utb[0].inputs.networkId,rootGenesis:$utb[0].derived.rootGenesisId,
             custody:$custody,election:$election,authorized:[]}}' > authority/registration.json
start_pending_authority() (
  set -eo pipefail
  "$HANDOFF_UBFT" signing-authority run --help | grep -F -- --pending-join-scope >/dev/null
  "$HANDOFF_UBFT" validator apply --help | grep -F -- --pin-pos-policy >/dev/null
  "$HANDOFF_UBFT" validator recover --help | grep -F -- --pin-pos-policy >/dev/null
  "$HANDOFF_UBFT" signing-authority advance-with-proof --help | grep -F -- --scope-only >/dev/null
  exec "$HANDOFF_UBFT" signing-authority run --home "$UBFT_HOME/authority" --authority-id "$SHARD_NODE" --network-id 3 --partition-id 8 \
  --shard-id 0x80 --shard-epoch "$NEXT_SHARD_EPOCH" --root-epoch 1 --node-id "$SHARD_NODE" \
  --trust-base "$UBFT_HOME/release/trust-base.json" \
  --client-socket "$UBFT_HOME/authority/client.sock" \
  --operator-socket "$UBFT_HOME/authority/operator.sock" --operator-credential "$UBFT_HOME/authority/operator.cred" \
  --pop-socket "$UBFT_HOME/authority/pop.sock" --pop-credential "$UBFT_HOME/authority/pop.cred" \
  --registration-policy "$UBFT_HOME/authority/registration.json" --require-pos-policy \
  --pending-join-scope --lineage-genesis-trust-base "$UBFT_HOME/release/trust-base.json" --lineage-utb-genesis "${AUTHORITY_UTB_PROTOCOL[@]}" \
  --b1-profile "$UBFT_HOME/release/b1-profile.json" --activation-source-url http://127.0.0.1:8545 \
  --execution-genesis-hash "$(jq -er '.genesis_hash' release/manifest.json)" \
  --metrics-address 127.0.0.1:29352
)
start_pending_authority >logs/authority.log 2>&1 &
AUTHORITY_PID=$!
```

The authority verifies root activations from the release’s genesis trust base and reads VR from the local ureth instance started in Section 3. It verifies VR against the release's B1 profile and execution genesis hash. The standing policy uses the root genesis ID from `utb-manifest.json`. The UTB genesis EntryID separately authenticates the signed history. The authority starts with the observed successor shard epoch and follows verified activations while enrollment is pending. Save the confirmed cutoff and epochs with your service configuration.

`--shard-rpc` is where your shard node will serve its RPC (`--rpc-server-address`). `validator apply` and `rejoin` ask it whether it can vote, so it must be running by then. A certified-base node must pass the checkpoint readiness checks and run with its signing authority before it can register. [Certified-base startup](../single-epoch-archive-restore.md#start-from-a-certified-block)

The initial list of authorized standing offers is empty. During `apply`, the operator authorizes the specific offer for the allocated identity and custody generation. Before signing the delegation, the authority checks that its PoS policy names the correct network, election and identity and that the registered binding names its own node and key. Supply the shard transport key file when linking the authority. Wait for `signing authority running` in `logs/authority.log`, then select the authority in the validator config.

```bash
AUTH=(--operator-socket "$UBFT_HOME/authority/operator.sock" --operator-credential "$UBFT_HOME/authority/operator.cred")
"$HANDOFF_UBFT" signing-authority node-info "${AUTH[@]}" --out authority/node-info.json
ubft validator init --force --rpc "$RPC_URL" --chain-id "$CHAIN_ID" --shard-rpc http://127.0.0.1:28352 --ports 26652,28152,30303 \
  --evm-authority-socket authority/operator.sock --evm-authority-credential authority/operator.cred \
  --evm-authority-node-info authority/node-info.json --evm-transport-keys evm/keys.json
ubft validator doctor
```

Fund the printed operator address with the bond plus transaction gas using the release's funding instructions. For a local rehearsal backup, run this from the validator home in your SSH terminal. GnuPG asks you to choose and confirm a fresh backup passphrase. Keep it out of the operator log.

```bash
export GPG_TTY=$(tty)
install -d -m 700 "$HOME/validator-backups"
BACKUP="$HOME/validator-backups/validator-$(date -u +%Y%m%dT%H%M%SZ).tar.gz.gpg"
backup_validator() (
  set -eo pipefail
  files=(root/keys.json evm/keys.json ureth-key/p2p-secret operator/key validator.json)
  work=$(mktemp -d "$HOME/validator-backups/.verify.XXXXXXXX")
  trap 'rm -r -- "$work"' EXIT
  tar -czf - "${files[@]}" |
    gpg --symmetric --cipher-algo AES256 --output "$work/backup.gpg"
  gpg --decrypt "$work/backup.gpg" | tar -tzf - > "$work/entries"
  printf '%s\n' "${files[@]}" | LC_ALL=C sort > "$work/expected"
  LC_ALL=C sort "$work/entries" -o "$work/entries"
  diff -u "$work/expected" "$work/entries"
  mv -- "$work/backup.gpg" "$BACKUP"
  printf 'Verified encrypted backup: %s\n' "$BACKUP"
)
backup_validator
```

The backup holds no databases on purpose. Never restore a root database from a copy: an older one does not know what the key has signed since, and the software recognizes only a copy from an earlier epoch. The check decrypts into a pipe and compares the archive's entry list before publishing the encrypted backup. Keep the JWT and authority credentials private. Start only one instance per identity. Always pass the same `--p2p-secret-key` to ureth so its enode survives a datadir rebuild.

**After restoring a backup, start the shard node once before the root.** A shard node that can vote leaves the note `shard-replayed.json` beside the authority's sockets, and the root relies on it while the shard node is down. A restored or copied directory can hold an old note. Each start of the shard node removes it, and writes a new one only after the start has succeeded. Wait until its health shows `executionRecovery: "ready"`, then start the root. This does not change the rule that an authority itself is never restored from a backup. [Details](../single-epoch-archive-restore.md#start-from-a-certified-block)

## 3. Verify the seed and start as a follower

### Choose the release's execution proof profile

The [regen12 validator image](../../deploy/testnet/validator-container/validator.py) uses a 16,384-block proof window and matching account and storage history pruning distances. Keep the private execution endpoint on loopback. For manual replay use the same settings alongside the release’s `ureth-flags.txt`.

```bash
URETH_PROOF_ARGS=(--rpc.eth-proof-window 16384 --prune.account-history.distance 16384
  --prune.storage-history.distance 16384)
ROOT_EXEC_RPC=http://localhost:8545
```

For a deployment that explicitly requires archive proofs, use `--unicity.archive-state-proofs` on an unpruned proof source. Never combine that mode with the pruning flags above. Enabling archive proofs cannot recover previously pruned state. [Archive proof support](https://github.com/ristik/ureth/pull/106)

### Start a follower from a certified checkpoint

A seatless observer follows without signing. A validator started from a verified checkpoint may vote after the local readiness, signing state, enrollment and activation checks in the [container quick start](#quick-start-with-the-validator-container). Use a recent format 3 checkpoint catalog from the release, including its shared activation archive. Independently confirm the checkpoint's UTB EntryID and compare it with two independently operated mirrors at the same epoch. Use their direct URLs. The comparison counts each normalized scheme, host and port once and does not follow redirects. Save the successful comparison locally.

```bash
ubft trust-base utb-compare --epoch "$PIN_EPOCH" --network "$NETWORK_ID" \
  --expect-id "$INDEPENDENT_ENTRY_ID" --source "$MIRROR_1" --source "$MIRROR_2" \
  --confirmation-out pin-confirmation.json
```

Fetch the seed with `ubft seed fetch --checkpoint` and stage its pin with `ubft seed restore-pin --checkpoint`. For admission, pass the seed's `checkpoint-evidence.cbor` through `--base-evidence` and supply the release genesis and B1 profile when required. Import the execution state at that block and start with `ubft shard-node restore --certified-base`, using the matching UC, TR and BodyID files. [Certified-base restore procedure](../single-epoch-archive-restore.md#steps) · [Checkpoint catalog](sync-seed.md)

Pass the same `"${NODE_UTB_PROTOCOL[@]}"` arguments verified above to all three checkpoint commands. They also accept `--pin-confirmation pin-confirmation.json`. When adopting a checkpoint, they warn by default if the pin's independent confirmation is unknown or more than seven days old. Set `--max-pin-age` to require a matching confirmation within your chosen duration.

### Start with full replay

The following preflight is for a seed taken in root epoch 1. For a later seed, fetch the published activation bundles in epoch order and pass each to `seed restore-pin` with `--bundle`. [Sync from a seed](sync-seed.md)

```bash
ubft seed fetch --from "$SEED_URL" --utb-genesis-id "$GENESIS_PIN" \
  --full-shard-conf release/full-shard-conf.json --out downloaded-seed
ubft seed import --dir downloaded-seed --home "$UBFT_HOME" --source "$SEED_URL" \
  --utb-genesis release/utb-genesis.cbor --utb-genesis-id "$GENESIS_PIN" \
  --full-shard-conf release/full-shard-conf.json --root-utb-db root/root-utb-entries.db \
  --shard-utb-db evm/shard-utb-entries.db
PIN_RESULT=$(ubft seed restore-pin --dir downloaded-seed --utb-genesis-id "$GENESIS_PIN" \
  "${NODE_UTB_PROTOCOL[@]}" --full-shard-conf release/full-shard-conf.json --trust-base release/trust-base.json --out seed-pin)
TRUST_BODY_ID=${PIN_RESULT##*bodyID=}
```

Continue after preflight succeeds. The release's peer files contain one multiaddress per line. Rehearsal peers are reachable from the dev host. For an external host, use the release's routable peers and set the host's public IPv4 address before running the next block. Forward TCP 26652 and 28152 to this host if it is behind NAT. The nodes still serve their operator RPC on loopback.

```bash
read -rp 'Public IPv4 address for your external node: ' PUBLIC_P2P_IP
```

Leave `PUBLIC_P2P_IP` unset during the rehearsal.

Root and shard nodes default to `--max-connections-per-ip 64` because validators and followers sharing a public address can exceed libp2p’s default of eight concurrent connections.

```bash
read -r -a URETH_FLAGS <<< "$(paste -sd' ' release/ureth-flags.txt)"
ROOT_PEERS=$(paste -sd, release/root-peers.txt)
SHARD_PEERS=$(paste -sd, release/shard-peers.txt)
mapfile -t ARCHIVE_PEERS < <(head -n 2 release/shard-peers.txt | sed 's|.*/p2p/||')
FEE_COLLECTOR=$(cat release/fee-collector.txt)
ROOT_P2P=(--address /ip4/127.0.0.1/tcp/26652)
SHARD_P2P=(--address /ip4/127.0.0.1/tcp/28152)
if [[ -n ${PUBLIC_P2P_IP:-} ]]; then
  ROOT_P2P=(--address /ip4/0.0.0.0/tcp/26652 --announce-addresses "/ip4/$PUBLIC_P2P_IP/tcp/26652")
  SHARD_P2P=(--address /ip4/0.0.0.0/tcp/28152 --announce-addresses "/ip4/$PUBLIC_P2P_IP/tcp/28152")
fi
ROOT_INSTALL=()
if (( ROOT_EPOCH > 1 )); then
  ROOT_INSTALL=(--install-handoff-epoch "$ROOT_EPOCH")
fi
UTB=(--utb-genesis "$UBFT_HOME/release/utb-genesis.cbor" --utb-genesis-id "$GENESIS_PIN" "${NODE_UTB_PROTOCOL[@]}")
unicity-reth node --chain "$UBFT_HOME/release/genesis.json" --datadir "$UBFT_HOME/ureth" \
  --p2p-secret-key "$UBFT_HOME/ureth-key/p2p-secret" --disable-discovery \
  --port 30303 --ipcdisable --http --http.addr 127.0.0.1 --http.port 8545 --http.api eth,net,debug \
  "${URETH_PROOF_ARGS[@]}" \
  --authrpc.addr 127.0.0.1 --authrpc.port 8551 --authrpc.jwtsecret "$UBFT_HOME/jwt/jwt.hex" \
  "${URETH_FLAGS[@]}" >logs/ureth.log 2>&1 &
URETH_PID=$!
```

Wait for both ureth listeners before starting the root and shard. Continue after this check succeeds.

```bash
timeout 45 bash -c '
  until curl -fsS --max-time 2 -H "Content-Type: application/json" \
    -d "{\"jsonrpc\":\"2.0\",\"method\":\"eth_chainId\",\"params\":[],\"id\":1}" http://127.0.0.1:8545 |
      jq -e ".result != null" >/dev/null &&
      ( : </dev/tcp/127.0.0.1/8551 ) 2>/dev/null; do
    sleep 1
  done
'
```

```bash
EXTRA_SHARD_CONF=(--shard-conf release/aggregator-conf.json)
INTERVAL_MS=$(jq -er '.evm_block.interval_ms' release/manifest.json)
CERTIFIED_FLAG=$("$HANDOFF_UBFT" shard-conf certified-block-interval-flag release/full-shard-conf.json)
SHARD_CADENCE=(--target-block-interval "${INTERVAL_MS}ms")
if [[ -n "$CERTIFIED_FLAG" ]]; then
  SHARD_CADENCE+=("$CERTIFIED_FLAG")
fi
RECOVERY_AFTER=$(jq -er '.vr_recovery_after' release/manifest.json)
ROOT_ARGS=(--home "$UBFT_HOME/root" "${ROOT_P2P[@]}"
  --bootnodes "$ROOT_PEERS" --metrics prometheus --rpc-server-address 127.0.0.1:25852
  --trust-base release/trust-base.json --shard-conf release/full-shard-conf.json "${EXTRA_SHARD_CONF[@]}"
  --profile-3 --q3-lane --b1-registry
  --genesis-identities release/genesis-identities.json --vr-deployment release/vr-deployment.json
  --pos-evm-rpc "$ROOT_EXEC_RPC" --vr-shard-rpc http://127.0.0.1:28352
  --vr-evm-authority-socket "$UBFT_HOME/authority/pop.sock"
  --vr-evm-authority-credential "$UBFT_HOME/authority/pop.cred"
  --vr-recovery-after "$RECOVERY_AFTER" "${UTB[@]}")
ubft root-node run "${ROOT_ARGS[@]}" "${ROOT_INSTALL[@]}" >>logs/root.log 2>&1 &
ROOT_PID=$!
SHARD_ARGS=(--home "$UBFT_HOME/evm" "${SHARD_P2P[@]}"
  --bootnodes "$ROOT_PEERS,$SHARD_PEERS" --metrics prometheus --rpc-server-address 127.0.0.1:28352
  --trust-base release/trust-base.json --full-shard-conf release/full-shard-conf.json
  --executor engine-api --genesis release/genesis.json --b1-profile release/b1-profile.json
  --engine-url http://127.0.0.1:8551 --eth-url http://127.0.0.1:8545
  --jwt-secret "$UBFT_HOME/jwt/jwt.hex" --engine-fee-collector "$FEE_COLLECTOR"
  --execution-journal "$UBFT_HOME/evm/execution-journal.db" --archive-store "$UBFT_HOME/evm/archive"
  --archive-prune --archive-replica "${ARCHIVE_PEERS[0]}" --archive-replica "${ARCHIVE_PEERS[1]}"
  --trust-history-profile-2 --q3-lane "${SHARD_CADENCE[@]}" --journal-candidates 4096 --journal-observations 8192 --journal-bytes 134217728
  --signing-authority-socket "$UBFT_HOME/authority/client.sock"
  --signing-authority-credential "$UBFT_HOME/authority/client.cred" "${UTB[@]}")
ubft shard-node restore "${SHARD_ARGS[@]}" --tip-uc seed-pin.uc.cbor --tip-tr seed-pin.tr.cbor \
  --trust-body-id "$TRUST_BODY_ID" >logs/shard.log 2>&1 &
```

`vr-genesis verify` copies the genesis PoS election cadence into the roots' `vr-deployment.json` as `genesisCadenceSeconds`. A cadence of at least one day selects 120 seconds of proposer grace. Other deployments, including those without a genesis election cadence, use 10 seconds. This is a local policy hint. Keep the release's value consistent on the roots. Preserve the original file for a running generation while any root uses a binary that predates the field, because the strict reader rejects regenerated files containing it.

If the initial shard restore exited at the Engine dial with connection refused, leave the healthy root running. After ureth's readiness check succeeds, repeat just `shard-node restore` when the journal and archive are still fresh. If a same-epoch restore recorded a checkpoint and then stopped, repeat the restore with the same pin, journal, archive and execution datadir. See [archive restore](../single-epoch-archive-restore.md) for the retry checks.

`--install-handoff-epoch` is a one-time request. Leave it out of a permanent service definition: once the root has installed that epoch, start it without the flag. If the flag is still there after a later epoch change, the root starts normally and logs that it can be removed. Root binaries without this change refuse the start with `requested handoff epoch … is older than installed epoch …`; remove the flag and start the root again.

The root starts from genesis, and the shard and ureth replay certified data from archive peers to the seed checkpoint. Before the roots stage your identity, your shard may retry its handshake and the local head may trail the network. Keep the services running through application and check for catch-up once the election publishes and the roots stage the successor. After a successful restore, supervise subsequent shard starts with `ubft shard-node run "${SHARD_ARGS[@]}"`. Repeating the same `shard-node restore` command after the restore completed is also safe: it starts the node as `shard-node run` and does not replay the pin. Until your node is an active validator, it takes certified blocks from the shard's archive replicas and validators, verified against its own trust-base history from the pin, through any number of root handoffs. Preserve the databases, sessions and high-water records across restarts.

### Bring a lagging root to an activated epoch

If the root stays on the same round and times out across an intervening public handoff, read its local epoch and the public VR epoch. For a confirmed gap, stop only your root and install the next missing root epoch from peers using the existing root home. Leave the authority and shard replay running. The root verifies the activation before it installs it.

```bash
LOCAL_ROOT_EPOCH=$(curl -fsS http://127.0.0.1:25852/api/v1/roundInfo | jq -er '.epochNumber | tonumber')
PUBLIC_ROOT_EPOCH=$(ubft validator status --sample 0 --json | jq -er '.rootEpoch | select(. >= 1)')
if [[ -n "$LOCAL_ROOT_EPOCH" && -n "$PUBLIC_ROOT_EPOCH" ]] &&
   (( LOCAL_ROOT_EPOCH < PUBLIC_ROOT_EPOCH )); then
  kill "$ROOT_PID"
  wait "$ROOT_PID" || true
  ubft root-node run "${ROOT_ARGS[@]}" --install-handoff-epoch "$((LOCAL_ROOT_EPOCH + 1))" >>logs/root.log 2>&1 &
  ROOT_PID=$!
fi
```

Check the new local epoch with the same round-info request. Repeat only after one activation has installed if more epochs are missing. Preserve the existing root database, UTB entry stores and member signing state.

## 4. Apply, stake and join

On the next network, check the stake and voting rules before applying. Read [Seats, stake and service on the next network](#seats-stake-and-service-on-the-next-network) before you bond.

The public `vr-pos16` profile has minimum, target and maximum committee sizes of 4, 5 and 16. The [deployment](https://pos.staging.unicity.network/release/vr-deployment.json) sets `standingConsent` to `true`. Container operators use [join](#join-and-check-activation). The steps below describe what that command does and how to operate the components manually.

Use a fresh root signing key for every root history. Never bring a root key from an earlier generation or reset, whether you enroll now, join later or rotate. Post-term evidence charges a quorum seal from its signed bytes, and those bytes bind the network but not the root genesis. A seal your old key signed in another history that shares the network would therefore be chargeable here ([D5 §2.1](../design/d5-accountability-retirement-inbox.md#21-post-term-seal-offence-1297)). The release ships the retired root key hashes as `retired-root-keys.json`. `apply` and `rotate` read `release/retired-root-keys.json` under the validator home by default and refuse a configured root key on the list. A release of a first generation has no list, and then there is nothing to check. `--retired-root-keys FILE` names another list, and `--no-retired-root-keys` skips the shipped one.

```bash
"$HANDOFF_UBFT" validator apply --dry-run
jq -n --arg network "$NETWORK_WORD" --argjson chainId "$CHAIN_ID" --arg election "$ELECTION" \
  '{network:$network,chainId:$chainId,election:$election}' > authority/pos-policy-template.json
"$HANDOFF_UBFT" validator apply --pin-pos-policy authority/pos-policy-template.json
```

For a new identity, one `validator apply` run submits the following transactions in order. Check the receipts. A dry run previews the next step against the state currently visible.

1. The owner calls `allocateStandingId` to reserve a registry identity.
2. The owner submits `offerStandingBinding`. The standing statement binds the deployment, identity, custody generation, binding version, nonce, service keys and payee. The root and EVM signing keys prove consent. Distinct transport keys also sign. The owner authorizes the offer by sending the transaction.
3. `StakeCustody.registerStanding` opens the position for the allocated identity and withdrawal address.
4. The authority pins its PoS policy to that identity. `ElectionPolicy.admitDelegation` records the same binding for this custody generation.
5. The first bond makes the identity eligible for election. The default is the custody minimum (100 test UCT on regen12). Use `--bond` in base units and `--withdrawal` on the initial application to change these defaults. Keep the same settings on retries.

On a deployment that supports top-ups, every 10 UCT of stake gives one vote, up to 20 votes for 200 UCT. You may start with fewer votes than your stake gives. Later elections can add votes, but how many depends on the other members, so some of your stake may stay without votes. `ubft validator status` prints the votes and the stake (`principal`, in base units) of every seat.

To increase an existing bond on a deployment that supports top-ups, read the live principal from `validator status`. For example, to raise 100 UCT to 110 UCT, preview the payment first.

```bash
"$HANDOFF_UBFT" validator top-up --expected-principal 100000000000000000000 --amount 10000000000000000000 --dry-run
```

Check the before and after amounts, then remove `--dry-run` to send. Funds lock immediately. Votes can increase at the next epoch at the earliest, possibly only in part or later. If the receipt is missing, use `validator tx status` and `validator tx resolve` with the same home. Confirmation completes the payment. Keep the original expected principal on retries. Changing it authorizes another payment.

An election already in progress can omit a new applicant. Keep the authority running and wait for a later eligible result. After retirement, a new bond opens the next custody generation before its delegation can be admitted. Check for live consent covering that generation and binding. A new generation or changed binding needs its own standing offer.

For an activation that excludes your pending authority, first make sure your local root has [installed the missed epoch](#bring-a-lagging-root-to-an-activated-epoch). Advance the pending authority through that root epoch before the next handoff. The authority verifies each bundle from its pinned genesis, adopts the new root trust and moves the pending shard target past the excluded configuration. Get bundles from the same loopback root used for shard configuration. Repeat when a later activation also excludes this node and key. When an activation names your key, continue to first enrollment below.

```bash
advance_authority_from_local_root() (
  set -eo pipefail
  local target=$1 mode=$2 tip epoch work path
  local -a proofs=() args=()
  [[ "$target" =~ ^[1-9][0-9]*$ ]] || return 1
  if [[ "$mode" == pending && "$target" == 1 ]]; then
    return 0 # genesis is already pinned; there is no activation bundle for it
  fi
  (( target >= 2 )) || return 1
  tip=$("$HANDOFF_UBFT" signing-authority status "${AUTH[@]}" | jq -er '.lineageEpoch')
  work=$(mktemp -d "$UBFT_HOME/activation.XXXXXXXX")
  trap 'rm -rf -- "$work"' EXIT
  if [[ "$mode" == pending ]]; then
    (( tip < target )) || return 0
    args=(--scope-only)
  else
    args=(--client-socket "$UBFT_HOME/authority/client.sock" --out "$UBFT_HOME/authority/client.cred")
    # Replaying the target repairs a credential write interrupted after verification.
    (( tip < target )) || tip=$((target - 1))
  fi
  for ((epoch=tip+1; epoch<=target; epoch++)); do
    path="$work/activation-$epoch.cbor"
    ubft q3 proof-envelope --root-rpc http://127.0.0.1:25852 --epoch "$epoch" --out "$path"
    proofs+=(--proof "$path")
  done
  "$HANDOFF_UBFT" signing-authority advance-with-proof "${AUTH[@]}" "${args[@]}" "${proofs[@]}"
)
# Use the locally installed root epoch that excluded this authority.
read -rp 'Installed root epoch that excluded this node: ' MISSED_ROOT_EPOCH
advance_authority_from_local_root "$MISSED_ROOT_EPOCH" pending
```

### From election to activation

The election checks the existing consent, delegation and stake. It reserves collateral for the selected assignment and publishes the result through the registry. **There is no per-election key proof or operator publication transaction on regen12.** The `pos-publish` command sends nothing on a standing-consent registry. Keep the root, shard, execution node and authority available so the node can verify the proposed assignment and declare readiness.

The outgoing committee checks readiness against both proposed weight thresholds. Prepare fixes the certified EVM parent and pauses EVM certification. Freeze records the outgoing quorum’s endorsement. A preparation can lapse, and an attempt can abort before the handoff record becomes final. In either case certification resumes under the incumbent committee. Check the certified result and the next attempt before changing the authority’s scope.

After finality, an outgoing quorum signs the successor UTB entry. The switch ends the old committee’s signing authority. The first certified successor EVM block acknowledges the new assignment. The signed history, local activation and subsequent certificates show which committee actually serves.

### Enroll the authority

Wait for your own root to install the first activated epoch that names you. Read its certified configuration and trust base over its loopback operator RPC. Use the root epoch and successor shard epoch confirmed for that handoff. Immediately after a root switch, round-info can still show the shard epoch of the last certificate. That early sample cannot distinguish a root-only change from a coupled assignment. Check that the verified shard configuration for the confirmed epoch is available before changing the authority's scope.

```bash
read -rp 'Activated root epoch: ' ACTIVATED_ROOT_EPOCH
read -rp 'Activated shard epoch: ' ACTIVATED_SHARD_EPOCH
read -rp 'First enrollment or later handoff (enroll/advance): ' HANDOFF_MODE
install_authority_scope() (
  set -eo pipefail
  [[ "$ACTIVATED_ROOT_EPOCH" =~ ^[1-9][0-9]*$ && "$ACTIVATED_SHARD_EPOCH" =~ ^[0-9]+$ ]]
  [[ "$HANDOFF_MODE" == enroll || "$HANDOFF_MODE" == advance ]]
  activation=$(mktemp -d "$UBFT_HOME/activation-root-${ACTIVATED_ROOT_EPOCH}-shard-${ACTIVATED_SHARD_EPOCH}.XXXXXXXX")
  shard_conf="$activation/shard-conf.json"
  ubft q3 shard-conf --root-rpc http://127.0.0.1:25852 --epoch "$ACTIVATED_SHARD_EPOCH" --out "$shard_conf"
  jq -e --arg epoch "$ACTIVATED_SHARD_EPOCH" '(.epoch | tostring) == $epoch' "$shard_conf" > /dev/null
  if [[ "$HANDOFF_MODE" == enroll ]]; then
    # Verify the predecessor history without a session before completing the successor enrollment.
    if (( ACTIVATED_ROOT_EPOCH > 1 )); then
      advance_authority_from_local_root "$((ACTIVATED_ROOT_EPOCH - 1))" pending
    fi
    "$HANDOFF_UBFT" signing-authority complete-enrollment "${AUTH[@]}" --shard-conf "$shard_conf"
  fi
  advance_authority_from_local_root "$ACTIVATED_ROOT_EPOCH" enrolled
)
install_authority_scope
```

Use `enroll` only for the first enrollment. For each later handoff, use `advance` with the confirmed pair. If a lookup fails or the epochs disagree, wait for the paired root to serve the confirmed configuration, then check the authority before retrying. Each attempt fetches into a fresh directory. Keep its certification session private.

#### Resume an interrupted authority handoff

Keep the authority running. Keep the intended epoch pair from the verified lookups and read the authority's current status before retrying a command.

```bash
"$HANDOFF_UBFT" signing-authority status "${AUTH[@]}" |
  jq '{enrollmentComplete, rootEpoch, shardEpoch, sessionIssued, generation, retired, faulted, keyLost}'
```

- If `enrollmentComplete` is false, resume with `enroll`. If it is true and the scope still needs to move to the verified pair, resume the main block with `advance`. Check with the Foundation if the reported scope is ahead of, or inconsistent with, the intended pair, or if the authority reports a fault, retirement or lost key.
- If both epochs match the verified pair and `sessionIssued` is false, run only the block below. A scope advance fences the old client credential.
- If both epochs match and `sessionIssued` is true, the authority already issued a session for that scope. If the replacement wrote `client.cred`, continue with the shard reload and confirm that the shard accepts the credential and resumes signing. An issued session does not prove the file was written. If the command reported a write failure, the credential is missing, or the shard reports that the credential is fenced, run only `"$HANDOFF_UBFT" signing-authority replace-session "${AUTH[@]}" --out "$UBFT_HOME/authority/client.cred"` to recover the credential. A timeout or an unavailable shard alone does not establish that the file is stale.

```bash
resume_authority_session() (
  set -eo pipefail
  "$HANDOFF_UBFT" signing-authority status "${AUTH[@]}" |
    jq -e --arg root "$ACTIVATED_ROOT_EPOCH" --arg shard "$ACTIVATED_SHARD_EPOCH" '
      .enrollmentComplete and (.rootEpoch | tostring) == $root and
      (.shardEpoch | tostring) == $shard and (.sessionIssued == false) and
      (.retired == false) and (.faulted == false) and (.keyLost == false)
    ' >/dev/null
  "$HANDOFF_UBFT" signing-authority replace-session "${AUTH[@]}" --out "$UBFT_HOME/authority/client.cred"
)
resume_authority_session
```

Wait for the local shard to activate the same root epoch. If the shard needs to reload its session, stop that shard process through its supervisor and restart it with the same `run` arguments. A registered identity or reserved result is still waiting to validate. Check that the successor handoff is acknowledged, the registry lists your membership, your root votes, your shard certifies with the authority, and local ureth tracks the public head.

**PoA special case.** Use the same setup and `validator apply` without the bond, withdrawal or P85 steps. The Foundation multisig admits the application after both governance delays. Wait for the candidate to include you and follow the same certified handoff, enrollment and session procedure. Ask the Foundation about a parked application or use `ubft validator rejoin` if still eligible.

## 5. Validate, monitor and upgrade

On the next network the status output has additional fields. See [Status on the next network](#status-on-the-next-network).

```bash
ubft validator status --custody "$CUSTODY"
ubft validator status --custody "$CUSTODY" --json --exit-code
ubft validator exporter --custody "$CUSTODY" --root-metrics http://127.0.0.1:25852/api/v1/metrics \
  --listen 127.0.0.1:9180 --disk-path "execution=$UBFT_HOME/ureth"
```

For PoA, omit `--custody`. In JSON, check `member`, `rootEpoch`, `health`, `sync`, `recordCursor` and `findings`. With `--exit-code`, 0 is OK, 1 warning, 2 critical and 3 unknown. An unavailable head may be null. Monitor the local root, shard, ureth and authority as well as the exporter. Import the [Grafana dashboard](../../deploy/testnet/monitoring/grafana-validator.json) and use the [metrics catalogue](monitoring/metrics-catalogue.md), [validator alerts](../../deploy/testnet/monitoring/validator-alerts.yml), [storage alerts](../../deploy/testnet/monitoring/validator-storage-alerts.yml), [event names](monitoring/events.md) and [runbooks](monitoring/runbooks.md).

With a VT-07 activation-capable release, check the schedule and the named release before the activation epoch. These commands require the VT-07 binary. Older release builds expose schedule observations in validator status and the exporter.

```bash
ubft validator upgrade --rpc "$RPC_URL"
ubft validator upgrade --rpc "$RPC_URL" --json --exit-code
```

Stage a verified, compatible release before the scheduled root epoch, and coordinate the restart of the affected services and authorities with the Foundation. An unsupported rule fences the component at activation. Follow the release instructions for the authority process and its in-memory key.

`validator status` reports previous and current base fee floor, change denominator and collector, and the effective EVM block. Fee changes come from certified registry state at the parent. Leave the startup collector at the release value. Watch the live fee and committee limit changes in `ubft governance list --rpc "$RPC_URL"` and verify the effective values through status.

### Time synchronisation

Every host that runs a root, shard node or authority must keep its clock synchronised (NTP, for example `chrony` or `systemd-timesyncd`). A block carries its proposer's clock time, and a root does not vote for a block whose time is more than 5 seconds ahead of its own clock. A root that is more than 5 seconds behind stops voting; one that is more than 5 seconds ahead has its own leader turns time out. No restart is needed after the clock is corrected.

Check with `timedatectl` (`System clock synchronized: yes`) or `chronyc tracking`, and with `ubft validator doctor`, which fails above 2 seconds against the RPC server. Use several time sources and alert on a host that loses synchronisation.

Each root also compares the block time of other roots' proposals with its own clock (`unicity_root_proposal_clock_offset_seconds`, alert [UnicityRootClockSkew](monitoring/runbooks.md#unicityrootclockskew)) and logs a warning when two measurements in a row agree on 2 seconds or more. If it says this root's own clock is probably wrong, fix this host. If it names another root, tell that root's operator.

### Registry events that no log shows

The protocol itself calls the validator registry and its custody contract at the start of EVM blocks, to apply root records and to run the election. These system calls are not transactions and have no receipt ([ADR 0004](../adr/0004-reth-system-call-fee-profile.md)). Events emitted during them appear in no transaction or block receipt, in no `eth_getLogs` answer and not in the block's logs bloom, so an explorer or indexer never sees them.

This always applies to `OutputReserved`, `OutputAcknowledged`, `OutputRejected` and `ModuleStalled`. `ChangeBound`, `ModuleFaulted` and `OutputPublished` can come from either side: they are hidden when a system call emits them and visible when an ordinary transaction does, such as `publish` or a governance `execute`. Events of ordinary transactions are visible as usual. A missing log therefore does not mean that nothing happened. Read the state instead: `ubft validator status` (module health, open output, record cursor), `ubft governance list` (changes and the output each is bound to) or the registry views `health`, `openOutput`, `output`, `change` and `recordCursor`.

### Root database durability

Both durability flags on `ubft root-node run` default to `true`.

| Flag | What it controls |
| --- | --- |
| `--signing-durability` | With `true`, eligible vote and timeout decisions commit individually before release. With `false`, concurrent decisions can share a synced transaction. The custody journal still commits before its key fence advances. Proposal reservations and the fault latch are synced. |
| `--boundary-durability` | With `true`, the VR observer syncs its publication before acknowledging it, and the paired-shard stage stamp is synced before use. With `false`, those file syncs wait for orderly shutdown and eligible trust-base and orchestration writes can share a synced transaction. Verified handoff, install, and replay checkpoints still commit a synced recovery boundary. |

The VR member's local decision file is synced before it releases readiness or support if either flag is `true`. With both flags `false`, an unclean shutdown can lose a local signing decision and lead to double-signing. The root logs a startup warning whenever signing durability is disabled. A crash with boundary durability disabled can also lose recent observer or staging progress.

The root joins its workers and flushes the pending files during orderly shutdown. Stop it through the service supervisor and wait for shutdown to finish before moving or backing up its home.

The root database retains the recovery boundaries. Its `.signing` companion retains the incumbent's signing authority, and its `.chain` companion caches the working block state and pending history. A synced recovery boundary retains projected immutable cut and certificate history in the root database and reclaims those entries from the cache. An additional boundary runs at 1,024 pending history keys or 16 MiB, and at the latest 1,024 rounds after the previous one, or earlier if the blocks kept with the votes reach 2,048 or 256 MiB. All retained history remains available locally. Ordinary cache writes do not wait for a disk sync. Each vote also keeps its block in the `.signing` companion until a recovery boundary passes it, and each vote or timeout in a round entered by a timeout certificate keeps that certificate there. Startup rebuilds an unreadable or incomplete cache from the local recovery boundary before opening the signer, replays the kept blocks up to the highest certificate in the signing records with the checks used for peer-supplied state (if a write fails during this, the root stops and the next start tries again), continues in the round it last signed in, and verifies peer-supplied state during catch-up. Keep the root database and signing companion together with any custody journal and key fence. Never replace a signing database with an older copy to recover the chain cache.

**Fresh-genesis format.** This version requires a fresh genesis or an offline import into the new root database format. The regen12 root stores are refused. For a regen12 hotfix, branch from `f5d99402854afc436ef753f18a4acfa6b226c449`.

### Disk space for long epochs

The table gives additional GiB per node for one epoch. Root storage assumes 1.055 root rounds per second on both networks, one committing evidence observation per validator per round, one local ordinary signing decision per round and one control cut per round. Execution sizing uses one finalized block every 10 seconds on mainnet and every second on the faster testnet. Companion sizes include their witnesses and indexes.

| Epoch | Root validators | Evidence budget, GiB encoded | Evidence disk, GiB allocated | Signing decisions, GiB allocated | Control cuts, GiB allocated | Mainnet companions, GiB allocated | Testnet companions, GiB allocated |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 7 days | 4 | 1.38 | 3.89 | 1.24 | 2.49 | 0.24 | 2.43 |
| 7 days | 21 | 7.23 | 20.41 | 3.67 | 4.92 | 0.24 | 2.43 |
| 28 days | 4 | 5.51 | 15.55 | 4.95 | 9.94 | 0.97 | 9.72 |
| 28 days | 21 | 28.91 | 81.64 | 14.69 | 19.68 | 0.97 | 9.72 |
| 84 days | 4 | 16.52 | 46.65 | 14.85 | 29.83 | 2.92 | 29.16 |
| 84 days | 21 | 86.73 | 244.91 | 44.07 | 59.04 | 2.92 | 29.16 |

Use the 84-day rows for three times the 28-day volume. Add any still-retained prior epochs, timeout decisions, other root storage and the separate execution database. Adjust the projections using the measured arrival rate and disk growth of your node. The 21-validator rows model native root storage. Check the release's committee limits before planning a deployment of that size.

Generated networks and the validator container record votes by default. Each root creates `root/evidence.db` on its persistent volume, including on first start in an existing home. Use `--no-evidence-journal` with `generate.py` or `ubft-validator run` or `follow` to disable recording. Keep any existing journal.

The packages default to 1 GiB encoded per root, about 2.8 GiB allocated at the table's measured ratio. This limits the initial disk commitment on small hosts. At the measured four-validator rate it covers about five days. Allow for file growth and check free space. The journal rolls forward by removing the oldest whole rounds of single votes at the budget. A separate 16 MiB reserve keeps conflicting pairs. If governance lengthens the evidence window, raise `--evidence-journal-budget-bytes` to cover the longer window.

For a direct `root-node run`, enable the journal with `--evidence-journal FILE`. Its default budget is 32 GiB encoded, enough for the measured 28-day, 21-validator case with room for growth. For a four-validator deployment at the measured rate, 6 GiB (`--evidence-journal-budget-bytes 6442450944`) covers the same span. Provision about 91 GiB or 17 GiB of evidence disk respectively, using the observed allocation ratio. The journal allocates disk as records arrive.

Check `rootProgress.voteCoverage` in `ubft-validator status` or the root's `evidence observer stats` line. The inclusive span from `oldestRound` to the current round is incomplete below the 1,000-round genesis window. The root warns below 1,500 rounds. This is a sizing guide. A retained span can still contain gaps. The `droppedRounds` count records rotation and `budgetRefusals` records refusals. The alerts distinguish a short span from a budget refusal. Preserve consistent copies for longer retention.

Ordinary votes are batched about once a second without disk sync. A crash can lose recent votes. The root syncs newly recorded pairs immediately. After an unclean stop the evidence worker checks the journal before use while the root starts. If the worker sets the damaged file aside, preserve it and run `ubft evidence scan --journal FILE` on a copy of the saved file. Synced pairs can still be readable if the relevant pages and indexes survived. If the store fails during use, `rootProgress.voteCoverage.disabled` and `storeFailures` identify the failure. The root continues with recording disabled until restart.

### Report conflicting root votes

The root logs the author, epoch and round of a conflict. Check `voteConflicts` in the periodic `evidence observer stats` line and `rootProgress.voteConflicts` in `ubft-validator status`. The count survives restart and covers pairs recorded since conflict reporting was enabled. The [vote conflict alert](monitoring/runbooks.md#unicityrootvoteconflict) uses the root's Prometheus counter.

On a governed PoS network, take a consistent snapshot of the journal or copy it while the root is stopped. Run `ubft evidence scan --journal copy.db` and check the pair and coverage. Repeat `--journal` for additional copies. Use the deployed Evidence address, the assignment for the voting epoch and a separate reporter account funded with UCT for gas. Use the public key from the scan for `KEY`.

```sh
ubft evidence submit --journal copy.db --eth-rpc "$RPC" --evidence "$EVIDENCE" \
  --assignment "$ASSIGNMENT" --offender-key "$KEY" --sender-key "$REPORTER_KEY_FILE"
```

Include the same journal copies as in the scan. The key file holds the reporter's 0x-hex private key. After departure, repeat with `--settle`. Settlement credits the original reporter in StakeCustody with the policy's share of the actual debit, up to its bounty cap. The reporter withdraws the credit with `claim(uint256,address)`.

### Shard journal

The shipped validator's hot shard journal allows 4,096 candidates, 8,192 observations and 128 MiB (`--journal-candidates`, `--journal-observations`, `--journal-bytes`). Size it for the working set while publication and pruning catch up. Keep two verified remote copies so weeks of history can move out of the hot journal. The alert fires at 25 percent headroom on any logical limit. A shard node refuses to start with `--journal-bytes` below 50,724,864: that is room for six blocks of the largest size with their certificates. An existing journal requires its original limits on reopen. Budget separately for the archive, execution state and overlapping snapshots against the [outage target](#recover-from-an-archive-gap-above-the-catch-up-limit).

For four-week epochs, use an execution build containing ureth #132 (merge `acb4578104`) for the 64 GiB companion map and retain companions indefinitely on proof sources. The older 4 GiB build reaches its ceiling in about 11.5 days at one finalized block per second and the sampled record mix. As an early warning, check the apparent size of the MDBX data file under the chain datadir's `unicity/companions/` directory and investigate at 75 percent of the relevant ceiling. File size measures the allocated map, which can include reusable pages. [Companion store ceiling](https://github.com/ristik/ureth/pull/132)

### Check archive audit progress

`ubft shard-node status` reports the oldest unchecked height in the current archive sweep. Its age is the time since that position's last successful audit. An older position without a recorded audit shows “no prior audit.” The periodic `archive audit progress` log reports the same fields. The audit resumes its cursor on restart from the `.archive-audit` database beside the execution journal.

New coverage goes first and still requires two verified replica copies. A normal background audit pass has a 500 ms budget. If it cannot verify two copies at a height, the next pass retries that height alone with up to 2 seconds. A deadline warning means the check ran out of time. New coverage can continue through its own checks. Investigate an unchecked height that stays fixed, a growing verification age, or recurring audit warnings. [Archive recovery runbook](monitoring/runbooks.md#unicityshardexecutioncatchup)

If status reports that the audit sidecar is ahead of the restored execution journal, stop the shard node and remove the `.archive-audit` sidecar for that journal to begin a fresh audit at its verified coverage base. The sidecar holds audit progress only.

### Native bridge

**Selecting the bridge.** Use the [package’s pinned wallet](../../deploy/testnet/bridge/pins.json)
and obtain the UTB genesis EntryID and `nb2-release.json` SHA-256 from the
operator’s authenticated announcement. Keep both pins. The release digest
covers gas and return limits. The wallet verifies the bridge addresses through
a certified execution header for EVM partition 8, shard `0x80`. It reconstructs
the four storage slots at `0xff000000000000000000000000000000000000e1` from
the count and the three roles (native vault, recovery and ERC20 factory).
The account proof must match that storage root. The certified vault code must
also contain the configuration’s SHA-256.

**Operating a generation.** Leave the receipt rule enabled at genesis for
a [bridge release](../../deploy/testnet/bridge/README.md). If the table is
absent or the addresses differ, stop publication. Keep the existing generation’s
wallet files and journals for returns. Keep `nb2-release.json` beside each
issuer profile. Preserve the wallet’s `bridge-evidence-*.json` files for offline
reopen. The wallet can rebuild damaged evidence online. Older wallets missing
a release pin or the issuer’s native file can still finish existing returns.
Broadcast and confirmation need connectivity.

**Bridge receipt limit.** Regen12 enforces `bridge-receipt-limit-v2` from genesis. A receipt with a protected event must fit within 4,083 bytes, including extra logs. The rule covers native emitters and ERC20 vault and recovery emitters registered by the factory on activation. [Genesis configuration](https://github.com/ristik/bft-core/pull/1459) · [Execution enforcement](https://github.com/ristik/ureth/pull/129)

**Known limitation on unrestricted host chains.** A deposit with a receipt above the verifier's proof limits cannot be recovered offline. For an oversized shared segment seal, the continuation wallet can reconstruct the history from archived segment IDs and authenticate it against a certified vault head. A separate remedy for unrestricted host chains remains open. [#1355](https://github.com/ristik/bft-core/issues/1355)

### Upgrade to a hotfix release

Use the Foundation's authenticated announcement for your generation. It gives the affected component, hotfix URL, manifest SHA-256 and rollout window. Stage the binary under a distinct filename so the supervisor can still select the previous release. This example stages a root-only `ubft` hotfix.

```bash
read -rp 'Hotfix release URL: ' HOTFIX_URL
read -rp 'Hotfix SHA256SUMS digest: ' HOTFIX_MANIFEST_SHA
HOTFIX_BINARY="$UBFT_HOME/release/ubft-hotfix-$HOTFIX_MANIFEST_SHA"
stage_hotfix() (
  set -eo pipefail
  [[ "$HOTFIX_MANIFEST_SHA" =~ ^[0-9a-f]{64}$ ]]
  work=$(mktemp -d "$UBFT_HOME/release/.hotfix.XXXXXXXX")
  trap 'rm -r -- "$work"' EXIT
  curl -fsS "${HOTFIX_URL%/}/SHA256SUMS" -o "$work/SHA256SUMS"
  printf '%s  %s\n' "$HOTFIX_MANIFEST_SHA" "$work/SHA256SUMS" | sha256sum -c -
  curl -fsS "${HOTFIX_URL%/}/ubft" -o "$work/ubft"
  (cd "$work" && sha256sum -c SHA256SUMS)
  install -m 755 "$work/ubft" "$HOTFIX_BINARY"
  "$HOTFIX_BINARY" root-node run --help >/dev/null
)
stage_hotfix
```

After staging succeeds, use the service supervisor to stop the affected root and start it with `"$HOTFIX_BINARY" root-node run`, the existing `ROOT_ARGS` and the same home. Keep the shard, execution client and signing authority running, and keep the proof profile for this generation. Check that the root has caught up and is voting if it remains a committee member. If startup fails, contact the Foundation. Use a verified rollback release only if it enforces the current signing state, including any durable proposal fence and reservations. Keep the same root database and trust history. If a compatible executable is unavailable, keep the root signer stopped. [First adoption of durable root proposal signing](foundation-handbook.md#first-adoption-of-durable-root-proposal-signing)

An operator already excluded can complete the PoS exit using the public RPC and wallet after the incumbent roots produce the retirement record.

## Replacing validators during a long epoch

Start with the latest verified committee and certified root and EVM progress.
Check that the remaining healthy root weight meets the installed root quorum
and that the EVM shard can still certify blocks. Four equal-weight roots need
three. For unequal weights, use the installed weights and thresholds. Staging
a join, exit or key change leaves the incumbent assignment in force until a
certified handoff. Follow the [root progress runbook](monitoring/runbooks.md#unicityrootstalled)
if a local view cannot establish whether the chain is still advancing.

### While the chain still certifies

- **Join or planned exit.** Apply and fund the [join](#4-apply-stake-and-join)
  before the next certified election cutoff. A retiring operator requests
  [exit](#6-exit-and-retire) and keeps serving until the verified successor
  excludes the identity and the handoff is acknowledged. Check successor
  root certification, shard acknowledgement and the custody gates before
  claiming. A result already reserved keeps the members and bindings it froze.
- **Key change or loss.** On the PoS adapter, `ubft validator rotate` stages
  a live authority's replacement EVM binding and matching delegation. For a
  planned EVM key change, keep the incumbent authority available while staging
  the offer. Use a fresh shard home, transport key and authority. Pass the new
  authority's operator socket, credential and node info with
  `--new-evm-authority-socket`, `--new-evm-authority-credential` and
  `--new-evm-node-info`. Supply `--new-evm-transport-keys` for standing
  consent and `--pin-pos-policy` for the fresh authority. Keep the root key
  and signing store. Fence the old signer before switching shard homes.
  Start the new shard as a follower and let it catch up. After activation
  verify the new key in the installed shard configuration, [enroll the
  authority](#enroll-the-authority) and verify a new signed certificate.
  If the authority has died, use [Authority loss](#authority-loss) and its
  `validator recover` path on a supported deployment with an intact root
  key and operator wallet. Fence the old instance, retain its volume and
  marker, and use the fresh authority and shard home specified there. New keys
  become eligible to sign once the verified assignment installs and the new
  authority is enrolled. Replacing a shard client session fences that client
  credential only. Treat suspected key compromise as an incident and isolate
  the affected signer. A copied key remains a risk until certified exclusion
  or rotation. For root-key loss or compromise, the PoS adapter offers exit and
  fresh admission when the operator wallet is available. Preserve the root's
  safety store and keep any old copy fenced. [Root and shard fencing](h6/authority-loss.md)
- **Dead or unreachable operator.** With no operator wallet, the owner commands
  above are unavailable. Escalate with the installed assignment, the latest
  certified rounds, and the election and registry status. A regular election
  can replace a seat only through an eligible result within the configured
  continuity limits. On the next network missed turns and signatures can
  cost a seat without slashing. If the proposed members cannot meet
  both readiness thresholds, the incumbent committee remains in force.

See [Removal and return](#removal-and-return) for the next network.

For a healthy PoS election module, `thresholds()` reports both the certified
progress and UC-time floors. Governance policy proposals leave that cadence
fixed. The PoA governance flow can schedule `ForceRemove` for an unavailable
member through `ubft governance propose force-remove` and the multisig's
approval and execution steps. After both governance delays, scheduled work
can make a PoA election due once the minimum certified progress gap has
passed. The proposed committee still has to pass continuity checks. Verify
the removal in the certified successor assignment and the registry's applied
boundary. The registry also has a repair path when its election module is
faulted or stalled. It needs scheduled work and an eligible boundary, and it
carries forward existing bindings. In the current PoS adapter, that native
boundary breaks custody continuity. Escalate rather than using `ForceRemove`
as routine early PoS replacement.

### If the installed quorum stops certifying

Preserve the latest verified root history, handoff proof if available, shard
UC/TR, execution head and signing records. Coordinate with the Foundation
and the incumbent operators to restore a healthy quorum on the current
assignment and current signing state. Run at most one instance per root key.
If the complete authorized activation proof and state were already available,
the successor can install them through the ordinary verification path.

Before a certified handoff is available, governance transactions, a local
configuration edit and the exact recovery committee `K` cannot supply the
missing root quorum. `K` is a certified supersession of an unacknowledged
assignment. It still needs a quorum of the committee then in force.
[Approved restore pins](bootstrap-trust-pin.md) authenticate existing
certified history. If the active quorum cannot be restored, a decision to
restart under a different trust base requires an explicit external recovery
decision and independently authenticated trust distribution. Preserve the
last certified state and keep uncertain signing instances fenced while that
decision is pending.

### Automatic recovery to the previous committee

On a VR chain, a committed successor committee `J` can fail to acknowledge
its handoff `H`. The root nodes then recover to the previous committee `K`
without an operator, once a progress deadline has passed.

- **What happens.** The recovery is due when the canonical root progress has
  advanced `--vr-recovery-after` units beyond the pending primary's `H`. Each
  root checks this on its own committed state. Each due root derives the exact
  recovery and holds it, and the next leader proposes its Prepare. Every incumbent root then endorses the
  committed Prepare once the recovery is due on its own snapshot, and it
  re-shares a held endorsement every 10 s while the Prepare is active. Freeze
  and `H` proceed as before.
- **The flag.** `ubft root-node run --vr-recovery-after N` sets `N`, counted in
  canonical root progress units (about one per root round). The built-in
  default is 1200, a trial value for 10 s EVM blocks: about 10 minutes at
  about 2 rounds/s. The testnet packages pass 240, a trial value for 1 s EVM
  blocks: about 2 minutes (`generate.py --vr-recovery-after`; the manual exact-K
  rehearsal generation uses `0`). Both are to be settled by measurement. `0` turns
  the automation off. The value is policy only: block validity, voting,
  replay and the protocol tuple never read it.
- **One value per generation.** Every root of a generation should use the same
  value. Different values are safe, but a root with a shorter deadline can
  start a Prepare that the others will not yet endorse, which causes repeated
  Prepare lapses. A quorum of roots with the automation off defeats unattended
  recovery.
- **Early override.** Before the deadline, an operator can start the recovery
  with `ubft root handoff propose --vr-recovery`.
- **Retention.** All `K` members, removed and retained alike, keep their root
  and EVM keys, the supported software and state, and the terminal proofs and
  archive material until the session completes with authentication (an Ack, or
  a RecoveryAck with its Boundary). The due time is not a retirement time: it
  starts an attempt and is no safe point to retire.
- **What it does not cover.** The automation needs `J`'s root consensus to be
  viable, and `K` has to install, certify and be delivered. If `J`'s root
  consensus stops, or `K` is permanently unavailable, a new generation is
  needed.
- **Events.** Roots log `vr.recovery.due` and `vr.recovery.endorsed`, listed
  in the [event catalogue](monitoring/events.md).

## 6. Exit and retire

At some committee sizes, your departure may need a replacement. A smaller committee can tolerate fewer failures. Check `stake status` in `ubft validator status` or `stake.reason` in JSON. If the last election found no feasible change, it says `exit pending` and explains that another validator may have to take your place. Keep serving and earning rewards until the handoff excludes you. See [Leaving](#leaving).

```bash
ubft validator exit --dry-run
ubft validator exit
ubft validator status --custody "$CUSTODY" --json --exit-code
```

On PoS, `validator exit` calls `StakeCustody.requestRetirement`. The next elections try to take the validator out. Your stake stays locked while you wait. A result already reserved can also delay the exit. Keep serving until the committee has excluded your identity through an acknowledged handoff. Wait for closure, the HolderRetirement record and custody's maturity gates. With the default withdrawal address, the operator account can then mature and claim. A different withdrawal address must claim its own credit through custody.

Before stopping the nodes, verify that the next committee no longer needs them.

```bash
ubft validator exit --check-stop --root-rpc http://127.0.0.1:25852 --execution http://127.0.0.1:8545 \
  --trust-base "$UBFT_HOME/release/trust-base.json"
```

The endpoints and the trust base file are your own validator's. You can set them as `rootRpc`, `executionRpc` and `trustBase` in `validator.json`. `validator exit` without `--check-stop` sends a transaction. On a network with signed trust-base history (UTB), pass the original epoch-1 `trust-base.json` as `--trust-base`. The command derives the UTB genesis from that local file, fetches the signed successors from the local root RPC, and checks each entry against the previous committee. The verified entries supply the committees used to confirm departure and verify the execution certificate. The join record is read from the public RPC in `validator.json` to confirm that the node IDs match the registered identity. Use `--id` to override the configured identity.

The check sends nothing and answers one of two things:

```
not safe to stop yet: the certified shard configuration of epoch 41 still lists this validator's shard node 12D3Koo…, so it owes its votes
the nodes of root 12D3Koo… can be stopped: the installed trust base chain drops it after root epoch 41, root round 3 of epoch 42 is certified, and the shard certified round 7 under the configuration of epoch 41 (hash 9ec8…) no longer lists shard node 12D3Koo…, which this validator's own join record (VR identity 12) names as its EVM node; no duty of this validator is open.
```

It says "safe" only when all three hold, and every fact is one this node derived or verified itself — never a field another endpoint merely claims:

1. **It left the installed committees.** The root's own leave check names an epoch, and the trust base chain this validator installed has to confirm it from both sides: the root is in the committee of the epoch before and not in that epoch's. A stale, mistyped or substituted answer therefore cannot shorten the wait, and an answer about another root node than this validator's own key is refused (`read`). The shard committee comes from the certified shard configuration of the epoch the newest certificate is of; the certificate commits that configuration's hash, so a configuration the root served cannot be another one. When that configuration does not list this validator's shard node id, the check asks this validator's own join record — its registration in VR, which `validator apply` wrote and which names the root and EVM node ids bound to its identity (the config's `id`, or `--id`) — so an id that is a typo, another node's, or a key file the validator did not join with is refused (`shard-node`) instead of read as "not a member". The record can bind two EVM ids — the installed one and one staged for the next boundary — and the certified configuration is checked for both: a validator whose key file already runs the staged key while the configuration still lists the installed id has not left, so the answer is `shard-committee`, not "safe". Configurations of earlier epochs are never asked: the root serves them without a certificate, so they are not evidence. The answer says which binding the decision used (in the `--json` output, `successorShardAck.joinIdentity` and `joinBinding`).
2. **The successor epoch made progress.** A UnicityCertificate of the epoch that dropped this root or a later one, verified with the chain derived from your installed trust base (the successor committee's first root QC), and a certified shard round under the successor configuration (the shard's acknowledgement of the new committee).
3. **No duty of this validator is open.** Its shard votes are owed while the certified configuration still lists its shard node. Its handoff endorsement is owed only for a Prepare that has not become an epoch ([ADR-0006](../adr/0006-epoch-handoff-state-machine.md)), and a post-handoff final signing falls to the committee that certified the round in item 2.

Both node ids in the answer are read from your own key files (`rootKeys`, and `evmKeys` or the signing authority's node info), which is what the installed committees list: `--shard-node` only confirms the configured EVM key's node, and a different id is refused rather than answered. An unreadable root key is reported with the `read` reason and the read error, not as a leave check about another node.

Repeat it later, or let it repeat itself for a bounded time: `--wait 30m` keeps asking every ten seconds and ends with the answer or a timeout (`--wait 0`, and no `--wait`, ask once), and the whole wait, including a check that is still in flight, ends at the deadline. On a testnet with 20-minute epochs one wait spans one or two epochs. When the endpoints, the trust base file and `--stop-check` are given, the same answer is a line in the status report:

```bash
ubft validator status --stop-check --trust-base "$UBFT_HOME/release/trust-base.json"
```

A status that says `not safe to stop yet` names the reason code (`root-committee`, `shard-committee`, `successor-root-qc`, `successor-shard-ack`, `shard-node`, or `read` when a read failed or answered something untrusted). While any of them is reported, keep the nodes running. Stopping a process without this check is still possible, and still your decision.

This answer is about the committee and its duties only. Stake custody is separate: the retirement, maturity and claim steps above stand under the custody time floor.

Custody also refuses `mature` with `TermAnchorPending` while a closed term of your lots has no report anchors ([D5 §2.1](../design/d5-accountability-retirement-inbox.md#21-post-term-seal-offence-1297)). Anyone can capture them with `custody.anchorTerm(assignmentID, hRecordID, terminalRoot)`, using the words of the term's Closure record. There is no keeper. `validator claim` first sends one `anchorTerm` for each such term, then matures and claims. If the dry run shows `SuccessorNotInstalled`, the successor epoch is not installed yet: run the claim again later. The floors then count from the anchor.

```bash
ubft validator claim --dry-run && ubft validator claim
```

The pinned pre-VT-07 CLI can print `the operator account has no credit to claim` and exit 1 after both transactions were included. It checks the now-empty credit again after the claim. Use the public receipts to confirm the outcome when your operator account is both the configured payee and the withdrawal address. Both receipts must have status `0x1` and name the release custody contract. The claim receipt must contain exactly one custody `CreditClaimed` event with the configured payee as both creditor and recipient and a nonzero amount. Compare its hexadecimal amount in base units with the intended withdrawal before treating the exit as complete.

```bash
read -rp 'Maturity transaction hash: ' MATURE_TX
read -rp 'Claim transaction hash: ' CLAIM_TX
check_exit_receipts() (
  set -o pipefail
  [[ "$MATURE_TX" =~ ^0x[0-9a-fA-F]{64}$ && "$CLAIM_TX" =~ ^0x[0-9a-fA-F]{64}$ ]] || return 1
  [[ "${MATURE_TX,,}" != "${CLAIM_TX,,}" ]] || return 1
  PAYEE=$(jq -er '.payee | select(test("^0x[0-9a-fA-F]{40}$"))' validator.json) || return 1
  for TX in "$MATURE_TX" "$CLAIM_TX"; do
    curl -fsS --max-time 10 -H 'Content-Type: application/json' \
      --data "$(jq -cn --arg tx "$TX" '{jsonrpc:"2.0",id:1,method:"eth_getTransactionReceipt",params:[$tx]}')" \
      "$RPC_URL" | jq -e --arg custody "$CUSTODY" --arg payee "$PAYEE" --arg tx "$TX" --arg claim "$CLAIM_TX" '
        ("0x" + ("0" * 24) + ($payee | ascii_downcase | ltrimstr("0x"))) as $payeeTopic |
        .result | select(.status == "0x1" and (.to | ascii_downcase) == ($custody | ascii_downcase)
          and (.transactionHash | ascii_downcase) == ($tx | ascii_downcase)) |
        [.logs[] | select((.address | ascii_downcase) == ($custody | ascii_downcase)
          and .topics[0] == "0xc4b5041307ee38be8c4f25df5d980a372ac8a9a73ea8f459891000a5386f5322")] as $events |
        if $tx == $claim then
          select(($events | length) == 1 and ($events[0].topics | length) == 3
            and ($events[0].topics[1] | ascii_downcase) == $payeeTopic
            and ($events[0].topics[2] | ascii_downcase) == $payeeTopic
            and ($events[0].data | test("^0x[0-9a-fA-F]{64}$") and test("[1-9a-fA-F]"))) |
          {transactionHash, blockNumber, status, from, to, creditClaimed: [
            $events[0] | {creditor: .topics[1], recipient: .topics[2], amountWord: .data}
          ]}
        else
          {transactionHash, blockNumber, status, from, to}
        end
      ' || return 1
  done
)
check_exit_receipts
```

On PoA, exit withdraws an unadmitted application or requests the exit of an active member. The Foundation confirms an active member's exit. Keep serving until the acknowledged boundary and `Exited` status. For Admitted, Joining or Parked PoA states, ask the Foundation for the appropriate removal. A parked PoS identity exits as usual: parking does not block `validator exit`, retirement or claims.

### Check PoS retirement and maturity

The exit receipt confirms that custody recorded the request. The public `member` field stays true until the exclusion is acknowledged. The `--custody` flag adds the record cursor. To check retirement and election timing on this P85 release, read the public contract views below. They send no transactions.

```bash
pos_view() {
  local contract=$1 data=$2
  curl -fsS --max-time 10 -H 'Content-Type: application/json' \
    --data "$(jq -cn --arg to "$contract" --arg data "$data" \
      '{jsonrpc:"2.0",id:1,method:"eth_call",params:[{to:$to,data:$data},"latest"]}')" \
    "$RPC_URL" | jq -er '.result | select(type=="string" and startswith("0x")) | ltrimstr("0x")'
}
ID=$(jq -er '.id' validator.json)
ID_WORD=$(printf '%064x' "$ID")
# positions(uint64) returns nine fixed words, including generation and retirementRequested.
POSITION=$(pos_view "$CUSTODY" "0x60f3ce04$ID_WORD")
if [[ ${#POSITION} -eq 576 ]]; then
  GENERATION_WORD=${POSITION:256:64}
  printf 'retirement requested: %d\n' "0x${POSITION:512:64}"
  # liveExposures(uint64,uint64) counts remaining open liability exposures.
  EXPOSURES=$(pos_view "$CUSTODY" "0xf0011d97$ID_WORD$GENERATION_WORD")
  if [[ ${#EXPOSURES} -eq 64 ]]; then
    printf 'live liability exposures: %d\n' "0x$EXPOSURES"
  fi
  # retirements(uint64,uint64) returns imported, retirement progress and UC time.
  RETIREMENT=$(pos_view "$CUSTODY" "0xa09fe98c$ID_WORD$GENERATION_WORD")
  if [[ ${#RETIREMENT} -eq 192 ]]; then
    printf 'holder retirement imported: %d\n' "0x${RETIREMENT:0:64}"
  fi
fi
# thresholds() returns the next election's certified progress and time floors.
THRESHOLDS=$(pos_view "$ELECTION" 0xcda43b3a)
if [[ ${#THRESHOLDS} -eq 128 ]]; then
  printf 'election progress floor: %d, UC time floor: %d\n' \
    "0x${THRESHOLDS:0:64}" "0x${THRESHOLDS:64:64}"
fi
ubft validator status --custody "$CUSTODY" --sample 0
```

`retirement requested: 1` with `member: true` means the validator is still serving while exclusion is pending. The next election requires both floors. If no result is open after both floors, check for the next successful attempt.

1. **Exclusion.** After the acknowledged handoff, `validator status --json` shows `member: false` and your identity is absent from `committee`.
2. **Closure.** Wait for `live liability exposures: 0` for the retiring generation. Keep checking as custody applies the root records.
3. **HolderRetirement.** Wait for `holder retirement imported: 1`. This confirms custody processed the retirement record for that generation.
4. **Maturity.** Run `ubft validator claim --dry-run` to simulate the remaining record, time, progress and evidence gates. The preview describes the next transaction. Successful maturation creates the withdrawal credit.

The election floors above describe exclusion timing. HolderRetirement is ordered by an eligible root after closure, after the holder and SealRegistry catch up, and outside a handoff. A subsequent election gives no guarantee that the record has been ordered.

The production stake-locking period remains open pending final tokenomics. On regen12, compare the terms captured in the retiring generation’s lots with the certified clock below. The 20-minute election cadence does not determine the withdrawal time. Progress, reporting and settlement deadlines and outstanding evidence can all extend the wait.

If custody still reports `0` after closure, compare the incumbent root target, SealRegistry count and the VR and custody cursors from the same point. A node still catching up can report an older root target. If the four counts have converged across several eligible EVM blocks, report the request transaction, identity, generation, acknowledged root epoch, zero-exposure reading and cursor values to the network maintainers. They can check for `exit.retirement.requested` and `exit.retirement.proof_ready` on incumbents and kind 8 in the SealRegistry. The original VT-13 rehearsal roots require the retirement hotfix. Preserve the confirmed request during recovery. After import, continue at the maturity dry-run. [Retirement issue](https://github.com/ristik/bft-core/issues/1242) · [Record catch-up runbook](vr-record-catch-up.md#what-to-monitor) · [Retirement events](monitoring/events.md)

If the maturity dry-run gives a generic revert, read the captured terms for each lot listed in the preview. Use the retirement view and `pos_view` from above. The progress floor is strict and the certified-time floor is inclusive. Compare both with the `clock` line in `validator status`. Custody also requires zero lot references, zero pending evidence holds and a complete root-record prefix with no pending assignment.

```bash
read -rp 'Lot ID from the maturity preview: ' MATURITY_LOT
if [[ "$MATURITY_LOT" =~ ^[0-9]+$ && ${#RETIREMENT} -eq 192 && ${RETIREMENT:63:1} == 1 ]]; then
  LOT_WORD=$(printf '%064x' "$((10#$MATURITY_LOT))")
  # lots(uint256) returns 13 fixed words, including the captured holds.
  LOT=$(pos_view "$CUSTODY" "0xf1648e84$LOT_WORD")
  if [[ ${#LOT} -eq 832 ]]; then
    ROUND_FLOOR=$((0x${RETIREMENT:64:64} + 0x${LOT:512:64}))
    TIME_FLOOR=$((0x${RETIREMENT:128:64} + 0x${LOT:576:64}))
    for FLOOR in "0x${LOT:640:64}" "0x${LOT:704:64}"; do
      if (( FLOOR > ROUND_FLOOR )); then ROUND_FLOOR=$((FLOOR)); fi
    done
    if (( 0x${LOT:768:64} > TIME_FLOOR )); then TIME_FLOOR=$((0x${LOT:768:64})); fi
    printf 'progress must be greater than %d; UC time must be at least %d; lot references: %d\n' \
      "$ROUND_FLOOR" "$TIME_FLOOR" "0x${LOT:448:64}"
  fi
fi
ubft validator status --custody "$CUSTODY" --sample 0 | grep '^clock'
```

## Seats, stake and service on the next network

Use the [next network release](testnet/NEXT-NETWORK.md) for the election intervals and contract addresses.

### Seats and elections

The committee has 4 to 16 seats.

**When elections happen**

1. Both a number of root rounds and an amount of certified time must have passed.
2. Each is counted from the later of the last committee change that took effect and the last election evaluation.
3. A handoff that is still open, or registry records still waiting to be applied, can delay it.

**Who gets a seat:**

1. Eligible applicants are ordered by their whole remaining stake, largest first. Equal stakes are ordered by how long the application, with its consent, has been complete, and then by the lower identity number.
2. They are tried in that order. A change that the rules do not permit is skipped, so a free seat can stay empty.
3. Changing your stake, keys or consent, or losing eligibility, puts you at the back.
4. When all 16 seats are taken and no member is unreliable or leaving, an applicant with strictly more stake can replace the reliable member with the smallest stake (the highest identity number if several are equal). The replaced validator stays an applicant.

**Limits:**

- In a regular election at most a quarter of the seats can leave, and at most a quarter can arrive. The quarter is of the smaller of the old and new committee, rounded down: one seat for committees of 4 to 7. A change that moves too much voting weight at once is also refused.
- A newcomer has no service record. If it would bring more unproven voting weight than the committee can tolerate, it is not admitted.
- If a new committee expires because not enough of it got ready, all newcomers in it are skipped at the next election evaluation. One validator that is not ready does not cause this if the others are enough.
- There are 20 places for seated members and complete applications together. When they are full, a new application with strictly more stake takes the place of the smallest unseated one (the latest first if equal). Otherwise it is refused. Seated members, and applications that are part of an election result still in progress, keep their places. Losing a place does not move your funds or change your exit duties. When you complete an application again, your waiting time starts anew.

### Stake and votes

- Bond at least 100 UCT. The container uses 100 UCT unless you add `--bond` with an amount in whole UCT divisible by 10. For a manual installation supply the amount in base units. Use the same amount on every retry.
- The full stake stays locked and determines your place in the application queue. Each 10 UCT gives up to one vote. Stake above 200 UCT adds no votes.
- The root and EVM committees use the same weights. Each validator can hold at most one quarter of the total votes. With four seats the weights are equal. A new validator or one changing keys can start with fewer votes and earn more after serving.
- You can add stake with [top-up](#4-apply-stake-and-join). It locks immediately. Check the installed weight after the next election. A pending result keeps its original weights.

### How service is measured

The network uses only certified data. Nothing needs to be renewed or submitted. These are the test network's numbers.

**Votes**

1. A full window of 8 certificates per seat is needed (32 with four seats).
2. Each validator that collected at least 4 of them has its own inclusion rate for you.
3. The network uses the lower and upper estimates from the collectors. A lower estimate of at least 7/8 qualifies for good service. An upper estimate of at most 1/2 counts as poor service. Late votes count as missing.

**Leader turns** (root leader, and proposing EVM blocks; counted separately, up to the last 8 scored turns of each):

- Reliable: at least 4 turns and at least 7/8 successful.
- Unreliable: at least 4 **missed** turns and at most half successful. For example, 2 successes in 4 turns is neither.
- An empty EVM block counts as success.
- A missed root turn counts against you only if the validators who saw the misses together exceed the voting weight that may be faulty. When several turns in a row are skipped, only the last one is scored as missed, and none after a gap longer than four times the committee size plus four.

Reliable service needs all three to be reliable. One unreliable duty is enough for poor service.

### Removal and return

At an election the first case that applies decides what can happen:

1. **Hold.** The committee stays in place if reliable validators hold half the votes or less. An election can proceed if the certified evidence shows that one small group of observers accounts for the missed root turns and the validators counted on that basis hold more than half the votes.
2. **Repair.** A validator is silent if it has poor service, none of its votes were included in a full window, it had no successful leader turn and at least 4 EVM turns. If the silent validators have used up so much of the fault margin that what is left is smaller than the smallest member's vote weight, only silent validators can be removed, with at most one replacement each. The committee does not grow, and it can stay unchanged if no permitted change exists.
3. **Regular.** Removals that are mandatory or already scheduled come first. Then silent validators, largest vote weight first. Then at most one other validator with poor service. A removal that the limits do not permit waits.

**What removal means:**

- Your stake is not slashed. Your bond and earned rewards stay subject to the usual custody and waiting rules.
- Your application and standing consent are cancelled when the removal takes effect.
- You wait two election intervals after your first removal for poor service, four after the second and eight after each later one. The count never resets. The wait starts when the removal takes effect and must pass both in root rounds and in certified time.
- Then you need a new application. Nothing restores it automatically.
- A failed proposal or replacement by a larger stake starts no waiting period.

**Returning with the same identity:** you keep your identity, keys and stake. Keep the authority running the whole time, because your EVM key exists only there.

A validator excluded for proven double signing cannot return. To [leave](#leaving), run `docker exec unicity-node ubft-validator exit --yes`, and after the waiting period `docker exec unicity-node ubft-validator exit --claim --yes` (manual installation: `ubft validator exit`, then `ubft validator claim`).

1. Find and fix the cause of the poor service. Start the node again and let it catch up.
2. Check the status. `nextStep` shows the root progress and the certified time from which you can return. Both must have passed.

   ```bash
   docker exec unicity-node ubft-validator status
   ```

3. Apply again.

   ```bash
   docker exec unicity-node ubft-validator join --yes
   ```

   With a manual installation, run `ubft validator apply` with the same options as when you joined. If it refuses because your shard node only follows, add `--follower-until-elected`, and restart the node as a validator once you are elected.

   If you run it too early, it sends nothing and shows the same two values.
4. The command offers your unchanged keys again and renews your application. You pay only gas, with no new bond. If it is interrupted, run it again.
5. You are now an applicant like any other. In the container, the node starts signing again by itself when you are elected. `join` waits until your validator can vote again. You can stop it and run it again.

The command can stop and ask for `--resume-paused`. It does so if you or a duty key paused the validator, or if it cannot read the full history of your consent. The second case is likely for a genesis validator at its first return. Add the option only if nobody paused the validator on purpose, or if you now want to end that pause:

```bash
docker exec unicity-node ubft-validator join --yes --resume-paused
```

If the authority is lost, follow [Authority loss](#authority-loss). A checkpoint volume refuses `recover`. Keep the signing store intact and contact the operator. On a supported replay installation, wait for the exclusion period to end before recovery.

### Leaving

At some committee sizes a replacement must take your place before you can leave. Check `stake status` for `exit pending` and the reason. Keep serving and earning rewards until exclusion takes effect.

For the commands, see [Retire and stop](#retire-and-stop) and [section 6](#6-exit-and-retire).

- Asking to exit does not remove a seated validator. Its duties, consent and locked stake stay until an election accepts the departure.
- A regular election handles exits after removals for poor service, in the order requested. It can be delayed by Hold, by a repair election or by the limits, for example when there is no applicant to take your place. Even a larger committee may need a replacement.
- A pending exit does not protect you from removal for poor service.
- If you are not seated, asking to exit cancels your application at once.
- Keep your nodes running and serving until `exit --check-stop` succeeds, and complete the usual retirement and claim steps.

### Status on the next network

```bash
ubft validator status --custody "$CUSTODY" --quality-profile 1
```

The container's `ubft-validator status` includes the same data under `quality`, and adds `generation`, `rootProgress`, `rootCommitted`, `shardProgress` and `qualityPair`. In addition to the regen12 fields, the text output shows:

| Line | Meaning |
| --- | --- |
| `quality profile 1, ... caught up, acknowledged` | Whether the registry is up to date and the installed committee is acknowledged. |
| `seat N generation G: votes, raw, principal` | N is the member's identity number. `votes` is its installed vote weight. `raw` is its weight before any scaling. `principal` is its full locked stake in base units. |
| `regular ... due progress, UC time` | The election interval and the earliest next election. |
| `offer N generation G: eligible, removals, eligible progress, UC time, defer next, exit pending` | Your application: how often you were removed, when a waiting period ends, whether you are skipped once, and whether an exit is pending. `eligible true` alone is not enough: both waiting times must have passed, with no skip or pending exit, and the election must permit the change. A missing line does not mean zero removals. |
| `last assessment N (current or historical): mode, outcome, reason` | The latest election evaluation; `current` means it concerns the committee and epochs installed now. Mode is `Hold`, `Routine` or `EmergencyRepair`. Outcome 2 means a new committee was reserved, not that it has taken over. Outcome 3 means the present committee stays. Reason: 0 reserved, 1 held, 2 no change needed, 3 no permitted change, 4 the reservation failed. |
| `root epoch, shard epoch, assignment, origin, observation round, assessment age, seats, samples, collector weight` | The line below it: what was evaluated, the origin of the data and the round it was observed in, and how long ago the evaluation ran (not the age of the data). |

In JSON these are `quality.seats`, `quality.identityOffer` and `quality.lastAssessment`. In the container, the top-level `seat` is your position in the committee, counted from 1, and the top-level `generation` describes the release. Your custody generation is `quality.identityOffer.generation`. Status does not show your own service counts. Watch your node's metrics, logs and `lastSignedUC`. The earlier `parked` line is gone.

## Missed admission

If an earlier election was reserved before your bond, keep the pending authority and [refresh its scope from the missed activation](#4-apply-stake-and-join). An authority started with the older fixed-scope mode needs a fresh lifetime. If it has sent no registration, start a fresh authority and give its node info a fresh filename before selecting it with `validator init --force`. Keep the wallet, root key, shard peer identity and payee.

If registration committed and the authority is running, use `validator rotate` for a new EVM binding. On regen12 the owner stages a new standing offer and admits the matching delegation. A new authority needs a matching deployment pin, transport key and PoS policy. The CLI refuses a root-key change or replacement of a staged binding fixed by an open result. Resume an interrupted rotation with the same inputs. If the authority is lost, preserve its volume and marker and follow [Authority loss](#authority-loss).

## Troubleshooting

- Seed verification or replay fails. Check the independent genesis pin, shard config, checkpoint epoch and archive reachability. See [Sync from a seed](sync-seed.md) and [restore trust pins](bootstrap-trust-pin.md).
- Local head stalls or the four record counts diverge. Start with [catch-up](vr-record-catch-up.md) and the [monitoring runbooks](monitoring/runbooks.md#unicityshardexecutioncatchup).
- An output expires, a module faults or a handoff stalls. Record the result ID, root epoch, timings and status JSON. See the [output expiry runbook](monitoring/runbooks.md#unicityoutputexpired), [module runbook](monitoring/runbooks.md#unicityvrmoduleunhealthy), and [handoff recovery](root-handoff-abort.md).
- A shard restart reports that `eth_getProof` exceeded the proof window. Check which [release proof profile](#choose-the-releases-execution-proof-profile) is active. Restart only ureth with the same datadir, peer key and the correct release flags. VT-07 also needs the requested historical state to exist on the private proof source. Wait for both listeners, then check restart admission's exact-parent witness request.
- The journal reports a certified candidate missing its resulting observation. Preserve the journal and logs and use the recovery release designated for the incident. Keep the signing authority, its enrolled key and its session state. While the shard stays unready, report root participation and shard certification separately. A PoS exit request uses the operator wallet and public RPC. Keep the root serving until the acknowledged exclusion.
- A joined validator's rounds as leader time out and its shard log shows `payload job rejected: next-block gas_limit mismatch`. Its ureth runs without `--builder.gaslimit`. Releases made from bft-core#1321 on ship it in `ureth-flags.txt`, from the same source as the genesis validators' flags. An older release has only `--unicity.max-gas`. On the host path, append `--builder.gaslimit "$(sed -n 's/.*--unicity.max-gas=\([0-9]*\).*/\1/p' release/ureth-flags.txt)"` to the `unicity-reth node` command and restart only ureth. For the container, see [Older releases without the builder gas limit](#older-releases-without-the-builder-gas-limit).
- A claim preview says `REFUSED`. The decoded custody error names the gate. `TimeGateNotMet`, `RoundGateNotMet` and `EvidenceGateNotMet` mean maturity is not reached yet. `RecordsPending` means custody has root records to apply or an election is pending: try again a block later. `TermAnchorPending` means `validator claim` should anchor the term first.
- The signing authority is unavailable or faulted. Stop the signing client and follow the [authority runbook](monitoring/runbooks.md#unicityauthorityfaulted). Preserve all signing and node state. Never duplicate an active signing identity.

### Refused activation package

A node stops at the start with `the stored activation package is refused` when its install journal holds a package for a new epoch that it can't accept. The error names the journal file. First rule out a wrong setting or a disk fault on this host. Keep the data directory in every case; don't delete or edit the journal.

- **Root:** never start the old root key on an empty, restored or copied data directory. The root's own database is the only record of what that key has signed. Join with a fresh data directory and a new root key. The new key may vote only after a certified membership change has admitted it. See [authority loss](h6/authority-loss.md), section 2.
- **Shard node whose signing authority is still running:** leave the authority running and use `shard-node restore` with a fresh data directory, as in [section 3](#3-verify-the-seed-and-start-as-a-follower).
- **Shard node with a local key, or whose authority is lost:** `shard-node restore` refuses it. Follow the key replacement in [authority loss](h6/authority-loss.md), section 1, and for a lost authority container [Authority loss](#authority-loss) above.

### Signing conflict

A root can confirm that its own retained signing state and a certificate a peer served disagree: the certificate names this root's key at a round above the highest round its store says it signed, or the same `(epoch, round)` carries a different statement than the one it retained. That is the mark of a role running on a home that lost later decisions, and the root treats it as final until an operator acts.

- The root records the conflict durably in `<root db>.signing-faults.jsonl`, beside its signing database (`rootchain.db.signing` by default, or the `--root-db` path with `.signing` appended), logs it with the evidence and stays up **signing nothing**: it does not vote, propose, retransmit, sign VR readiness or handoff statements, and does not install an activation, including one it already holds or a peer finally serves. A restart reads the record before it builds anything that can sign, whatever it was started with, and does not clear it. Every root keeps the record, not only a Q3 lane root.
- The signing database names the record it is bound to once it holds a conflict. A record that is deleted, emptied, replaced by another home's, or that has a line that does not parse is not a clearance: the root stays fenced and reports that the record cannot be used.
- Every signature of the consensus key passes the same gate: a vote, a timeout (a retransmitted one included), a proposal, a custody vote or readiness, a VR member's readiness and commitment, and the handoff and PoS operator statements. Besides a recorded conflict, the gate has two temporary holds that end by themselves: `retained-state` until the root has read its own retained signing state (a state it cannot read yet is retried; the start goes on, the signatures wait), and `resume` from the start of a root run with `--install-handoff-epoch` (before its VR workers, bootstrap and journal recovery), released at once when there is nothing to install and otherwise kept until one root peer has served the committed state of the epoch the root is then installed in and its authenticated certificates do not contradict the retained state. One answering peer is enough; a silent member holds nobody. Right at an epoch's first block, where no certificate of the epoch exists yet, the answer of another root of the epoch that was asked for it counts when its head reconstructs and verifies as the same anchor at the same block position. A start with nothing to install signs once its retained state is read and needs no peer. Nothing is installed, by the start, the in-process switch or the recovery of an unfinished install journal, before the retained state has been read.
- A record carries the conflict's own `id`, the consensus key it was found for (`key`, the public key in hex), the slot (`epoch` and `round` of the certificate itself, or the committed position for a retained state that contradicts itself), both complete statements (`ours` is what the root retained, `theirs` is what the certificate authenticates for this key, both hex and including any endorsed trust-base entry) and the highest round the root had recorded. Several conflicts can be active at once; each needs its own clear.
- A conflict fences the root from the moment it is confirmed, before it is written. A write that fails is retried until the conflict is in the record, and nothing, not a later answer that agrees, releases the root meanwhile; `GET /api/v1/signing-fault` lists such a conflict without an `id` until its write succeeds.
- `signer-custody export` (a custody journal, an ordinary root store, and a resumed export of either) refuses a home whose record holds an uncleared conflict, cannot be read or is not the one its signing database names: no package is issued, so no unresolved conflict moves with the key. A custody home also needs its own root store at the path it runs with (`--root-db` when it is not the default): the checkpoint-started store the custody home was bound to when its custody was imported or created (`signer-custody-store.json` in the home names it), held open until the package is written. A root started with `--signer-custody`, `signer-custody sign-enrollment` and `signer-custody gate --enable` check the same binding before they read the store's conflict record or open the journal (`gate --disable` is never refused for it). Another home's store of the same checkpoint is refused by both. Only an import or `init-first-use` into a home that has never held a key writes the binding: it is marked `admitting` until custody exists, then `bound`. An admission that failed before the key was taken can be run again; one interrupted after it, and a custody home that records no binding, are refused everywhere -- start, export and another admission alike: keep the key where it is and re-provision that home.
- `ubft root-node signing-fault --home <home>` prints the active conflicts (`--root-db <path>` when the root runs with a custom `--root-db`); `POST /api/v1/q3/status` reports the first as `signingFault` and the standing holds as `signingHolds`.
- From the moment the record is read until the full RPC server starts, the root serves the restricted status on its RPC address -- `GET /api/v1/signing-fault` (also answered on `GET /api/v1/roundInfo`, with status 503 there) returns `{"fenced": ..., "signingFaults": [...], "holds": {...}, "record": "<path>", "starting": true}` and changes nothing. That covers every hold of the start: an uncleared conflict, an installation that waits for a peer, and a comparison that waits. A start that cannot bind the address logs `the restricted status of the starting root cannot be served`.
- `ubft root-node signing-fault --home <home> --clear --id <conflict id> --reason "<why this state is the original one>"` is the only way to release a conflict; `--id` is required and names the conflict that was reviewed. The file keeps both records, and a running root sees the clear only once it is durable. Clear it only when the data directory is known to be the original one: a restored, cloned or hand-edited copy is not, and the reason is what the next incident review reads.
- Never restore an older copy of a root's home to get past this. The home is the only record of what that key has signed; re-provision from the operator's records as [Refused activation package](#refused-activation-package) says. If the record cannot be read at all, remove the *whole* home from service and re-provision it; do not delete the record to make the root start.

A root that is merely behind closes the gap by itself: it asks its peers for the activation, and an eligible incumbent resumes in the epoch it installed and lets the in-process switch install the successor.

### Recover from an archive gap above the catch-up limit

**Outage target.** At the mainnet planning cadence of 0.1 finalized EVM blocks per second, plan for a voting validator to rejoin from its existing data after up to 28 days offline (241,920 missed finalized blocks), with continuous verified archive coverage and the needed activation proofs. One catch-up plan can walk at most 262,144 blocks, about 30.34 days at that cadence. The difference is margin for new blocks finalized during recovery. Use the actual finalized height gap, especially on faster testnets. Keep enough overlapping verified snapshots and certified archive history to cover this window independently of the epoch boundary.

Beyond that target, check the actual gap and available verified history before restarting. If it exceeds the catch-up limit, use a verified restore.

The seed exporter's archive index is trusted local operator data. Hand edits can advertise unavailable history. Seed consumers authenticate the checkpoint, and archive peers need the stored record bytes to serve them. See [Sync from a seed](sync-seed.md).

For a voting validator, stop the old shard process and preserve its signing authority and durable signing state. Run `ubft shard-node restore` with full archive replay from genesis into fresh BFT and execution paths. Use a current UC/TR and trust BodyID from the approved pin process. Keep signing fenced until verified replay and the normal readiness checks have succeeded. If the archive or independent pin is unavailable, keep the shard fenced. If the authority is lost, follow the authority-loss procedure before resuming signing. [Full archive restore](../single-epoch-archive-restore.md) · [Approved restore pins](bootstrap-trust-pin.md) · [Authority loss](#authority-loss)

A follow-only node can use a recent verified snapshot when the deployed release supports it. A shard started from a certified checkpoint follows until the validator readiness checks pass and it runs with its signing authority. [Sync from a seed](sync-seed.md)

### Older releases without the builder gas limit

The validator container runs `unicity-reth` from its `PATH` and checks the
pinned binary at `/usr/local/bin/unicity-reth`. For a release whose
`ureth-flags.txt` lacks `--builder.gaslimit`, put this wrapper first on the
node container's `PATH`. It takes the gas limit from the release's own
`--unicity.max-gas` and changes nothing else. Recreate only `unicity-node`
with it, on the same volume. Never restart the authority container.

```bash
install -d -m 0755 "$HOME/ureth-wrapper"
cat > "$HOME/ureth-wrapper/unicity-reth" <<'EOF'
#!/bin/sh
case " $* " in *" --builder.gaslimit"*) exec /usr/local/bin/unicity-reth "$@" ;; esac
gas=$(sed -n 's/.*--unicity.max-gas=\([0-9][0-9]*\).*/\1/p' /data/release/ureth-flags.txt)
if [ "$1" = node ] && [ -n "$gas" ]; then exec /usr/local/bin/unicity-reth "$@" --builder.gaslimit "$gas"; fi
[ "$1" = node ] && echo "ureth-wrapper: no --unicity.max-gas= in /data/release/ureth-flags.txt; starting WITHOUT --builder.gaslimit" >&2
exec /usr/local/bin/unicity-reth "$@"
EOF
chmod 0755 "$HOME/ureth-wrapper/unicity-reth"
docker stop unicity-node && docker rm unicity-node
docker run -d --name unicity-node --network host -v unicity-validator:/data \
  -v "$HOME/ureth-wrapper/unicity-reth:/opt/ureth-wrapper/unicity-reth:ro" \
  -e PATH=/opt/ureth-wrapper:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  "$IMAGE" run
```

Remove the wrapper once you run an image of a release that ships the flag.

### Rehearsal recovery for an interrupted journal observation

A journal left with an incomplete local-proposal certificate association by a pre-#1240 build is refused by the loader. Use the documented incident recovery for your release or [re-sync from a verified seed](sync-seed.md).

For the pre-VT-07 rehearsal, the maintainer may publish a compatible shard recovery build for [the interrupted observation incident](https://github.com/ristik/bft-core/issues/1239). Keep the root and authority running. Use the existing shard journal, archive and ureth datadir. Make sure ureth uses the pre-VT-07 proof settings and passes its readiness check. In your rehearsal shell recreate `SHARD_ARGS` from Section 3 if you reconnected, and confirm the failed shard has exited. Obtain the recovery binary's SHA-256 from the maintainer in the operator log.

```bash
read -rp 'Journal recovery binary SHA-256: ' RECOVERY_SHA256
install_journal_recovery() (
  set -o pipefail
  [[ "$RECOVERY_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || return 1
  curl -fsS "${RELEASE_URL%/}/ubft-journal-recovery" -o release/ubft-journal-recovery.download || return 1
  printf '%s  %s\n' "$RECOVERY_SHA256" release/ubft-journal-recovery.download | sha256sum -c - || return 1
  install -m 755 release/ubft-journal-recovery.download release/ubft-journal-recovery || return 1
)
if install_journal_recovery; then
  "$UBFT_HOME/release/ubft-journal-recovery" shard-node run "${SHARD_ARGS[@]}" >>logs/shard.log 2>&1 &
  SHARD_PID=$!
else
  printf 'Journal recovery binary was not verified and installed.\n' >&2
  false
fi
```

Use local shard health, ureth catch-up and the authority's signing metrics to check that the recovered shard actually validates. Preserve the same data and report the first new error if startup or replay stops again.
