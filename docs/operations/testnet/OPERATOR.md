# Testnet operator guide

Use the [launch sequence](../../../deploy/testnet/LAUNCH.md) for a public governed network. The examples below include private setup and checks for a running generation.

## 1. What you run
N validator pods (default 4), each a BFT root node, a paired EVM shard node, its ureth execution client and an
in-memory signing authority; plus one aggregator (aggregator-go, one shard, its state in a `mongo` service), a public JSON-RPC gateway (`rpc`), the faucet (`faucet`,
`signer`, `relay`) and Prometheus, all on one Docker host. The public profile uses governed proof of stake.
Read [NOTICE.txt](../../../deploy/testnet/NOTICE.txt) first. Use test UCT only. A reset clears balances. A single host or disk failure can stop the whole network. Authority keys exist only in memory:
**never restart an `authorityN` container**, and never run `docker compose down`, `up --force-recreate` or a host
reboot on a network you intend to keep. Design detail: [deploy/testnet/README.md](../../../deploy/testnet/README.md).

## 2. Prerequisites
- One Debian 12/bookworm server (the runtime glibc). It builds the images too: `images.json` records *local* image IDs.
  Plan 24 GiB RAM, 8 cores, 100 GiB SSD for N=4 (budgets; measured on a 12-core, 62 GiB server: all containers together 1.3-1.5 GiB idle and 1.9 GiB at 100 transfers/s, +0.6 GiB of disk per 9,000 transfers, allow for vote journals) plus off-host backup space.
  **On a newer-glibc host (Ubuntu 24.04 was tried) build in the Debian 12 container of step 3b**: `build-images.py` run directly on the host links the binaries against the host's glibc, which the bookworm runtime image does not have.
- Use `qemu-x86_64-static` from Ubuntu 24.04's `qemu-user-static` (QEMU 8.2) or a compatible version. Ubuntu 22.04's QEMU 6.2 fails to open the reth database. The rehearsal extracts the static emulator separately so the build stays on Ubuntu 22.04. The CPU check also needs Foundry v1.8.1 at `$HOME/.foundry/bin/cast` and a C compiler with static libc (`build-essential`) to build the handoff CLI.
- Docker Engine with the Compose v2 plugin (not pinned: record versions), Go 1.27.4 (official tarball), Rust 1.97.1
  (rustup), clang/libclang, make, git, Python 3.11+, jq, curl, and Foundry's `cast` on PATH (v1.8.1 in CI: `generate.py` takes the registry's genesis commitment from the finalized genesis with `cast keccak`, the PoS profile checks code hashes with it, and the rehearsal signs its transactions with it). Work as a non-root user in the `docker` group who
  owns the source directory. Only the commands shown with `sudo` need root (they keep your PATH, so `go` is found). **`go` and `cast` must be on the host even when the images were built in a container**: `generate.py` runs `go version -m` on the built `ubft`/`b1genesis`, and `generate.py`, `rehearse.py` and `loadgen.py` run `cast`. `sudo` drops a `$HOME`-based PATH, so use `sudo env PATH="$PATH:$HOME/.foundry/bin" …`. The generation directory is owned by uid 10001 with mode 0700: every host tool that reads `manifest.json`, `faucet-secrets/` or the compose file (`observe.py`, `loadgen.py`, `du`) needs `sudo`.
- For full blocks with four validators, budget at least 1.5 CPU cores per shard node and 1.0 per execution client. The trial averaged 9.5 s between blocks at 97% fill. With 0.6 and 0.4 cores respectively, the average was 10.0 s and the 95th percentile was 12.2 s.
- Public: TCP 443 (and 80 only for certificate renewal), SSH for operators. Ports 8545 (RPC), 8088 (faucet) and
  9090 (Prometheus) bind host loopback only; never publish them. Only expose the designated public peer ports and HTTPS. Check the chosen subnets and the three automatic Docker pools before the pre-pass. DNS names, TLS certificates and hCaptcha keys come from the owner.

**Keep root RPC private.** The root (and shard node) RPC address has no operator authentication of its own: the `/api/v1/handoff/*` and `/api/v1/q3/*` endpoints only require a loopback TCP peer, which a reverse proxy on the same host defeats.
Bind it to loopback or an isolated operator network (the containers' internal Docker network, port not published); never publish it or
proxy it through the public JSON-RPC gateway. The operator listeners bind to the generator's `--rpc-bind` (a loopback address, default `127.0.0.1`; a non-loopback value is refused before any key is generated; the chosen value is `operator_rpc.bind` in `manifest.json` and in the roots' and shards' `--rpc-server-address`), so the start-up `WARN` "the root RPC address is not loopback ..." must NOT appear in a root or shard log: if it does, the generation is misconfigured, do not start it (`docker compose logs root1 shard1 | grep -i "not loopback"` must print nothing).
What each endpoint can do if reached: [root-rpc-exposure.md](../root-rpc-exposure.md).

## 3. Build images from exact revisions

Use a fresh absolute source directory `SRC`. Set `GUIDE_COMMIT` to the reviewed package revision. Use the same shell for the [launch sequence](../../../deploy/testnet/LAUNCH.md).

```bash
set -euo pipefail
umask 022
git clone https://github.com/ristik/bft-core.git "$SRC/pkg"
git -C "$SRC/pkg" checkout --detach "$GUIDE_COMMIT"
cd "$SRC/pkg"
for pair in bft:bft-core ureth:ureth aggregator-go:aggregator-go; do
  name=${pair%%:*}
  pin=$(jq -er --arg name "$name" '.[$name]' deploy/testnet/pins.json)
  git clone "https://github.com/ristik/${pair#*:}.git" "$SRC/$name"
  git -C "$SRC/$name" checkout --detach "$pin"
done
BFT="$SRC/bft"
URETH="$SRC/ureth"
AGG="$SRC/aggregator-go"
```

On Debian 12 run the launch build directly. On a newer host use the Debian 12 builder below instead of the direct image build, after the pre-pass supplies `PIN`. Keep Go, Forge and Cast on the host. Mount the dedicated source directory at the same path inside the container.

```bash
docker build -t testnet-builder -f deploy/testnet/Dockerfile.builder deploy/testnet
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$SRC:$SRC" \
  -w "$SRC/pkg" testnet-builder bash -eo pipefail -c '
    for dir in "$PWD" "$1" "$2" "$3"; do git config --global --add safe.directory "$dir"; done
    python3 deploy/testnet/build-images.py --bft-source "$1" --ureth-source "$2" \
      --aggregator-go-source "$3" --checkpoint-voting-generation "$4"
  ' bash "$BFT" "$URETH" "$AGG" "$PIN"
sudo chown -R "$USER" "$SRC"
```

Run the launch CPU check on the host. Retain the output and `deploy/testnet/artifacts/images.json` for review.

## 4. Generate a fresh generation and start it

Follow the [host network setting](../../../deploy/testnet/README.md#host-network-setting) before generating the network.

Follow the [launch sequence](../../../deploy/testnet/LAUNCH.md) for the public network. Keep the signing authorities live. The guarded public startup leaves the faucet signer stopped until the preview checks.

Use `docker compose exec` inside the validator pod for local operator checks. The root and shard share a network namespace. Keep the signing authority running throughout maintenance.
Check the generation's chain ID, genesis hash and service status. If setup fails, preserve the logs and check for live authorities before starting over with fresh paths and keys. Use the nginx routes from `public_routes.py`.

**Root round timeout.** All profiles start at **3 s**. Use the same pinned build on all roots.
The timer is local to the binary. It is absent from signed genesis and has no operator override. Keep existing
networks on their pinned binaries. Installing this build also changes the timer on an existing store.
Different timers can delay a timeout quorum or cause extra timeout votes. They leave block and certificate checks
unchanged. A timeout vote alone cannot advance the round.

The first six consecutive rounds that end in timeout each have a 3 s deadline. If timeout certificates
keep advancing rounds, the next deadlines are 4.5 s, 6.75 s and then 10 s until a quorum certificate
advances the round. That certificate restores 3 s even without a commit. Restart and recovery also
start at 3 s. Early votes can shorten the wait. Repeated votes in the same round do not grow the timer.
Live evidence fetches have half the current deadline, from 1.5 s to 5 s. Recovery and background
prefetch have a 5 s budget throughout.

**Root pace.** At launch a root round lasts 800 ms. When a shard request is waiting, the round can end after 500 ms. At this pace the EVM shard timeout (T2) of 18 s takes at least 23 rounds and 18 certified seconds. The 3 s vote timeout above is separate.

One missed leader can cost two timers, for collection and proposal. Several misses or a restart can pause commits for longer.

**Silent roots.** With root reputation, a root doesn't wait for a proposer or collector it believes to be off. It sends its
timeout vote on entering the round if two things hold: the newest max(8, n) certificates lack the member's vote, and the root itself
has heard nothing from it for more than 2n rounds, with n roots. Once such votes exceed the fault allowance, the other roots
join. A root whose last commit is more than 4n + 4 rounds old always waits for the timer.

A root that changes epoch in its running process keeps this knowledge for members who stay with the same node ID and signing key. The
last certificates of the old epoch then count too, and the start of the new epoch counts as a commit. Rounds skipped between
the epochs don't count as silence. Any verified message from the member in the new epoch, or its vote in a new certificate, ends the
suspicion. A new member, or one with a new key, gets a full observation window. So does everybody at a root that only followed the old
epoch, because a follower gets no votes. If the committee shrinks, a carried silence is judged by the old, longer window.

This is local to each root. It changes neither the leader schedule nor messages, blocks or state. A root that restarted or recovered its
state starts without this knowledge: its certificates show who is missing from them, but not whether that root is off or just far away. If
so many roots restart around an epoch change that those who remember don't exceed the fault allowance, a silent member costs full timeouts
again until the others have learnt.

**Faulty EVM leaders.** The roots pass over a validator when they name the next EVM leader. This starts after one failed EVM turn if the
newest max(8, n) or more certificates also lack its root vote, and after two failed turns in a row if it still votes. The next
validator in the cycle's order that isn't faulty leads instead. If the faulty ones exceed the fault allowance by weight, nobody is
passed over and the count of failures starts again.

- One successful block restores all turns. A vote alone doesn't clear the failures.
- A validator whose root votes were missing leads again at its next own turn after its first vote in a certificate, if it failed only once. After more failures it waits for a trial like the voting ones.
- A validator that votes gets a trial after 2, 4 and then 8 of its own turns passed over.
- One without votes gets a trial after every 2 turns passed over with the test profile and every 8 with the main profile, because a distant one may work although its votes arrive too late.

All roots decide this from the same agreed record, and it carries over to the next epoch for members with the same IDs and keys. The
root logs `EVM round N: validator X is passed over, Y leads`. In the validator summary, turns passed over count as turns without
success at once if the validator's root votes are missing, so a dead validator is replaced as soon as if it had lost them all. If it
votes, they count only when its next trial has failed too. The next success deletes them.

**Measured range.** In private four- and sixteen-root trials with 1,500 warm rounds per case, the 3 s timer
had no false timeout at 0 or 150 ms one way, with one distant root or all links delayed, 10% normal jitter
on delayed links and no added loss. At 300 ms on all links with 1% packet loss, timeout votes appeared in
42 and 89 rounds respectively (35 and 70 with 10 s). Even without loss at 300 ms, shared storage stalls
triggered timeouts and a distant healthy validator could miss turns. Treat 150 ms without loss as the
tested operating range on one host. Multi-host validation is pending.

**Public testnet timings.** Use profile 1 with `--block-interval-ms 8000 --min-certified-block-interval-ms 8000` in both passes. The profile defaults to 1 s. The public launch sets the build target and the certified minimum together at 8 s. The generator sets T2 to 18 s. If the leader stays silent, the roots can issue a repeat certificate after this timeout. Allow about 9 s between blocks and typically under 2 s for certification once a block is ready. Handoffs can take longer.

Three of five [Foundation](../foundation-handbook.md#changing-network-timings) signers can approve a change to the root round, its early end, the EVM interval and T2 together. After both governance delays (2,000 progress units and 3,600 certified seconds), the change gets its own epoch boundary. All roots switch at the same acknowledgement. All shard nodes use the new values from that certified parent for the next EVM block. At launch the Prepare window is 30 rounds and 24 certified seconds. Check the [live values](#5-verify-before-opening-to-the-public).

Keep the nodes running. They follow the chain automatically, including after catch-up. Remove any `--target-block-interval` you added. A production root refuses it and a governed shard ignores it. Keep the release's certification flag. If you set a local `--inactivity-timeout`, check the shard log for warnings when the interval grows. Increase the timeout if healthy gaps cause repeated handshakes.

**Service and removal.** The election uses certified service records. A missed turn alone does not remove a validator. Check the [service and removal rules](../validator-handbook.md#how-service-is-measured) and the last assessment in section 5b.

**Networks without a registry timing record.** These networks keep their configured values. A network without a configured root round uses 450 ms (12 rounds for T2 of 5 s, 41 for 18 s).
The generator's default target is 10 s. `--block-interval-ms` sets the target used by each shard node's `--target-block-interval`.
Target pacing is best effort and per node. The leader waits until the interval has passed since its previous block, and a follower gives it that much longer.
The certified minimum is enforced separately by shard signers using their first local verification of the execution parent. The shard conf's T2 must cover
both waits (a 10 s target gives 20 s:
`shard-node run` refuses an interval its T2 cannot cover, and `shard-node doctor --target-block-interval` reports the same rule). A larger T2 also means a
silent leader's round times out after 20 s instead of 5 s, and a transaction waits up to one interval plus a round trip for its block when it reaches
every validator (the gateway and the faucet relay send to all). The genesis execution clients also gossip pending transactions among themselves: each
trusts the others by `--trusted-peers` ([#1362](https://github.com/ristik/bft-core/issues/1362)), so a transaction sent to one genesis client reaches the
others' pools within a few seconds. A joiner's execution client has no such peers. A transaction sent only to it waits for that validator to lead, up to
the committee size times the interval (measured 6 to 69 s at four validators), so give tools that take one `--eth-rpc` the comma-separated list of every
validator. `--block-interval-ms 0` is the unpaced cadence of the CI lanes (one block per certification
round trip, about 2 s, T2 5 s).

Two thresholds move with the interval. **Peer fetch:** a shard node that has received no certificate for `--uc-relay-after` (1 s) asks two shard peers
for theirs; with an interval the wait is `--uc-relay-after` plus the interval, so the node does not poll its peers through every expected paced gap. The
cost is that a certificate that really is missing (the roots' push lost to this node only) is fetched from peers after about 11 s at a 10 s interval
instead of about 1 s. The block stays valid; that node only votes later. **Inactivity:** a node that has adopted no certificate for
`--inactivity-timeout` (30 s) re-handshakes with the roots. A healthy paced gap is up to the interval plus the follower wait and one root round (about
16 s at 10 s); a silent leader's round ends with the repeat certificate after T2 (about 21 s at T2 20 s). The margin is therefore about 14 s, or about
9 s with a silent leader. Crossing it costs a re-handshake, not a rejected block. `shard-node doctor --target-block-interval` warns when the interval
plus the follower wait and one root round leaves less than 10 s below `--inactivity-timeout` (from an interval of about 14 s at the defaults); the remedy
is a larger `--inactivity-timeout` on the shard nodes.
## 5. Verify before opening to the public
Use the configured proxy for JSON-RPC. Use the local health endpoints for the following checks.
```sh
curl -fsS "http://127.0.0.1:$((8545 + OFFSET))/healthz"
# Check faucet health after enabling the signer in the preview.
curl -fsS "http://127.0.0.1:$((8088 + OFFSET))/healthz"
docker compose exec -T rpc python3 - <<'EOF'   # every node must print True (chain ID and block zero match)
import json, urllib.request as u
m = json.load(open('/network/network.json'))
for url in m['validator_rpc_urls']:
    c = lambda meth, p: json.load(u.urlopen(u.Request(url, json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': meth,
        'params': p}).encode(), {'Content-Type': 'application/json'}), timeout=5))['result']
    print(url, int(c('eth_chainId', []), 16) == m['chain_id'] and c('eth_getBlockByNumber', ['0x0', False])['hash'] == m['genesis_hash'])
EOF
for i in $(seq 1 "$N"); do docker compose exec -T shard$i ubft shard-node certified-parent --url http://127.0.0.1:9101; done
```
`certified-parent` prints the certified tip hash (height and root round on stderr); repeat after a minute: heights
must rise on every shard, and `docker compose logs shard1 | grep 'certificate admitted'` keeps growing.
**Timings in force.** From the generation directory, read the validator registry through the preview RPC. Set `RPC` to the scoped URL for this generation. Compare the first four values in milliseconds with the manifest at launch and the latest timing line on every shard.

```bash
jq -e '.timing' manifest.json
cast call "$(jq -er .pos.registry manifest.json)" \
  'parameters()((uint64,uint64,uint64,uint64),uint32,uint64,uint64)' --rpc-url "$RPC"
for i in $(seq 1 "$N"); do
  docker compose logs "shard$i" | grep 'timing values of the chain' | tail -n 1
done
```

Expect root round 800, early end 500, EVM interval 8000 and T2 18000. The registry then gives the version (1), change ID and first EVM block using the values. Both are zero at genesis. The manifest records genesis. After a change, use the registry and check that each shard logs the same values at startup or on the switch. The log names are `rootRound`, `earlyEnd`, `blockInterval` and `t2Timeout`.

On the isolated preview, use the manifest's scoped RPC and the faucet at `$ORIGIN/faucet/`. Send a transfer with a fresh test account. Check its receipt and then a certified shard height at or above the receipt block.

```bash
curl -fsS --resolve "$RESOLVE" "$ORIGIN/rpc/$CHAIN" -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg tx "$TX_HASH" '{jsonrpc:"2.0",id:1,method:"eth_getTransactionReceipt",params:[$tx]}')" |
  jq -e '.result | select(.status == "0x1") | {blockNumber,blockHash}'
```

The gateway allows basic `eth_*` reads, call/estimate and `eth_sendRawTransaction` only (no `eth_feeHistory`, no
batches, 16 KiB bodies except raw transactions, `eth_call` and `eth_estimateGas` up to 4.5 MiB, 20 req/s per address and 400 overall). Expensive reads also have a 4 per address and 40 overall limit. The aggregator and trust history share a separate budget of 20 per address and 200 overall. Use the generated routes.

### Host wrapper for networks without a validator registry

Use the host wrapper for a manually planned handoff on a network without
a validator registry. For a governed election use section 5b.
For a public project put `--public` immediately after `propose` or `abort`, before the generation path.

`ubft root handoff propose` calls every old root's operator endpoint from one process, which the namespace layout above forbids from outside an entity. `deploy/testnet/handoff_ops.py propose $G --ubft $UBFT --next-trust-base F [--next-evm-assignment F] [--readiness-receipts F,F] [--q3]` does the same phases from the host: it builds ONE plan request with the pinned `ubft root handoff plan-request` (the code `propose` uses), posts it to entity 1's root, distributes that exact plan as every other root's intent and asks every root to endorse it (retrying "before the handoff is prepared", re-planning a lapsed Prepare up to `--max-attempts`), each HTTP call made by a one-shot read-only helper container joined to that entity's namespace (`docker run --network container:<pod<i>>`; no mounts, no capabilities, no Docker socket in any node). It logs the request, plan and attempt hashes to `$G/handoff/log.jsonl`. Manual Abort: `handoff_ops.py abort $G -- --network N --old-epoch E ...` runs `ubft root handoff abort` by `docker compose exec` in each root (one local `--root-rpc` each) and collects the results. Readiness receipts need no wrapper: `docker compose exec root<i> ubft root handoff q3-readiness --root-rpc http://127.0.0.1:8002 --shard-rpc http://127.0.0.1:9101 ...` (in the root: it holds the entity's keys.json and now mounts that entity's Engine JWT read-only) (both are loopback in the shared namespace). **None of this has run on containers**; unit tests drive the wrapper against a fake transport and the helper against a local server.

To prepare a manual install override for a non-registry handoff, run
`python3 deploy/testnet/handoff.py install-override "$G" "$E"` for the
successor root epoch. Keep the existing stores. The wrapper's `propose`
and `abort` commands use the incumbent trust base. Supply `--old-trust-base`
if it is outside the generation's usual paths.

## 5a. Governed proof of stake

For a fresh governed generation follow the [VR package instructions](../../../deploy/testnet/README.md#vr-proof-of-stake-package).
Use `--vr-pos --utb --governed-genesis` with the selected quality profile,
the contracts checkout at the `vr-contracts` pin and its independent measurement.
For a public generation pass `--public-project-name --governor-signers "$ADDRESSES" --governor-threshold 3`.
Use the same `signers.txt` from [Foundation initialization](../../../deploy/testnet/LAUNCH.md) for the pre-pass and final ceremony. It contains five
distinct nonzero Foundation addresses, one per line or comma-separated. Keep
the signing keys with their holders. The reviewed contract requires three
approvals. Check `manifest.json` under `pos` and compare the five addresses with
`network/vr-input.json` before launch. The ceremony funds the addresses and
generates validator owner keys. Private rehearsals can omit these options to
generate development signers.
Use `--chain-id random` once for a fresh public generation. Record the printed
decimal ID. If using a pin pre-pass, draw there and pass that exact number as
`--chain-id` in the final ceremony. Check the ID in the manifest, wallet RPC
path and faucet network response. Add each published ID to
`PREVIOUS_CHAIN_IDS` in `generate.py` for future draws.
The testnet profile uses `--quality-profile 1`. Record the generation's chain
ID, genesis hash, signed history pin and the assignment in
`network/pos-genesis-assignment.txt`.

After the checks in section 5, use the public RPC through the configured
proxy. Confirm the registry, custody, election and reward pool have code at
the addresses in `network/deployment.json`. Check that seal registry progress rises
and custody has applied the records. The `pos-smoke` and `pos-observe` stages
run these checks on the governed removal rehearsal.

```sh
D=network/deployment.json
REG=$(jq -er .sealRegistry network/vr-deployment.json)
CUSTODY=$(jq -r .custody "$D")
cast code "$REG" --rpc-url "$RPC"
for name in registry custody election rewardPool; do
  cast code "$(jq -r ".$name" "$D")" --rpc-url "$RPC"
done
cast call "$REG" 'progress()(uint64)' --rpc-url "$RPC"
cast call "$REG" 'recordCount()(uint64)' --rpc-url "$RPC"
cast call "$CUSTODY" 'recordCursor()(uint64)' --rpc-url "$RPC"
```

Set `RPC` to the proxied chain endpoint before running the commands. Repeat after a minute. Check the
assignment and both election clocks using the quality status in section 5b.

## 5b. Governed handoffs and exact recovery

For a revision 5 generation made with `--vr-pos --utb --governed-genesis`,
run Compose commands from the generation directory. Use the addresses in
`network/deployment.json` and the signed history pinned at genesis. The examples
use testnet quality profile 1 and the default loopback addresses. Each root
shares its validator's network namespace with its execution client and shard.

### Election handoff

The roots order the election handoff in **one root block**. The steps below
are checks for the operator. The roots derive the successor and carry out
the switch.

| # | Check | What to look for |
|---|---|---|
| 0 | Services | Run `docker compose ps`. Check the serving committee's pods, roots, shards, execution clients and signing authorities. Check the participant services in an ordinary Compose generation. |
| 1 | Incumbent | Read the quality status below. Record the current assignment ID, root and shard epochs, seats, weights and both due clocks. Check that the registry is caught up and the assignment acknowledged. |
| 2 | Election | Check `quality.lastAssessment` against the previous assignment. A healthy unchanged roster can return `NoChange`. In that case expect the same epoch. |
| 3 | Publication | Standing consent supplies the elected bindings. The election publishes the assignment. The participant's `validator pos-publish --participate` sends no election transaction on this profile. |
| 4 | Assignment | Compare the elected identities and weights with the successor seats once installed. The roots derive the candidate and trust base from the certified result. |
| 5 | Readiness | Keep the proposed members online. The roots verify their readiness against both the successor root and shard weight thresholds. |
| 6 | Ordering | The handoff block binds the latest certified EVM parent and commits the successor. The election has no separate Prepare, Freeze or operator endorsement step. |
| 7 | Finality | After finality the outgoing quorum signs the successor entry in the trust history. Check the verified history against the original genesis pin. |
| 8 | Installation | The roots switch in process. Keep the existing stores. Check the serving roots for the successor epoch and a committed quorum. |
| 9 | Activation | Read the activation record for root epoch `E` from a serving root. Compare its body ID with the signed history. |
| 10 | Signing authority | Each managed authority verifies the activation from its own root and replaces the client credential. Check its root and shard epochs and session status. Keep the authority running. |
| 11 | Shard | Read the verified configuration for shard epoch `S`. Use the shard epoch reported for this assignment. The incumbent shard reloads its credential in process. |
| 12 | Acknowledgement | The first certified successor EVM block acknowledges the assignment. Check the new `quality.assignmentId`, `rootEpoch`, `shardEpoch`, `acknowledged` and `caughtUp`. |
| 13 | Progress | Send a paid transaction through the gateway as in section 5. Check the successful receipt on the serving execution clients and verify its block's certificate. Check that custody's `recordCursor()` equals the registry's `recordCount()`. |

Read the quality status from a running participant.

```sh
docker compose exec -T participant1 ubft validator status --home /participant \
  --no-keys --quality-profile 1 --sample 0s --json | jq .quality
```

Set `E` to the successor root epoch, `S` to its shard epoch and `BLOCK_HASH`
to the receipt's block hash. Repeat on the serving entities, adjusting the service
numbers. The root writes the public records inside its container.

```sh
ROOT_RPC=http://127.0.0.1:8002
docker compose exec -T root1 ubft q3 history \
  --root-rpc "$ROOT_RPC" --out /tmp/history.txt
docker compose exec -T root1 ubft root handoff q3-activation \
  --root-rpc "$ROOT_RPC" --epoch "$E" --out /tmp/activation.json
docker compose exec -T root1 ubft q3 shard-conf \
  --root-rpc "$ROOT_RPC" --epoch "$S" --out /tmp/shard-conf.json
docker compose exec -T root1 cat /tmp/history.txt /tmp/activation.json /tmp/shard-conf.json
docker compose exec -T authority1 ubft signing-authority status \
  --operator-socket /authority/operator.sock --operator-credential /authority/operator.cred
docker compose exec -T root1 ubft validator last-signed-uc \
  --root-rpc "$ROOT_RPC" --execution http://127.0.0.1:8545 \
  --epoch "$E" --block-hash "$BLOCK_HASH"
```

### Abort and exact recovery

An ordered election handoff cannot be aborted. If the successor fails to
acknowledge it, the roots can recover to the exact committee retained in the
handoff's authorization. Keep that committee's keys, signing state and archive
available until acknowledgement or recovery completes. The installed successor
still needs a live root quorum.

The roots start recovery after `--vr-recovery-after` units of canonical root
progress beyond the pending handoff. The package default is 240. A root waits
longer if the timeout of the EVM shard in force needs it. Zero disables
automatic recovery. For an early request, `ubft root handoff propose --vr-recovery`
requires access to the incumbent root RPCs. The Compose endpoints are local to
each pod. The `vr-exactk-recover` rehearsal sends the recovery request through
those namespaces. The roots derive the plan from committed state without a new
trust base, assignment or readiness receipts from the operator.

Exact recovery orders **Prepare, Freeze and Commit (H)** separately. Prepare
fixes the EVM parent and pauses certification. The incumbent root quorum
endorses the prepared state. A Prepare can lapse before Freeze. A quorum can
abort a prepared or endorsed recovery before H. If the expiry rule applies
and H has yet to commit, the first eligible block at or after expiry must
carry the expiry Abort. An aborted recovery leaves the original result
pending. Once H commits, Abort is too late. Check for the recovery
acknowledgement, the restored seats and renewed certification.

For a normal restart use the generated Compose configuration and preserve the
root database, signing state and protocol pin. The automatic switch needs no
install override. Never restart a signing authority as part of a pod restart.
If the root store is lost, keep that identity offline and follow the
[lost-store procedure](../h6/authority-loss.md#2-cloned-or-restored-disks-concurrent-old-and-new-hosts).
An empty store cannot account for earlier signatures. A conflicting certificate
fences the root from signing.
For a package without automatic authority follow, `vr_advance.py` verifies
activation proofs through each authority and restarts the shard clients.

## 5c. Owner operations

Use the operator's own validator home and the [validator handbook](../validator-handbook.md).
To raise stake for a seated validator use `ubft validator top-up` with the expected principal
and the additional amount. Preview with `--dry-run` and verify the live stake
after the payment. The installed weight changes only at an election boundary.

At some committee sizes, leaving can require a replacement. Check `stake status`
in `ubft validator status` or `stake.reason` in JSON. An `exit pending` message
can say the last election found no feasible change. Keep serving and earning
rewards until exclusion takes effect.


Use `ubft validator exit` to request retirement. Keep the validator available
through the handoff. Check the successor and wait for the retirement record,
term anchors and maturity gates before withdrawing with `ubft validator claim`.
Use `validator exit --check-stop` before stopping services.

The pool pays by installed voting weight at a rate in UCT per 1,000 certified seconds. Reward credits belong to the payee. Use `ubft pos-relayer tx reward` with
the execution RPC, the pool deployment pins and the sender's key file.
See the [reward pool instructions](../../../deploy/testnet/README.md#reward-pool-pos-profile)
for funding, permissionless settlement and claims. The governed raise
rehearsal checks three consecutive intervals, a full claim, refusal of the same claim and premature withdrawal.

## 6. Routine operations
Set `G` to the generation directory. Run Compose checks from that directory and package tools from the package checkout. Use the generation's actual ports.

**Vote recording.** Each generated root records votes in its persistent journal. Budget 1 GiB encoded per root by default, about 2.8 GiB on disk at the measured ratio. Check `UnicityRootEvidenceShortSpan` and the root's `voteCoverage`. If recording is disabled, preserve the journal, fix the storage fault and restart only that root on the original store. Verify that recording resumed. See [disk sizing](../validator-handbook.md#disk-space-for-long-epochs).

```bash
docker compose exec -T root1 python3 -c '
import urllib.request as u
req = u.Request("http://127.0.0.1:8002/api/v1/q3/status", b"{}", {"Content-Type": "application/json"})
print(u.urlopen(req, timeout=5).read().decode())
' | jq -e .voteCoverage
```

**Restart one validator (authority stays live).** Success: the shard logs `execution journal restored`, then new
`certificate admitted` lines, and the other shards never stop advancing.
```sh
docker compose restart ureth2 root2 shard2 && docker compose logs --since 5m shard2 | grep -E 'journal restored|certificate admitted'
docker compose exec -T authority2 ubft signing-authority status --operator-socket /authority/operator.sock \
  --operator-credential /authority/operator.cred | jq '{generation,reservedRound,faulted,keyLost}'   # same generation, higher round
```

**Backup and restore (whole generation).** Close ingress and stop the snapshot services first. Keep authorities live. Use the [same-generation procedure](../../../deploy/testnet/README.md#quiesced-backup-and-same-generation-restore) and retain the archive with its `.sha256` file. Restore only in place while every stopped container and authority still matches the backup.

From the package checkout, for a public project:

```sh
sudo python3 deploy/testnet/backup.py backup "$G" "$ARCHIVE" --public
# Only if a restore is needed, before any service resumes:
sudo python3 deploy/testnet/backup.py restore "$G" "$ARCHIVE" --live-generation "$G" --public
sudo python3 deploy/testnet/start_generation.py "$G" --public
```

Check section 5, resume snapshots with the original release, then enable the signer with
`sudo python3 deploy/testnet/compose_guard.py --public --require-root "$G" -- up -d --no-deps signer`.
Check the faucet before opening ingress. For a private project omit `--public`.

**Turnover policy.** A regular election limits arrivals and departures to a quarter of the smaller committee. Voting weight and continuity limits also apply. See [seats and elections](../validator-handbook.md#seats-and-elections).

## 7. Reset to a fresh genesis (destroys all assets)
For a public reset, use the [launch sequence](../../../deploy/testnet/LAUNCH.md). Save the old signed history, keep the old authorities live through the switch and retire them only after their duties end. Verify the new chain ID, block-zero hash, faucet address and scoped RPC. Use fresh keys and a new volume. Old balances and contracts do not carry over.

## 8. Troubleshooting
| Symptom / log line | Cause and fix |
|---|---|
| `FileNotFoundError: ... 'go'` (generate/reset) | sudo dropped your PATH: use `sudo env PATH="$PATH" …` as shown, or link `go` into `/usr/local/bin`. |
| `build on Linux for the server, not macOS`, `source pin mismatch`, `dirty source` | Rebuild on Debian 12 from clean checkouts of pins.json. |
| `image source pins differ`, `ubft must be built from clean pinned BFT source` (also `b1genesis`) | images.json or ubft come from another pin: rerun section 3. |
| `b1genesis --verify: the genesis registry differs from its regeneration` (generator) | Nothing was started that matters yet: discard the generation; the pinned `ubft` and `b1genesis` must be the same revision. |
| `authority startup timeout` (generator) | `docker compose logs authority1`; discard the generation (section 4 failure path). |
| `authorityN` exited, or `keyLost`/`faulted` in its status | That validator's signing key is gone. No repair exists: keep N−1 running, plan a reset (section 7). |
| `keep ALL authorities live and ALL other services stopped` | backup/restore precondition: `docker compose stop` the listed non-authority services. |
| `authority lifetime/state advanced since backup` | The network signed after the backup; this archive cannot be restored. Resume `$G`, or reset. |
| faucet `/healthz` 503 `Check RPC, identity, backend, balance and daily budget` | `docker compose logs --tail=100 signer faucet relay`; refill or wait out the 24 h budget ([faucet README](../../../deploy/testnet/faucet/README.md)). |
| Every public client gets 429 `rate limit` | Compare the trusted proxy addresses with the generation's faucet and edge networks. Check that nginx overwrites `X-Forwarded-For`. |
| `Pool overlaps with other one on this address space` | Choose unused subnets and repeat the network pool check. |
| Handoff or archive-restore refusals | Preserve the stores and compare the installed epochs and signed history against the verified release. |
| `400 invalid proxy address` from the gateway, `tester-check.py` exit 2 | The request did not come from the trusted proxy; see the note at the start of §5. |
| `FileNotFoundError: ... 'go'` although the images were built in a container | The host needs `go` too (`generate.py` runs `go version -m`): install the Go 1.27.4 tarball and link it into `/usr/local/bin`. |
| `observe.py` alerts every minute `signer has no container` and `the faucet /healthz answered 503` | The rehearsal never starts the faucet signer (no hCaptcha key); start `observe.py` with `--no-faucet` for a package without it. |

### 8a. Certification progress

Compare the certified heights and root rounds in section 5. Check the [monitoring runbooks](../monitoring/runbooks.md) and report the last certified height, epoch and time to the operator.

## 9. Rehearsal evidence to record
- Date, package revision, host specifications, Docker and Compose versions, `images.json` and `manifest.json`.
- Record UTC times, exit codes, service status and redacted output. Keep private configuration out of the report.
- Section 5: identity check, certified heights twice, claim and transfer hashes, receipt, certified height.
- Section 6: restart log lines and authority status before/after, backup SHA-256, then section 5 after restore.
- Section 7: old/new block-zero hashes and faucet addresses, old pin 409, then section 5 on the new generation.
- 24 h observation: certified heights, restarts, disk/RAM each minute; any stall, its duration and recovery.
- Record the result of the governed rotation, recovery and restore checks separately.
- Every documentation defect: where you were stuck, what you guessed, what worked. Publish only public output:
  never keystores, `aggregator/keys.json`, credentials, `docker inspect` output or private state.
