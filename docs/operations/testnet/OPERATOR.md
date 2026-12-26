# TN-1 operator guide (single server, container per validator)

Setting up this testnet **is** the independent rehearsal (H6 #23, T6-TEST #432). Follow only this page and its
links; record every gap as a documentation defect (section 9) instead of asking the authors.

## 1. What you run
N validator pods (default 4), each a BFT root node, a paired EVM shard node, its ureth execution client and an
in-memory signing authority; plus one aggregator (aggregator-go, one shard, its state in a `mongo` service), a public JSON-RPC gateway (`rpc`), the faucet (`faucet`,
`signer`, `relay`) and Prometheus, all on one Docker host. Consensus is PoA.
Read [NOTICE.txt](../../../deploy/testnet/NOTICE.txt) first. **Test UCT has no value, the network is reset
arbitrarily, and one host/disk/operator failure stops the whole testnet.** Authority keys exist only in memory:
**never restart an `authorityN` container**, and never run `docker compose down`, `up --force-recreate` or a host
reboot on a network you intend to keep. Design detail: [deploy/testnet/README.md](../../../deploy/testnet/README.md).

## 2. Prerequisites
- One Debian 12/bookworm server (the runtime glibc). It builds the images too: `images.json` records *local* image IDs.
  Plan 24 GiB RAM, 8 cores, 100 GiB SSD for N=4 (budgets; measured on a 12-core, 62 GiB server: all containers together 1.3-1.5 GiB idle and 1.9 GiB at 100 transfers/s, +0.6 GiB of disk per 9,000 transfers, see X-56) plus off-host backup space.
  **On a newer-glibc host (Ubuntu 24.04 was tried) build in the Debian 12 container of step 3b**: `build-images.py` run directly on the host links the binaries against the host's glibc, which the bookworm runtime image does not have.
- Use `qemu-x86_64-static` from Ubuntu 24.04's `qemu-user-static` (QEMU 8.2) or a compatible version. Ubuntu 22.04's QEMU 6.2 fails to open the reth database. The rehearsal extracts the static emulator separately so the build stays on Ubuntu 22.04. The CPU check also needs Foundry v1.8.1 at `$HOME/.foundry/bin/cast` and a C compiler with static libc (`build-essential`) to build the handoff CLI.
- Docker Engine with the Compose v2 plugin (not pinned: record versions), Go 1.27.4 (official tarball), Rust 1.97.1
  (rustup), clang/libclang, make, git, Python 3.11+, jq, curl, and Foundry's `cast` on PATH (v1.8.1 in CI: `generate.py` takes the registry's genesis commitment from the finalized genesis with `cast keccak`, the PoS profile checks code hashes with it, and the rehearsal signs its transactions with it). Work as a non-root user in the `docker` group who
  owns `/srv/src`; only the commands shown with `sudo` need root (they keep your PATH, so `go` is found). **`go` and `cast` must be on the host even when the images were built in a container**: `generate.py` runs `go version -m` on the built `ubft`/`b1genesis`, and `generate.py`, `rehearse.py` and `loadgen.py` run `cast`. `sudo` drops a `$HOME`-based PATH, so use `sudo env PATH="$PATH:$HOME/.foundry/bin" …`. The generation directory is owned by uid 10001 with mode 0700: every host tool that reads `manifest.json`, `faucet-secrets/` or the compose file (`observe.py`, `loadgen.py`, `du`) needs `sudo`.
- Public: TCP 443 (and 80 only for certificate renewal), SSH for operators. Ports 8545 (RPC), 8088 (faucet) and
  9090 (Prometheus) bind host loopback only; never publish them or any validator port. Docker subnets
  172.30.88.0/24 and 172.30.89.0/24 must be free. DNS names, TLS certificates and hCaptcha keys come from the owner.

**Keep root RPC private.** The root (and shard node) RPC address has no operator authentication of its own: the `/api/v1/handoff/*` and `/api/v1/q3/*` endpoints only require a loopback TCP peer, which a reverse proxy on the same host defeats.
Bind it to loopback or an isolated operator network (the containers' internal Docker network, port not published); never publish it or
proxy it through the public JSON-RPC gateway. The operator listeners bind to the generator's `--rpc-bind` (a loopback address, default `127.0.0.1`; owner decision Q25: operator access is loopback only; a non-loopback value is refused before any key is generated; the chosen value is `operator_rpc.bind` in `manifest.json` and in the roots' and shards' `--rpc-server-address`), so the start-up `WARN` "the root RPC address is not loopback ..." must NOT appear in a root or shard log: if it does, the generation is misconfigured, do not start it (`docker compose logs root1 shard1 | grep -i "not loopback"` must print nothing).
What each endpoint can do if reached: [root-rpc-exposure.md](../root-rpc-exposure.md) ([#533](https://github.com/ristik/bft-core/issues/533)).

## 3. Build images from exact revisions
`/srv/src/pkg` is this repository at the guide commit you were given (`main` lacks the package); the other three
are clean checkouts of the exact revisions in [pins.json](../../../deploy/testnet/pins.json). Set `GUIDE_COMMIT` first.
```sh
GUIDE_COMMIT=REPLACE_WITH_GIVEN_COMMIT bash -eo pipefail <<'EOF'   # stops at the first error, keeps your shell
git clone -b integration/enshrined-evm https://github.com/ristik/bft-core.git /srv/src/pkg
git -C /srv/src/pkg checkout --detach "$GUIDE_COMMIT"
for r in bft:bft-core ureth:ureth aggregator-go:aggregator-go; do n=${r%%:*}; pin=$(jq -r --arg n $n '.[$n]' /srv/src/pkg/deploy/testnet/pins.json)
  git clone https://github.com/ristik/${r#*:}.git /srv/src/$n-pinned && git -C /srv/src/$n-pinned fetch -q origin $pin
  git -C /srv/src/$n-pinned checkout --detach $pin; done
cd /srv/src/pkg
python3 deploy/testnet/build-images.py --bft-source /srv/src/bft-pinned \
  --ureth-source /srv/src/ureth-pinned --aggregator-go-source /srv/src/aggregator-go-pinned
python3 deploy/testnet/check_release_cpu.py /srv/src/bft-pinned /srv/src/ureth-pinned
go build -o build/tn-keygen ./deploy/testnet/keygen
go build -C /srv/src/bft-pinned -o build/b1genesis ./scripts/b1genesis   # the independent genesis-registry regeneration, from the pinned source
EOF
```
Keep `deploy/testnet/artifacts/images.json` (pins, binary SHA-256, local image IDs) and the `Nehalem passed` output together for release review. Stop if the CPU check fails. Repeat it after every rebuild.

**3b. Building on a host that is not Debian 12.** Build the same step in a Debian 12 container (`deploy/testnet/Dockerfile.builder`: bookworm, Go 1.27.4, Rust 1.97.1, clang, the static Docker CLI), with the Docker socket and `/srv/src` mounted at the same paths. The binaries it produces run on the newer host and in the runtime image; on 12 cores the whole build took 9 minutes. Install `go` (official tarball) and Foundry v1.8.1 on the host as well (§2).
```sh
bash -eo pipefail <<'EOF'
docker build -t tn1-builder:bookworm -f /srv/src/pkg/deploy/testnet/Dockerfile.builder /srv/src/pkg/deploy/testnet
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v /srv/src:/srv/src -w /srv/src/pkg tn1-builder:bookworm bash -eo pipefail -c '
  git config --global --add safe.directory "*"
  python3 deploy/testnet/build-images.py --bft-source /srv/src/bft-pinned --ureth-source /srv/src/ureth-pinned --aggregator-go-source /srv/src/aggregator-go-pinned
  go build -o build/tn-keygen ./deploy/testnet/keygen
  go build -C /srv/src/bft-pinned -o build/b1genesis ./scripts/b1genesis'
sudo chown -R "$USER" /srv/src   # the container wrote as root
cd /srv/src/pkg
python3 deploy/testnet/check_release_cpu.py /srv/src/bft-pinned /srv/src/ureth-pinned
EOF
```

## 4. Generate a fresh generation and start it
```sh
cd /srv/src/pkg; umask 077; G=/srv/testnet/tn-$(date -u +%Y%m%d)   # tn-<lowercase>, must not exist
sudo env PATH="$PATH" python3 deploy/testnet/generate.py --out $G --validators 4 --chain-id 31337 \
  --ubft /srv/src/bft-pinned/build/ubft --b1genesis /srv/src/bft-pinned/build/b1genesis --captcha-sitekey SITE_KEY --captcha-secret-file /srv/secrets/hcaptcha-secret
sudo chown -R 10001:10001 $G && cd $G && docker compose config --quiet
SERVICES=$(docker compose config --services | sed '/^authority/d')   # authorities are already running
docker compose up -d $SERVICES && docker compose ps
```
The roots and shard nodes serve the Q3/handoff operator endpoints, which accept only the configured operator sources (`--operator-allowed-sources`, default **loopback only**: 127.0.0.0/8 and ::1; the generated testnet leaves it at the default, see `docs/operations/root-rpc-exposure.md`), and their operator listeners **bind to the `--rpc-bind` loopback address, 127.0.0.1 by default** (8002 root, 9101 shard; the examples below and the wrapper use that default, the wrapper and the metrics relay read the value from the generated Compose file): nothing on the shared Docker network can reach them, including their unguarded write endpoints. Each validator entity's root and shard node share one network namespace, owned by a small holder container `pod<i>` (it carries the DNS names `root<i>` and `shard<i>`; a `metrics<i>` relay in it serves only `/root/metrics` and `/shard/metrics` to Prometheus). Reach the operator endpoints with `docker compose exec root<i>` / `shard<i>` (either one: both see the same loopback), as the examples below do. **Lifecycle:** never restart `pod<i>` alone (the containers in its namespace would be left with a dead one): `docker compose up -d --force-recreate pod<i> root<i> shard<i> metrics<i>`. Recreating only `root<i>` (the install restart) or restarting only `shard<i>` is safe, and the install override of `handoff.py install-override` replaces only the root's entrypoint, so the recreated root stays in the entity's namespace. **After a host reboot or a Docker daemon restart** a container that joins another's namespace can fail to start before its holder is up: recover with the same `--force-recreate pod<i> root<i> shard<i> metrics<i>` (never the authorities), and include it in the rehearsal checks beside the root recreation. The holder runs under `init: true`, so stopping it does not wait out the grace period. Authorities stay outside (unix sockets) and are never recreated.
The generator makes fresh root/shard/authority keys per validator, the trust base, a B1 genesis (registry layout 3 from one `b1-profile`, checked by `b1genesis --verify`) that funds
**only** a new random faucet account (the signer's alone) and a new random funder account (`funder-secrets/`, the tools' transfers), Engine JWTs and `manifest.json`. Success: it prints the
block-zero hash, the manifest and `Authorities are live and enrolled. Do NOT restart them.`; `docker compose ps`
shows nothing restarting. On failure: `docker compose down`, delete the directory, retry under a new name.
Configure nginx from [nginx.conf.example](../../../deploy/testnet/nginx.conf.example) and
[faucet/nginx.conf.example](../../../deploy/testnet/faucet/nginx.conf.example) (real names, TLS, `nginx -t`, reload).
Set the RPC example's chain ID from the generation manifest, or use the routes generated by `public_routes.py`.
**No container step of this guide has yet run on a live server** ([evidence](../../../deploy/testnet/evidence/README.md)).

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

The length of a root round is a property of the network: `nominal_root_round_duration` in the genesis EVM shard configuration, 800 ms
in a new governed genesis. All roots read it from there, for their pace and for the number of rounds that make up a shard's T2. A round
may end after 5/8 of this length, 500 ms, while a shard request waits to be proposed or committed. At 800 ms a T2 of 5 s or 18 s is at least 7 or
23 rounds, and never less than 5 s or 18 s of certified time. A network whose genesis does not set the length keeps rounds of 450 ms
(12 and 41 rounds). `--target-block-interval` overrides the pace of one root for a test. It must be at least 100 ms and strictly below
1.5 s, and does not change T2.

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

**EVM block interval.** The public testnet uses a 1 s target, a 1 s certified minimum and a 5 s shard T2. The generation's `manifest.json` records these values under `evm_block`. [Public network identity](TESTER.md#public-testnet-current-generation)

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
**The gateway refuses a request that did not come through the trusted proxy:** a direct `eth_*` call to `127.0.0.1:8545` answers `400 {"error": "invalid proxy address"}` (`/healthz` is exempt), and so does `tester-check.py` (exit 2). Until nginx is in front, send the header the proxy would set: `-H 'X-Forwarded-For: 203.0.113.9'`; `observe.py` and `loadgen.py` do.
```sh
curl -fsS http://127.0.0.1:8545/healthz; curl -fsS http://127.0.0.1:8088/healthz   # {"head":...}; budget/balance
docker compose exec -T rpc python3 - <<'EOF'   # every node must print True (chain ID and block zero match)
import json, urllib.request as u
m = json.load(open('/network/network.json'))
for url in m['validator_rpc_urls']:
    c = lambda meth, p: json.load(u.urlopen(u.Request(url, json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': meth,
        'params': p}).encode(), {'Content-Type': 'application/json'}), timeout=5))['result']
    print(url, int(c('eth_chainId', []), 16) == m['chain_id'] and c('eth_getBlockByNumber', ['0x0', False])['hash'] == m['genesis_hash'])
EOF
for i in 1 2 3 4; do docker compose exec -T shard$i ubft shard-node certified-parent --url http://127.0.0.1:9101; done
```
`certified-parent` prints the certified tip hash (height and root round on stderr); repeat after a minute: heights
must rise on every shard, and `docker compose logs shard1 | grep 'certificate admitted'` keeps growing.
Then, from a fresh browser wallet on the manifest's chain ID and `https://rpc.<domain>/`, claim at
`https://<faucet-host>/` (200 with a tx hash) and send a native transfer. Check both:
```sh
curl -s https://rpc.DOMAIN/ -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0xTXHASH"]}' | jq .result.status   # "0x1"
```
and a certified shard height at or above the receipt's `blockNumber` (a receipt alone is not certification).
The gateway allows basic `eth_*` reads, call/estimate and `eth_sendRawTransaction` only (no `eth_feeHistory`, no
batches, 16 KiB bodies except raw transactions, `eth_call` and `eth_estimateGas` up to 4.5 MiB, 10 req/s per IP), and the aggregator on `/aggregator` and
`/api/v1/trustbases` (its own 10 req/s per IP). Open nginx routing last (`nginx.conf.example` routes all three paths).

### Handoff through the host wrapper (untested on containers)
`ubft root handoff propose` calls every old root's operator endpoint from one process, which the namespace layout above forbids from outside an entity. `deploy/testnet/handoff_ops.py propose $G --ubft $UBFT --next-trust-base F [--next-evm-assignment F] [--readiness-receipts F,F] [--q3]` does the same phases from the host: it builds ONE plan request with the pinned `ubft root handoff plan-request` (the code `propose` uses), posts it to entity 1's root, distributes that exact plan as every other root's intent and asks every root to endorse it (retrying "before the handoff is prepared", re-planning a lapsed Prepare up to `--max-attempts`), each HTTP call made by a one-shot read-only helper container joined to that entity's namespace (`docker run --network container:<pod<i>>`; no mounts, no capabilities, no Docker socket in any node). It logs the request, plan and attempt hashes to `$G/handoff/log.jsonl`. Manual Abort: `handoff_ops.py abort $G -- --network N --old-epoch E ...` runs `ubft root handoff abort` by `docker compose exec` in each root (one local `--root-rpc` each) and collects the results. Readiness receipts need no wrapper: `docker compose exec root<i> ubft root handoff q3-readiness --root-rpc http://127.0.0.1:8002 --shard-rpc http://127.0.0.1:9101 ...` (in the root: it holds the entity's keys.json and now mounts that entity's Engine JWT read-only) (both are loopback in the shared namespace). **None of this has run on containers**; unit tests drive the wrapper against a fake transport and the helper against a local server.

## 5a. Proof-of-stake profile (groundwork for the isolated PoS rehearsal, [#437](https://github.com/ristik/bft-core/issues/437))

This section covers the legacy `--pos` rehearsal. For the next generation,
use the [VR proof-of-stake runbook](../../../deploy/testnet/README.md#vr-proof-of-stake-package)
and its 20-minute election defaults.

The package can generate the PoS genesis instead of the PoA one: the contracts' genesis state (factory, custody and its genesis implementation `genesisImpl`, election, evidence, selection, policy, reader) is allocated into
the EVM genesis, the b1-profile pins the records hook and the election to them, and the roots run on the P85 flags (`--pos-deployment`, `--pos-genesis-identities`,
`--pos-evm-rpc`; they replace `--genesis-identities`). It is the P85 lane's genesis (`scripts/lib/p85-lib.sh`), with the lane's rule: **the custody names the genesis
assignment id of the FULL shard configuration**, never of the base one. A custody deployed with the base configuration's id halts the shard at the first
`CloseLiability` (the roots close the full configuration's id; P85 runs 25 and 26). The generator therefore finalizes once without the PoS accounts, takes the id from
that full configuration, builds the contracts genesis from it, merges the accounts, finalizes for real and runs `ubft pos-relayer verify-genesis` on the result.

Extra prerequisites: a clean checkout of `unicity-pos-contracts` at `contracts` in [pins.json](../../../deploy/testnet/pins.json) with its submodules, and `forge` v1.8.1 on
PATH (the contracts' own CI pin: the registry's bytecode and code hash are protocol surface). Build `ubft` from the pinned `bft` revision, which must contain
`pos-relayer verify-genesis`.
```sh
git clone https://github.com/ristik/unicity-pos-contracts.git /srv/src/contracts-pinned && cd /srv/src/contracts-pinned
git checkout --detach "$(jq -r .contracts /srv/src/pkg/deploy/testnet/pins.json)" && git submodule update --init --recursive
cd /srv/src/pkg; umask 077; G=/srv/testnet/tn-pos-$(date -u +%Y%m%d)
sudo env PATH="$PATH:$HOME/.foundry/bin" python3 deploy/testnet/generate.py --out $G --validators 4 --chain-id 31337 \
  --ubft /srv/src/bft-pinned/build/ubft --b1genesis /srv/src/bft-pinned/build/b1genesis --captcha-sitekey SITE_KEY --captcha-secret-file /srv/secrets/hcaptcha-secret \
  --pos --pos-contracts /srv/src/contracts-pinned
```
The generator refuses a contracts checkout that is not clean at the pin (the contracts' `p85-genesis.sh` writes a temporary directory inside that checkout and removes it on exit: after a failed run `git status` there may briefly show it; remove it by hand and rerun). It prints `pos: the genesis assignment of the base configuration (…) is not the full configuration's (…)`
when it had to prepare the contracts genesis again (it always does: the base id is never the deployed one). Success adds to the manifest a `pos` block (`genesis_assignment`,
`first_pass_assignment`, the custody and election addresses, the cadence) and to `network/`: `pos-deployment.json`, `pos-genesis-identities.json`, `pos-plan.json`,
`pos-contracts-genesis.json`, `pos-genesis-assignment.txt`. **Cadence:** the election is due 400 ordinary root rounds and 300 UC seconds after the last acknowledged rotation
(`--pos-cadence-rounds`, `--pos-cadence-seconds`): the P85 lane's rehearsal values. Set the rehearsal cadence before generating. The weight-distance
bound is the package's churn budget (1/2), committed in the shard configuration and in the contracts.

**Caps and hook gas.** The election and the records hook are priced at the caps `vMax,lMax,nMax` = 16,1,6 (`pos.CAPS`; the lane's too). The generator measures the cold
worst record of the records hook at them (`script/measure-hook-gas.sh`, passed to `b1-profile --hook-measurement`, which refuses a per-record reservation below 1.25 x
the largest figure) and checks the finished profile against a second, fresh measurement (`ubft engine-api check-hook-gas`). 16,2,8 is refused: its RecoveryAck costs
3,629,888 cold against the 3,000,000 reservation; raising the limit or keeping lower caps is the owner's decision (Q12), not a package default.

**Weights.** `--pos-weights 1,1,1,1` (one per validator, trust-base order; default all 1) is the genesis weight of each identity: the bond units in the contracts genesis, the
root member's weight and the EVM validator's weight, which must agree. The genesis rules only build 1: the shard configuration takes unit-stake validators (`node must have
stake == 1`), so the generator refuses any other value before it generates a key, and says so.

**Unequal weights are not reachable on this network, by owner decision §42 (Q21 = A).** A joiner bonds ONE lot (`lMax` 1), so a weight above 1 can only enter as a new identity, and under the churn bound (D ≤ 1/2, `nMax` 6) the election cannot take it in: a weight-2 identity next to four or five unit members is D = 4/7 ≈ 0.571. A stake that would break the bound simply cannot join. Since #854 (contracts `Selection`, pin `be6e86fb`) the election **skips** such an outsider and elects the best feasible committee, so it no longer blocks other identities from joining; `NoCandidate` with reason WeightChurn (4) remains when no feasible change exists. The weighted-epoch evidence is the native Q3 lane, not this network; `nMax` and D are not raised for the testnet. Rehearsed by stage `pos-join-heavy` (a weight-2 identity: no candidate, the committee of five stays).

**Verify the ids once more on the shipped files, before `docker compose up`** (the generator did it; this is the independent check, and it needs no node):
```sh
N=$G/network; /srv/src/bft-pinned/build/ubft pos-relayer verify-genesis --plan $N/pos-plan.json --trust-base $N/trust-base.json \
  --shard-conf $N/full-shard-conf.json --contracts-genesis $N/pos-contracts-genesis.json
# genesis assignment 0x… is the full shard configuration's   (it must equal $(cat $N/pos-genesis-assignment.txt) and manifest.pos.genesis_assignment)
```
**Owner keys.** The lane's plan derives each genesis identity's `owner`, `withdrawal` and `payee` addresses from the root node id by hash: addresses nobody holds the key of, so
no identity could top up, exit, withdraw or claim a reward. The package's ceremony instead generates, per identity, three fresh secp256k1 keys (`tn-keygen owners`) and puts
their addresses in `pos-plan.json` (public: the assignment id does not depend on them, `verify-genesis` recomputes from that plan). The keys are in
`$G/pos-owner-keys/identity-<stakingId>/{owner,withdrawal,payee}.key` (0x-prefixed hex, mode 0600, directory 0700), generated at ceremony time, never in `network/`, never mounted into a
container and never committed. Handling is that of `faucet-secrets/` and `funder-secrets/`: private host material; `backup.py` archives the whole generation (mode-0600 archive), so keep the archive
as private as the directory; the section 4 `chown -R 10001` makes them readable only by that uid, so `sudo chown -R "$USER" $G/pos-owner-keys` before use. The owners hold
no balance at genesis (a genesis balance would change the supply the bond accounting is audited against): fund the owner of an identity from the funder account for gas and
bonds when rehearsing, e.g. `cast send OWNER --value 1ether --keystore $G/funder-secrets/keystore.json --password-file $G/funder-secrets/password --rpc-url $R`.
Never from the faucet key: the faucet signer counts its nonce locally, and a transaction sent past it makes claims fail until the signer resyncs (bft-core#1287). Which custody calls each key makes is the contracts' interface, not this package's.
Without `--pos` nothing of this exists.

**Status: the PoS smoke below has not yet been executed on containers** (no Linux images/host yet; the CI probe starts native roots only). Treat everything it lists as untested on a package until its evidence is recorded.
A different id fails with both ids printed; do not start such a package. Start as in section 4. **PoS smoke** (after `docker compose up -d`; the chain RPC is the gateway's, `cast` from
`foundry`; `REG=0xff00000000000000000000000000000000000002`, `CUSTODY` and `ELECTION` are in `network/pos-deployment.json`):
```sh
R=http://127.0.0.1:8545; D=$G/network/pos-deployment.json; CUSTODY=$(jq -r .custody $D); ELECTION=$(jq -r .election $D)
for a in $REG $CUSTODY $ELECTION; do cast code $a --rpc-url $R | wc -c; done                       # all three non-trivial (code is in the genesis)
cast call $REG 'progress()(uint64)' --rpc-url $R; sleep 60; cast call $REG 'progress()(uint64)' --rpc-url $R   # the clock ticks: must rise
cast call $ELECTION 'thresholds()(uint256,uint256)' --rpc-url $R                                   # (cadence rounds, cadence seconds) past the anchors
cast call $REG 'recordCount()(uint64)' --rpc-url $R; cast call $CUSTODY 'recordCursor()(uint64)' --rpc-url $R   # equal: custody has applied every root record
docker compose logs root1 | grep -ci 'revert\|AssignmentNotActive'                                    # 0
```
Expect `progress` to rise while shard heights rise (section 5), `recordCursor == recordCount` after each epoch boundary, and no `AssignmentNotActive` anywhere. The first closure-bearing
epoch boundary needs a handoff (the P85 lane's recovery steps, `scripts/p85-recovery-steps.sh`); this package's CI cannot run it, so the rehearsal does. The CI probe
(`validate-pos.py`, in `testnet-package`) proves what needs no EVM node: the ids agree and a contracts genesis of the base configuration's id is refused naming both, the EVM
genesis carries the contracts' code at the deployed addresses, the deployment file pins the profile's registry code hash, and the four roots start from the generated entrypoints on
the P85 flags and certify rounds. It does **not** start the EVM shard, so it says nothing about the first blocks or the election clock: that is this smoke.

## 5b. Packaged handoff runbook (DRAFT: not run on containers; the rehearsal host proves it)
The P85 lane's handoff (`scripts/p85-recovery-steps.sh`) mapped to this package under arch's ruling: every operator call is made inside ONE
entity's namespace or from the host through files; the one multi-root step (`propose`) is the wrapper. `$G` is the generation, `$UBFT` the pinned host binary, `W=$G/network/handoff`
(host-written, uid 10001, mounted read-only into the nodes; **no key and no authority credential ever goes there**). `X1`... below are `docker compose exec -T <service> ubft ...`.
CI (`validate-handoff.py`) checks that every command and flag below exists in the pinned binary, that the install override renders, and the wrapper's phases on a fake transport.

| # | Step | Where | Command (flags as in the lane) |
|---|---|---|---|
| 0 | Preflight: `docker compose ps` shows every `pod<i> root<i> shard<i> authority<i> ureth<i>` running and nothing restarting; every root reports the same epoch; the election has a reserved result | host + exec | the root's own endpoint from inside that entity's namespace: `POST /api/v1/q3/signers` with `{}` (the wrapper's sidecar, `handoff_ops.DockerTransport.post`) returns `epoch`, `round`, `signedTotal`, `threshold`, `quorum`; `ubft q3 signers --out` writes only the signer list, without the epoch (found by the rehearsal); `cast call $ELECTION 'openResult()(bytes32)'` (non-zero), `'result(bytes32)'` state 1 |
| 1 | Next root trust base, signed by each member's root key | host | `$UBFT trust-base generate --home $W --network-id 3 --epoch E --epoch-start $((E*100000)) --previous-trust-base $G/network/trust-base.json --root-weights w1,w2,... --output-file-name trust-base-epochE.json --node-info $G/validator<i>/root/node-info.json ...`, then `$UBFT trust-base sign --home $G/validator<i>/root --trust-base $W/trust-base-epochE.json` for every member (the host holds the keys: the nodes cannot write `network/`) |
| 2 | EVM context of the prospective assignment (one root) | exec | `X root1 ubft root handoff evm-context --root-rpc http://127.0.0.1:8002 --out /tmp/context.json`; copy out with `exec -T root1 cat /tmp/context.json > $W/context.json` |
| 3 | Proposal, candidate, EVM proofs of possession per member, assemble, submit, finalize. **Deadline:** the Prepare (step 4) must be ordered within 16,384 canonical progress rounds of the result's reservation (`result(bytes32)` progress against the registry's `progress()`), about two hours at the observed ~2.2 rounds per second and longer if root rounds are slower: an attended session's budget, counted from the reservation. Publication and approvals neither reset it nor protect the result, only a root-ordered (live) handoff does; check the remaining budget before starting, and if it is short, wait for the next result and regenerate the result- and attempt-bound material. After that the roots order a RejectResult of the result by themselves (bft-core#857; no operator step), which closes it, and the election reserves a new result at once. The work of a late step 3 is then lost, nothing else | host (chain reads), exec in `authority<i>` (sockets) | `$UBFT pos-relayer proposal --eth-rpc http://127.0.0.1:8545 --pos-deployment $G/network/pos-deployment.json --context $W/context.json --result-id R --node-ids ... --trust-base $G/network/trust-base.json --out-dir $W/proposal`; `pos-relayer candidate`; `X authority<i> ubft pos-relayer sign-pop --candidate ... --authority-socket /authority/operator.sock --authority-credential /authority/operator.cred --out /authority/pop.json` (inputs copied into `validator<i>/auth/`, which only that entity's authority and shard mount); `pos-relayer assemble`; `pos-relayer tx submit-pops` and `tx finalize` with the funded owner key of a genesis identity as `--sender-key` (host; if the public gateway refuses an `eth_*` method the relayer needs, run them in a one-shot container on the validators network with the key mounted read-only) |
| 4 | EVM assignment of the handoff | host | `$UBFT root handoff evm-assemble --context ... --validators ... --identities ... --authorization ... --pops ... --bindings ... --out $W/assignment.json` (a recovery: `--recovery --supersede`) |
| 5 | Candidate (one root is enough) | exec | `X root1 ubft root handoff q3-candidate --next-trust-base /network/handoff/trust-base-epochE.json --next-evm-assignment /network/handoff/assignment.json --root-rpc http://127.0.0.1:8002 --out-dir /tmp/candidate`; copy `candidate.cbor` out to `$W/` |
| 6 | Readiness receipt of EVERY successor entity, in that entity's namespace | exec in the ROOT | `X root<i> ubft root handoff q3-readiness --candidate /network/handoff/candidate.cbor --key-conf /state/keys.json --root-rpc http://127.0.0.1:8002 --shard-rpc http://127.0.0.1:9101 --eth-url http://ureth<i>:8545 --engine-url http://ureth<i>:8551 --jwt-secret /jwt/jwt.hex --execution-genesis-hash ... --execution-code-hash ... --out /tmp/receipt.json`: the root holds the entity's `keys.json`, the shared namespace gives it the shard's loopback RPC, and only THIS entity's Engine JWT is mounted into it (read-only). The pins (`--execution-*`) are the operator's own, from the generation's genesis, never read from the node under test. Copy the receipts to `$W/` |
| 7 | Propose, as ONE plan | host wrapper | `handoff_ops.py propose $G --ubft $UBFT --next-trust-base $W/trust-base-epochE.json --next-evm-assignment $W/assignment.json --readiness-receipts $W/receipt-1.json,... [--q3 for a recovery]`; the log is `$G/handoff/log.jsonl` (request/plan hashes, attempts, and every `intent-refused` with the root's text); a root that refuses an intent because its committed state already plans a LATER attempt (the plan's Prepare lapsed before the intent arrived) makes the wrapper re-plan, any other refusal ends the attempt. A root accepts a late intent for a Prepare of the same plan that is still open (#795: the leader orders the Prepare as soon as it holds the plan, so a slow sequential delivery can reach a validator after it) |
| 8 | Install barrier: back up each root's four stores, then recreate every root into epoch E | host | stop root, `cp -a validator<i>/root validator<i>/root.pre-epoch-E` (all four stores stay in place), `handoff.py install-override $G E`, `docker compose -f compose.yaml -f compose.install-epoch-E.json up -d --force-recreate root<i>` for each; wait for `ubft q3 signers` to report epoch E |
| 9 | Activation record | exec | `X root1 ubft root handoff q3-activation --root-rpc http://127.0.0.1:8002 --epoch E --out /tmp/activation.json` |
| 10 | **Gate: every online validator has activated the root epoch** (the lane waits for it before it advances any authority: `m2_install_epoch`) | host | for each online entity, up to 90 s: `docker compose logs shard<i> 2>&1 | grep -E '"message":"handoff activated","rootEpoch":E,'` must match (the package's logs are JSON; the lane's text format was `msg="handoff activated" rootEpoch=E`). An entity that does not log it within 90 s fails the step: do not advance anyone |
| 11 | The epoch's shard configuration, from a RUNNING root | exec | `X root1 ubft q3 shard-conf --root-rpc http://127.0.0.1:8002 --epoch S --out /tmp/shard-conf-S.json` (S = the shard epoch the handoff activates; the root's derived index answers once the handoff has activated); copy it out to `$W/shard-conf-S.json` (`exec -T root1 cat ...`). This replaces the lane's `go run ./scripts/h3-pdr` over a root's `orchestration.db`, which is no operator command and not in the node image |
| 12 | Authority advance and the node restart, per retained entity | exec + host | stop the shard (`docker compose stop shard<i>`); `X authority<i> ubft signing-authority advance-epoch --operator-socket /authority/operator.sock --operator-credential /authority/operator.cred --trust-base /network/handoff/trust-base-epochE.json --shard-conf /network/handoff/shard-conf-S.json`; `... replace-session --out /authority/client.cred`; `docker compose start shard<i>` (the shard is restarted with the SAME command line: the lane's `start_one_evm_validator` passes the genesis trust base too). Never recreate an authority |
| 13 | Paid work at the new epoch, then the checks | host | a certified paid transaction through the gateway (the lane's `m2_send_paid`); the root epoch, `recordCursor == recordCount` |
| 14 | Abort (manual rehearsal) | host wrapper | `handoff_ops.py abort $G -- --network 3 --old-epoch E-1 --predecessor-body-id ... --attempt A --next-body-id ...` (each root is asked with its own local endpoint, all roots at once because each waits for the committed Abort, which needs a quorum of approvals; results printed per entity). The rehearsal's `pos-abort` stage gets the target from `handoff_ops.py hold` (plan, intents, ONE endorsement, then prints the target), which a rehearsal can use in place of `propose`; run `abort` within the Prepare window (24 root rounds on the default testnet). **After a committed Abort the next attempt needs new approvals:** the possession proofs bind the attempt, so the assignment made for the Aborted attempt is refused ("invalid operator approval", and on the next line of the CLI output "invalid proof of possession"). Repeat steps 0-4 with the context at the new attempt but do NOT submit or finalize again: an Abort before the Freeze does not close the election's result, which stays published and accepts no more proofs. The `pos-abort` stage does exactly this. **After H** (the handoff is committed, the roots still at the old epoch) an Abort that names that handoff is not ordered: each root answers `too late: matching handoff H is committed as record <id> at round <n>; Abort was not ordered` and the command exits 1; no Abort record is committed and no epoch moves, so the install (step 8) proceeds. The target needs the context read before the plan (it answers only while idle), as for the pre-H Abort. The `pos-too-late` stage observed this on a hosted runner (4 roots, rehearsal 40038068832) |
**The install flag is needed for step 8 only.** A plain `docker compose up -d` recreates the roots from `compose.yaml` WITHOUT `--install-handoff-epoch E`, and the rehearsal observed that this is accepted once the epoch is installed: the second handoff's install recreates the roots with `compose.install-epoch-3.json` ONLY (the epoch-2 flag dropped) and they accept that; `pos-restart`/`pos-restart-2` restart them with `start`; and `pos-recreate` recreated root 1 from `compose.yaml` alone after the second handoff (the container's entrypoint has no flag, recorded in `recreate-entrypoint.json`), stopped root 2 so that root 1 was needed for the quorum (4 roots, threshold 3), and the committed rounds advanced at epoch 3 signed by the 3 live roots, with the custody applied (recordCursor == recordCount). Evidence: a hosted runner, one root, unit weights, package only; the host's own reboot/recreate is not covered. Keeping the override file in the command line is harmless and still the safe habit before an install that has not yet completed.
**Host Docker/exec access is operator access to every entity of the generation** (it reads each root key directory in step 1, holds a funded sender key in step 3, execs into every authority and root): restrict it to the operators and keep a record of who ran what (the wrapper's `log.jsonl` is part of that record). That is what a one-host rehearsal means, and what arch's ruling says; production remote management is a different design (authenticated operator RPC, owner decision Q2).
Joiners (item 2 of the plan) are not part of the numbered steps above: a new entity needs a new pod in Compose, its keys, a signing authority enrolled at the SUCCESSOR scope, a restore of its shard node after the Commit and the contracts' registration/bonding/delegation. The rehearsal drives them as stages `pos-joiner` .. `pos-join-signs` (generation `join`, `deploy/testnet/pos_join.py`; a unit-weight joiner, 4 → 5, D = 0.4). Unequal weights are not reachable by decision §42 (see Weights).
Checks the rehearsal records for each step: the command's output, the root epoch after install, `recordCursor == recordCount`, a certified paid transaction at the new epoch, `$G/handoff/log.jsonl`, and the SHA-256 of every artifact as written to `$W/` (`sha256sum $W/*.json $W/candidate.cbor` after steps 1-7: the next trust base, the assignment, the candidate and each receipt; the wrapper already logs the plan request and the plan), as arch's ruling asks.
For arch to confirm together with the `metrics<i>` relay: each root now holds its entity's Engine JWT read-only for the whole of its life, not only for the readiness run (it is the entity's own, the shard already has it).

## 5c. Owner-key operations: bond, exit, claim (PoS profile)
**Status.** Written from the contracts' interface (`unicity-pos-contracts`, `StakeCustody`, `RewardPool`). The rehearsal stage `pos-owner` (`pos_owner.py`, runner run 40063422404 on top of all the PoS stages) has run these on a package: `reward settle` closed intervals up to progress 1,031; the payee of identity 1 claimed half, then the rest, of its credit (257,750,000,000,000,000 wei) to a fresh address, each time the recipient got exactly the amount and the pool paid exactly it; a further claim and a claim by a key without credit reverted `InsufficientCredit`; `requestRetirement` reverted `NotOwner` for a stranger and for the withdrawal key, succeeded for the owner (event `RetirementRequested`) and then reverted `RetirementAlreadyRequested`; a new bond reverted `GenerationClosing`; `mature` of the lot reverted `LotStillReferenced` (the identity is still in the active assignment); the withdrawal address held no credit. **Not yet run:** a successful `mature` and withdrawal claim (the identity has to leave the committee through a handoff and its retirement has to be imported by the roots), a bond that succeeds (the package's `lMax` is 1), and anything on the public network. Runner evidence, not host. Roles, not people: the **owner** key manages an identity (bond, retirement), the **withdrawal** key claims released principal, the **payee** key claims reward credit. The keys are `$G/pos-owner-keys/identity-<stakingId>/{owner,withdrawal,payee}.key` (section 5a); `CUSTODY` and `REWARDS` (`rewardPool`) are in `network/pos-deployment.json`. Use the gateway (`R` below, as in 5a) with `--legacy` for `cast` (the `ubft pos-relayer tx` commands take the execution clients' own RPCs through `--eth-rpc` instead, as the rehearsal does), and fund the key's address first (it holds nothing at genesis).
```sh
R=http://127.0.0.1:8545   # the gateway, as in 5a. The rehearsal signs with `cast mktx` and submits through the gateway itself with X-Forwarded-For (cast cannot set it); do the same if `cast send` is refused
D=$G/network/pos-deployment.json; CUSTODY=$(jq -r .custody $D); REWARDS=$(jq -r .rewardPool $D); K=$G/pos-owner-keys/identity-$ID
cast send $(cast wallet address --private-key $(cat $K/owner.key)) --value 1ether --legacy --private-key <funded-key> --rpc-url $R   # gas and bond value for the owner
```
- **Bond.** `cast send $CUSTODY 'bond(uint64)(uint256)' $ID --value <wei> --private-key $(cat $K/owner.key) --legacy --rpc-url $R` returns the lot id (event `Bonded`). The package's caps are `lMax` 1: a genesis identity has used its one lot, so a second bond reverts `LotCapacity`; a new lot is possible only after `requestRetirement` and the maturity of every old lot (then a new generation opens). Other reverts: `ZeroValue` (no value), `NotOwner` (not the owner key), `GenerationClosing`.
- **Declare an exit.** `cast send $CUSTODY 'requestRetirement(uint64)' $ID --private-key $(cat $K/owner.key) --legacy --rpc-url $R`. It stops new lots and future primary eligibility and releases nothing (`NoOpenLots` if nothing is bonded, `RetirementAlreadyRequested` the second time). The identity's lots are read with `cast call $CUSTODY 'generationLots(uint64,uint64)(uint256[])' $ID 1 --rpc-url $R` (generation 1 for a genesis identity).
- **Withdraw.** Principal is released in two steps. (1) Once the root has imported the retirement (`recordCursor == recordCount`) and the round and UC-time gates have passed, anyone calls `cast send $CUSTODY 'mature(uint256[])' '[<lot-id>]' ...`; it credits the identity's withdrawal address. It reverts with the named gate that has not been met (`RetirementNotImported`, `RoundGateNotMet`, `TimeGateNotMet`, `EvidenceHoldPending`, `LotStillReferenced`, `RecordsPending`): wait and retry. (2) The withdrawal key claims: `cast send $CUSTODY 'claim(uint256,address)' <wei> <to> --private-key $(cat $K/withdrawal.key) --legacy --rpc-url $R` (`InsufficientCredit` above its credit). The withdrawal credit is read with `cast call $CUSTODY 'credit(address)(uint256)' <withdrawal-address>`.
- **Rewards.** Anyone closes the next interval: `cast send $REWARDS 'closeInterval()' --legacy ...` (or `ubft pos-relayer tx reward settle`); it reverts `NothingToDo` when none is due and `NotCaughtUp` while the custody or pool has unread root records. While an election result is open (a reserved candidate not yet acknowledged) the tail closes only up to the progress at which the candidate was reserved (contracts#72); the rest closes when the session resolves. The payee claims: `ubft pos-relayer tx reward claim --amount-wei <wei> --to <address> --sender-key $K/payee.key ...` (the same flags as the rehearsal's relayer, see `rehearse.py`) or `cast send $REWARDS 'claim(uint256,address)' <wei> <to> --private-key $(cat $K/payee.key) --legacy`. Credits are `cast call $REWARDS 'credits(address)(uint256)' <payee>`; the pool's funded balance is `available()`. `fund()` (payable, anyone) adds to the pool.

## 6. Routine operations
In a new shell, first: `G=/srv/testnet/tn-…; cd $G && SERVICES=$(docker compose config --services | sed '/^authority/d')`.

**Restart one validator (authority stays live).** Success: the shard logs `execution journal restored`, then new
`certificate admitted` lines, and the other shards never stop advancing.
```sh
docker compose restart ureth2 root2 shard2 && docker compose logs --since 5m shard2 | grep -E 'journal restored|certificate admitted'
docker compose exec -T authority2 ubft signing-authority status --operator-socket /authority/operator.sock \
  --operator-credential /authority/operator.cred | jq '{generation,reservedRound,faulted,keyLost}'   # same generation, higher round
```

**Backup and restore (whole generation).** Stop public routing first. `backup` stops every non-authority service;
restore works only while the authorities have not signed since. To resume instead, `docker compose up -d $SERVICES` in `$G`.
Copy the archive **and its `.sha256` sidecar** off host (restore refuses without it). After a restore, operate only from
the restored directory (same Compose project, authority mounts under the old `$G`); never delete `$G` while its authorities run.
```sh
sudo env PATH="$PATH" python3 /srv/src/pkg/deploy/testnet/backup.py backup $G /srv/backups/$(basename $G).tar.gz
#   -> "Non-authority services stopped; authorities MUST stay live. SHA256: ..."
sudo env PATH="$PATH" python3 /srv/src/pkg/deploy/testnet/backup.py restore /srv/testnet/tn-restored \
  /srv/backups/$(basename $G).tar.gz --live-generation $G     # -> "Restored offline. ..."
sudo chown -R 10001:10001 /srv/testnet/tn-restored && cd /srv/testnet/tn-restored && docker compose up -d $SERVICES
```

**Not yet supported in the container stack (record as such, do not improvise):** coupled validator rotation,
operator Abort of a rotation attempt, and archive restore of a *single* validator. No tooling creates a successor
pod. Native procedures: rotation [H6 §1](../h6/scenarios.md#1-coupled-key-rotation-joiners-stalled-successors-and-supersession-h3)
and [H3](../h3-evm-assignment-runbook.md), Abort [H6 §6](../h6/scenarios.md#6-abort-before-and-after-h)
and [root-handoff-abort.md](../root-handoff-abort.md), restore [M2 §3](../m2-runbook.md#3-replace-a-validator-after-complete-disk-loss); H6 is validated on macOS x86_64 only.

**Turnover policy (PoS election profile).** Normal handoffs should replace only a small subset of validators.
The election measures normalized L1 weight distance `D = Σ|newWeight/newTotal − oldWeight/oldTotal|`;
`D/2` is total variation, and replacing k of n unit-weight members with new identities gives `D = 2k/n`.
The production default `D <= 1/4` is a conservative safety recommendation, not a fixed protocol rule;
the testnet PoS profile uses `D <= 1/2`. The configured distance gate and other continuity checks remain enforced;
no additional headcount-turnover gate is introduced. Emergency supersession to the exact authorized recovery
committee K exists in PoA and PoS and must be rehearsed on testnet; it is not routine turnover.

## 7. Reset to a fresh genesis (destroys all assets)
Stop nginx routing; take a backup for evidence if wanted. This deletes the old generation, keys and balances.
```sh
sudo env PATH="$PATH" python3 /srv/src/pkg/deploy/testnet/reset.py --old $G --lose-all-assets -- --out /srv/testnet/tn-NEWNAME \
  --validators 4 --chain-id 31337 --ubft /srv/src/bft-pinned/build/ubft --b1genesis /srv/src/bft-pinned/build/b1genesis \
  --keygen /srv/src/pkg/build/tn-keygen --captcha-sitekey SITE_KEY --captcha-secret-file /srv/secrets/hcaptcha-secret
```
Success: `Old balances, transactions and keys destroyed. ...`. Start and verify as in sections 4–5; require a new
block-zero hash and faucet address. The old pin must get 409 (checked before the captcha); then announce the reset:
`curl -s -XPOST http://127.0.0.1:8088/api/claim -d "{\"address\":\"0x$(printf %040d 1)\",\"chain_id\":31337,\"genesis_hash\":\"$(jq -r .genesis_hash $G.retired-manifest.json)\"}"`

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
| Every public client gets 429 `rate limit` | nginx is not the trusted proxy peer (172.30.88.1 faucet, 172.30.89.1 rpc), so all clients share one bucket: fix the peer. |
| `Pool overlaps with other one on this address space` | 172.30.88/89.0/24 in use: free them (the subnets are fixed in generate.py). |
| Handoff or archive-restore refusals | See the [H6 table](../h6/evidence.md#refusals-stop-at-the-first-unexplained-one). |
| `400 invalid proxy address` from the gateway, `tester-check.py` exit 2 | The request did not come from the trusted proxy; see the note at the start of §5. |
| `FileNotFoundError: ... 'go'` although the images were built in a container | The host needs `go` too (`generate.py` runs `go version -m`): install the Go 1.27.4 tarball and link it into `/usr/local/bin`. |
| `observe.py` alerts every minute `signer has no container` and `the faucet /healthz answered 503` | The rehearsal never starts the faucet signer (no hCaptcha key); start `observe.py` with `--no-faucet` for a package without it. |

### 8a. A shard's request is lost at every root, or certification does not progress (bft-core#976)

Nothing at the roots replays a shard request after every root that held it (the per-validator buffer, the retained aggregated request, the leader's buffer: all in memory) has restarted or been replaced, and nothing detects the loss. What recovers the shard, when the **premises** hold, is the roots' own T2 timer, which does not depend on a request: a repeat of the shard's last input record is certified from `u + floor(T2 / (block rate / 2)) + 1` root rounds after the shard's last certificate `u`, and the shard then builds and sends a **new** request. The original signed request is not delivered: a repeat supersedes its authorization. The shard's unchanged re-send (on a duplicate of the certificate it holds, for example after the 30 s inactivity handshake) is a second path (T2 is 20 s on a package paced to 10 s blocks, 5 s unpaced: see §4) with its own limits: at most 10 re-sends, at least 5 s apart, to the same two ingress roots; 30 s is an inactivity threshold polled every 5 s, not a delivery deadline.

**Premises:** a responsive root quorum, a live shard leader and shard quorum, a working executor and subscription, and reachable ingress roots. No finite bound holds when they do not (the default root timeout is 3 s and several turns can be missed, quorum loss halts advancement, a pending change or configuration switch suppresses T2 proposals, and the first proposal of a recovery run carries no repeat). Account for the recovery as `time to an eligible repeat proposal + its commit + shard delivery, application and fresh-request acceptance (R) + the fresh request's certification`; R was measured on the package at about 1 s only on successful cycles, and #886 records cycles with a paused next shard leader where no fresh request came.

**What the shard reports** (in memory, reset by a restart; thresholds are operational, not a T2 deadline; set `PendingWarnAfter` negative to silence the warning):
- `shardnode.request.outstanding_age` (s): time since the first submission of the pending request on the certificate the shard still holds; zero when none is pending. A re-send does not restart it; a certificate that advances the round, or a repeat, retires it.
- `shardnode.uc.consecutive_repeats`: repeats accepted since the last non-repeat certificate.
- `shardnode.certification.no_progress_age` (s): time since the last non-repeat certificate while work remains. Rebuilt attempts do not reset it.
- A warning `certification work has not progressed` (once per minute) when either age passes 60 s or 3 repeats follow each other.

A rising `no_progress_age` with repeats is a shard that is rebuilding without being certified: check the roots' quorum and the shard leader first, not the request.

## 9. Rehearsal evidence to record
- Operator name, date, this guide's commit, host specs, Docker/Compose versions, `images.json`, `manifest.json`.
- Every command with its output and exit code; UTC timestamps; `docker compose ps` before/after each operation.
- Section 5: identity check, certified heights twice, claim and transfer hashes, receipt, certified height.
- Section 6: restart log lines and authority status before/after, backup SHA-256, then section 5 after restore.
- Section 7: old/new block-zero hashes and faucet addresses, old pin 409, then section 5 on the new generation.
- 24 h observation: certified heights, restarts, disk/RAM each minute; any stall, its duration and recovery.
- Rotation, Abort and single-validator restore as **not supported here** unless done via the H6 lanes.
- Every documentation defect: where you were stuck, what you guessed, what worked. Publish only public output:
  never keystores, `aggregator/keys.json`, credentials, `docker inspect` output or private state.
