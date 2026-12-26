# Single-server PoA testnet package (TN-OPS groundwork)

Read [NOTICE.txt](NOTICE.txt) before using this network. All test UCT and other
assets are disposable. This package supports #434 and the deployment/reset part
of #432; it does not close either issue. The bare-metal server, DNS and
hCaptcha credentials are supplied by the deployment, not by this package. No public deployment,
independent second-operator rehearsal or production readiness is claimed.

Each validator entity is a **four-container pod**: root, paired ureth, shard,
signing authority. Separate containers give each process bounded resources,
observable logs and independent restarts without a custom process supervisor.
Each pod has separate root/shard/authority keys, Engine JWT, journals and archive.
The shard archive keeps one file per block under `archive/records/<hh>/` since #1049; a node migrates the directory-per-block
layout of an earlier binary by itself, records readable throughout. **Do not roll a migrated archive back to a binary (or an
`h4-restore-pin`) from before #1049**: it reads only the directory layout, so every packed record is missing to it.
Handoff bundles live in the shard archive's `bundles/` directory since #1053. A shard node or an `h4-restore-pin` from before #1053
looks for them only in the archive directory itself: rolled back to one, a node does not see (or republish) the bundles written since, and
`h4-restore-pin` needs `H4_RESTORE_BODY_IDS` for their epochs.
Only its shard and authority share the authority directory/Unix sockets. Operator
credentials are privileged host material; these pods are not a hostile-container
security boundary. Never mount one validator's private directory into another.
Authority keys exist only in process memory by protocol design. Authorities use
`restart: no`; all other services use `unless-stopped`. Restarting an authority
changes its key and requires a separately authorized validator replacement. The
generator enrolls keys inside the long-lived Docker authorities, never in a
throwaway init process. Full host/daemon loss requires a fresh testnet reset.

**ureth's node key (bft-core#1148).** The execution client signs nothing (block seals are verified, not made, by it; the EVM signing
key is the signing authority's), but it has one key of its own: its devp2p node key, its RLPx peer id. The generator (and `joiner.py prepare`,
`remote_joiner.py init`) makes it once as `validator<N>/ureth-key/p2p-secret` (directory 0700, file 0600, UID 10001), outside the data
directory `validator<N>/ureth`, and mounts it read-only into `ureth<N>` only (`--p2p-secret-key /ureth-key/p2p-secret`). It is kept across
restarts, `up --force-recreate`, image upgrades and a cold restore that empties `validator<N>/ureth`. A preflight in the service's entrypoint
refuses to start when the file is missing, empty, unreadable or not a regular file (a symbolic link is refused) (exit 78, "refusing to start under a new identity"): ureth then restart-loops with that
message instead of making a new key. Restore the file from the generation's backup (backup.py archives it); never create a new one in its
place for a running generation. A repeated `remote_joiner.py init` likewise refuses a lost key once the entity was initialized with one (`urethKeyCreated` in its `state.json`, or a `compose.json` that mounts it). Generations made before #1148 keep reth's default: `validator<N>/ureth/discovery-secret`, made by reth on the
first start (0644) and made again, silently, whenever the data directory is emptied. The Engine JWT (`validator<N>/jwt/jwt.hex`) is the one
secret ureth shares, by design and only within its entity: the HMAC secret of its shard node's Engine API calls (the root reads it too, for
q3-readiness).
The one aggregator is aggregator-go (owner decision 40): partition 7, one full-range
shard, a single instance without high availability, its state in a single-node
MongoDB replica set (`mongo` service, pinned image, no authentication, on its own
internal network that only validator 1's namespace joins, data in `<generation>/mongo`). It runs in validator 1's network namespace, because it reads
the trust bases of later root epochs from root 1's loopback-only operator endpoint.
The package sets `COMMITMENT_COUNT_ENABLED=false` so `get_block_height` returns
only `blockNumber`. Java SDK versions 1.4.0–1.4.2 and 3.0.1 reject the extra
`commitments` field.

**The aggregator partition has no `proof_type`:** aggregator-go sends no SMT
consistency proof, so the root checks only the aggregator's signature (one signer),
not its SMT root transitions; rugregator's `aggregator_rsmt_v1` check is not in this
package. EVM is partition 8/full range. This is PoA with profile-2 authenticated history,
the single B1 registry (permanent layout, one `ubft engine-api b1-profile` shared by genesis, ureth and the shard nodes) and no bridge or staking allocation. The registry bytecode and
engine protocol are supplied by the pinned BFT/ureth builds.

The generated `compose.yaml` is JSON (valid YAML), default N=4, configurable N=3..16 (the registry's committee ceiling; a PoS generation is further limited to the election cap, 6).
All services have CPU/memory/PID limits, explicit restart policies, read-only root filesystems
and bounded Docker JSON logs (30 MiB/service). Each pod caps memory at about 9.8 GiB (including the root's 6 GiB memory limit and the shard node's 2 GiB, which also covers the kernel cache of its archive tree, #1018:
a record is one file since #1049, measured at 1.05 inodes and about 3 KB of slab per archived block (13 inodes and about 20 KB in the
directory layout before it), so at about 2800 blocks/h the archive slab reaches 1.4 GB after 7 days if the kernel never reclaims it; a node
started on an archive an earlier binary wrote migrates it in the background, giving back about 17 KB per block;
the observer's memory alert below is the early warning,
plus the execution client, authority, 16 MiB namespace holder and 64 MiB metrics relay, with another 256 MiB per pod in VR mode); shared services cap another 2.375 GiB, approximately **41.7 GiB for N=4** and
**31.9 GiB for N=3**, plus Docker/OS/page cache/build overhead. Plan at least 48 GiB
server RAM (each root has a combined memory and swap limit of 8 GiB), 8 cores, 100 GiB initial SSD and off-host backup space; these are initial
planning budgets, not measured capacity. Each root node gets `--root-cpus` CPUs (default 2: its per-round work grows with the epoch count, and
at 0.5 the staging roots were throttled after 34 handoffs). The default container memory budgets exceed the shared 16 GiB development Mac. Never build Rust while rehearsing the cluster.
Monitor disks: retention bounds metrics/logs but does not bound chain databases.

Only public RPC (8545), faucet (8088) and Prometheus (9090) bind **host loopback** (`generate.py --port-offset N` adds N to all three, so a second generation can share the host; lane slots use 1000 per slot, docs/lane-slots.md). Tools acting on a generation derive these ports from its `compose.yaml`; `TN_PUBLIC_RPC` and `TN_FAUCET`, when set, must name the same generation's addresses.
No root admin, shard admin, authority or Engine endpoint has a published port.
The validator network is internal (each ureth serves `eth,net,web3,debug` there: the shard node needs `debug_getRawHeader`; the public gateway allow-lists methods and has no `debug_*`). The faucet's isolated signer has Internet
access for hCaptcha but cannot reach validators; only its relay bridges networks.
RPC permits an explicit public method list, no batches, bodies <=16 KiB except
`eth_sendRawTransaction`, `eth_call` and `eth_estimateGas` (<=4.5 MiB, so a
bridge redemption up to the 2 MiB envelope fits as hex, and so do the call and
the estimate a wallet makes on it first; at most two such bodies at once), eight
concurrent upstream jobs, five-second client read timeout, ten requests/IP/second,
100 requests/second overall and bounded client bookkeeping. The same gateway
serves the aggregator's JSON-RPC on `POST /aggregator` (the SDK's methods only,
bodies <=64 KiB) and its trust-base pages on `GET /api/v1/trustbases`, with their
own limit of ten requests/IP/second and 50/second overall; no authentication. Expensive log scans,
trace/debug and signing methods are excluded. `eth_call`/estimate run under these
limits and a shared nine-second upstream budget. The public gateway checks chain
ID and genesis on each backend it uses. Bridge preflight calls start on the
healthiest backend with the remaining budget, up to eight seconds for the
method itself. For `latest` reads, including omitted state tags and
`eth_blockNumber`, and for pending nonces, the gateway tries the highest
sampled head first. One reader probes healthy validators in parallel for up to
250 ms. Readers share the sample for 120 ms. Failed probes start the usual
five-second cooldown. With three or more replies, a lone tip more than two
blocks ahead goes last. A receipt, block or height served within two blocks
of another validator's tip sets a local floor for up to five seconds. If no
healthy sampled peer covers it, the gateway refreshes once before falling back.
Other gateway processes can lag by a sample. Pending pools can differ even at
the same height. A code 3 execution revert on a call or estimate allows only
same-height retries, so a false revert from a lone leader can still surface.
Other errors allow fallback to a healthy node that may be behind.
For reads that require an exact state, specify the receipt block.
The gateway checks block coverage for logs, receipts by number or hash, and seal companions.
`/healthz` is ready when a pinned backend serves a valid head. The gateway
broadcasts transactions to reachable, pinned validators within the budget. One
acceptance returns the transaction hash immediately while bounded delivery to
the remaining validators continues. The gateway allows four active broadcasts,
at most two from large requests, including those finishing in the background.
Resubmitting the same signed bytes also returns that hash when a backend can
find that exact transaction in its pool or chain. If the gateway cannot confirm
acceptance, it returns HTTP 503. Check the transaction hash before retrying the
same signed bytes.

## Incumbent public P2P

For a new VR generation, pass `--public-p2p-ip <host-public-ipv4>` to
`generate.py` before the authority ceremony. The address must be assigned
to the Docker host. Each validator pod publishes its root TCP port
(`26662 + validator index - 1 + port offset`) and shard TCP port
(`28111 + validator index - 1 + port offset`) on that address. The root
and shard announce the same endpoints, and the release exporter checks
the running Docker bindings before putting them in the peer lists. The
operator and execution APIs in each pod continue to bind loopback.

Treat the pod that owns the namespace as part of the authority lifetime.
Docker sets port bindings at container creation. Changing them on an
existing generation requires replacing the namespace owner, and a
running authority keeps using the namespace it started in. In particular,
the authorities enrolled in `tn-public-20261122` require their original
namespaces and loopback execution clients. Apply Docker-managed publishing
from generation creation until a live migration has been rehearsed with
authority continuity.

## Build artifacts on Linux

Use the compatible exact source revisions in [pins.json](pins.json), including the
ureth and aggregator already exercised by [H6](../../docs/operations/h6/README.md)
and the [faucet evidence](faucet/evidence/README.md). The BFT pin includes the merged
faucet. Fetch three separate clean source checkouts at those commits; never use
`main`, a moving tag or the old fake-executor `deploy/local/docker-compose.evm.yml` for this stack.
Build on Debian 12/bookworm (the runtime ABI); building on a newer glibc host
can produce incompatible ELF files. Build requirements and Go/Rust versions are in [the operator guide](../../docs/operations/testnet/OPERATOR.md#2-prerequisites).
Linux packaging is new groundwork; H6's native macOS evidence does not validate it.

From this PR's repository root, on the target Linux build host:

```sh
python3 deploy/testnet/build-images.py \
  --bft-source /srv/src/bft-pinned \
  --ureth-source /srv/src/ureth-pinned \
  --aggregator-go-source /srv/src/aggregator-go-pinned
python3 deploy/testnet/check_release_cpu.py /srv/src/bft-pinned /srv/src/ureth-pinned
go build -o build/tn-keygen ./deploy/testnet/keygen
```

The Linux amd64 build uses the default x86-64 compiler targets and portable blst.
The [operator build](../../docs/operations/testnet/OPERATOR.md#2-prerequisites) and each fresh build in
`testnet-rehearsal` run the node binaries, the static handoff CLI and the
pinned Foundry `cast` under QEMU Nehalem. This includes
a genesis hash check and a KZG point evaluation through the node's RPC.

The builder reuses `make build`, `cargo build --locked` (ureth), `go build` with cgo (aggregator-go) and the existing faucet
Dockerfiles. It checks clean source revisions, builds Linux ELF binaries and
checks their `--help` inside the runtime image. Exact base-image digests are pinned;
OS package installation is resolved at build time. `artifacts/images.json` records
source pins, binary hashes and immutable **final local image IDs**, so subsequent
starts/restores cannot silently change even if a builder tag is reassigned.
Preserve this manifest and export these images with `docker save`; transfer/load
them on the server and backup host. Local image IDs require image loading on a
new host; this package does not assume a registry publication or signing service.
Keep the PR checkout used for packaging too. Do not use CI fixture image IDs.

The optional upstream-facing aggregator is an exception to the merge-commit
pin policy. `pins.json` retains the single-parent `aggregator-go-upstream`
revision `12ab9074b02dedf39b90b0bb49829ac77fb2da68` for
`build-images.py --aggregator-variant upstream` and
`generate.py --utb-aggregator upstream`. The nine-stage release rehearsal
qualified the default integration aggregator at the #24 merge. Replacing the
exception requires a merged upstream-facing build and rehearsal evidence for
that variant. [Release evidence](evidence/release-manifest.md)

## Generate and deploy (second operator)

Run with Bash `set -eo pipefail`. Use a dedicated private state parent outside the
checkout. Use generation directory names beginning `tn-`. On a shared local
machine take `../briefs/devnet-lock.sh tnops <command...>` around any full rehearsal;
the lock releases on exit. Do not remove a live lock or run alongside its owner.

```sh
umask 077
sudo -E python3 deploy/testnet/generate.py --out /srv/testnet/tn-20261007 \
  --validators 4 --chain-id 31337 --first-generation \
  --ubft /srv/src/bft-pinned/build/ubft \
  --captcha-sitekey YOUR_SITE_KEY \
  --captcha-secret-file /srv/secrets/hcaptcha-secret
sudo chown -R 10001:10001 /srv/testnet/tn-20261007
# Check the host clock before starting the remaining services. Leave authorities running.
sudo python3 deploy/testnet/start_generation.py /srv/testnet/tn-20261007
cd /srv/testnet/tn-20261007
docker compose ps
curl --fail http://127.0.0.1:8545/healthz
curl --fail http://127.0.0.1:8088/healthz
```

For a fresh launch, compare the summary's certified start (manifest
`genesis_uc_time`, Unix seconds) with the host clock. The start command and
rehearsal refuse a start more than 5 seconds ahead. Check clock synchronization
on the generator and validators before retrying ([time synchronisation](../../docs/operations/validator-handbook.md#time-synchronisation)). Shard nodes only warn about skew, at most
once per minute while the first import waits for certified UC time to catch up.
A local clock check never blocks startup or recovery.

The generator must run as host root on Linux to assign UID 10001 ownership;
containers run without root privileges. Never run `docker compose down`,
`restart authorityN`, `up --force-recreate`, or reboot on a network you intend to
keep. If generation fails after authorities start, keep ingress closed, inspect
the error, then deliberately `docker compose down` and discard that incomplete
generation before retrying a new name.

Generator initializes and signs the trust base using ubft, enrolls independent
signing authorities using existing CLI commands, finalizes the B1 genesis (verified against an independent `b1genesis --verify` regeneration before anything starts) and
funds **only two random dedicated accounts**: the faucet account (`--faucet-balance`,
paid out only by the faucet signer) and the funder account (`--funder-balance`, default
5,000 UCT, `funder-secrets/`, `funder_address` in the manifest), which signs every transfer
the package's tools make (rehearsals, owner top-ups, joins, the bridge deployment). Never
send from the faucet key outside the signer: the signer counts its nonce locally, and a
foreign transaction leaves it stale (bft-core#1287). Their V3
keystores and random passwords stay in private files. It creates no known Hardhat
allocation. Engine JWTs and reset entropy are fresh. The printed block-zero hash
is derived by ubft from the finalized genesis, not its file SHA-256. It writes that
identity directly into the faucet config and public manifest. Verify every node's
`eth_chainId` and `eth_getBlockByNumber("0x0", false)` against the manifest before
opening routing. On Linux `docker compose exec ureth1 ...` has no curl; use a
trusted client container joined to the project's internal validator network, or
`docker compose exec rpc python3 -c` with urllib. Never publish Engine/admin ports
to make verification easier. Startup races retry through restart policies;
persistent restart loops are failures, not readiness.

Configure host nginx with [nginx.conf.example](nginx.conf.example) and the
[faucet nginx example](faucet/nginx.conf.example). Set the RPC example's chain
ID from `manifest.json` to publish `/rpc/<chain-id>`. Provide real names and TLS
certificates, run `nginx -t`, then reload. Only open host TCP 443 (80 for certificate
renewal if needed), with SSH restricted to operators. Do not publish 8545/8088/9090.
The bridged faucet and edge subnets (`--faucet-subnet`, `--edge-subnet`; default
172.30.88.0/24 and 172.30.89.0/24) must be unused: generate.py refuses, before any key
exists, a subnet that overlaps any Docker network on the host, including a stopped
generation's. Give a second generation on the same host other subnets. Verify Docker's
actual proxy socket peer: the faucet guard trusts only the faucet network's first address,
the RPC gateway only the edge network's (the manifest's
`networks`); nginx must overwrite X-Forwarded-For. Adjust the exact peer config deliberately if
the host differs. Never disable hCaptcha publicly. Publish NOTICE.txt, the current
chain/genesis manifest, wallet setup, status URL and the incident-owner role's reporting channel.
[TESTER.md](../../docs/operations/testnet/TESTER.md#public-testnet-current-generation) gives the current public network identity, wallet setup and read-only endpoint check. Test value only.

Use a fresh external wallet pinned to the generated chain ID/genesis. Claim test
UCT via the faucet, wait for a successful receipt, then submit a signed native
transfer through `https://rpc.<domain>/`. Record hash, successful receipt, block
hash and certified shard head. Gateway responses alone do not prove certification.
Reject old genesis wallet pins, signing/admin/Engine methods, batches, malformed
JSON, >16 KiB bodies (other than raw transactions) and burst traffic. Capture 400/429 results and verify ordinary
RPC still responds afterwards. A raw externally signed transaction must enter
**all** paired mempools; the RPC relay handles that fanout.

## One public host name (staging)

The faucet's settings are generator options: `--faucet-payout` (UCT per claim, default
200), `--faucet-balance` (the faucet account's genesis balance, default 50,000 UCT),
`--faucet-daily-claims` (default 50) and `--faucet-per-ip-limit` (off by default; see
[faucet/README.md](faucet/README.md)). The manifest records them under `faucet`.

A public generation behind one name (e.g. pos.staging.unicity.network):

```
generate.py --out /srv/testnet/tn-NAME ... --pos --utb [--faucet-subnet A --edge-subnet B]
rehearse.py --generation G --evidence E --stages up,identity,first-tx,pos-smoke
bridge/nb2/deploy_nb2.py G --nb2-evidence BIN   # the NB2 v1.1 graph (bridge/README.md)
docker compose -f G/compose.yaml --project-directory G up -d --no-deps signer
public_routes.py G --hostname NAME [--web-root /var/www/pos-staging]
```

`public_routes.py` writes `G/public/nginx/{zones,routes}.conf` (/rpc/<chain-id>, /rpc, /aggregator,
/api/v1/trustbases, /faucet/ with /api/network and /api/claim, /demo/, /release/); its docstring has
the install steps. Publishing the native bridge v2 files (`G/bridge/nb2/public/`) is
bft-core#1178; the protocol 6/7 bridge's /lockproof/ and /bridge/ routes were removed with
it (#1139). Rehearse on loopback before installing the routes.

### Public testnet regeneration

Reserve slot 0 for the fixed host ports and a separate offset slot for the
join rehearsal. Use the exact node and bridge source pins and record the image
IDs, the execution genesis hash and the signed trust-base genesis EntryID. Run
the fifth-validator rehearsal before handing over the public four-member
generation. The public VR/P85 profile requires the verified VR deployment and
genesis identities. Track the Compose integration and NB2 continuation deploy
steps in [#1277](https://github.com/ristik/bft-core/issues/1277) and
[#1278](https://github.com/ristik/bft-core/issues/1278).

Use `public_routes.py --release-source RELEASE_DIR` to verify and stage the
regular artifacts listed in the operator release's `SHA256SUMS`. Install the
resulting `OUT/release/` under the web root. Include the files required by the
[validator handbook](../../docs/operations/validator-handbook.md), the generation
manifest, and the NB2 release and trust files. Check the digests before copying.
Keep the faucet credential as a file mount readable by the container UID. Run
the route tests on loopback before the owner opens ingress.

#### Retired root keys (#1297)

A root key signs one root history only. Post-term evidence charges a seal from
its signed bytes, which bind the network N but not the root genesis, so a key
reused in the next generation could be charged for seals of the old one
([D5 §2.1](../../docs/design/d5-accountability-retirement-inbox.md#21-post-term-seal-offence-1297)).

`generate.py` refuses to run without the prior generation's retired-key
inventory. The only exception is `--first-generation` for a history with no
predecessor. The inventory is cumulative:

- **The signed history.** This is the key list of the prior generation's
  verified UTB history. It covers every epoch's committee, including the keys
  that joined or rotated after genesis.
- **The inherited list.** This is the prior generation's own published
  `retired-root-keys.json`, if it has one.

The new generation publishes the union as `network/retired-root-keys.json`.
The release ships it, and `joiner.py`, `pos_join.py`, `remote_joiner.py` and
`ubft validator apply` and `rotate` refuse any key on it by default.

In this historical regeneration example, the prior generation was `tn-public-20261126` on the dev server under
`~/public-testnet-20261126`. Read it only through its public gateway (127.0.0.1:9545
behind the proxy) and its published release. No private key leaves the server,
and nothing there is written:

```sh
PRIOR=~/public-testnet-20261126/release
ubft trust-base utb-verify --url http://127.0.0.1:9545 --forwarded-for 203.0.113.10 \
  --utb-genesis-id "$(cat $PRIOR/utb-genesis.id)" \
  --save-bundle prior-utb.cbor --keys-out prior-utb-keys.json
# prints: ok: epochs 1..N, tip 0x...
sudo -E python3 deploy/testnet/generate.py --out /srv/testnet/tn-NEXT ... \
  --prior-generation prior-utb-keys.json \
  $( [ -f $PRIOR/retired-root-keys.json ] && echo --prior-generation $PRIOR/retired-root-keys.json )
```

`tn-public-20261126` predates the list, so its signed history is the whole
inventory.

On a shared dev server, the generator checks each public generation under
`/srv/testnet`, the configured generations root, and the final output's parent.
It verifies the signed UTB history against the live manifest pin, reads the
running roots for the latest installed epoch, and checks the pinned retired
list digest. Run the pre-pass and final ceremony with access to the live
public generation metadata and the local Docker daemon. At least one root
must answer, and only a root confirmed stopped whose signing key has left
the latest verified committee may be skipped. Incomplete history or a
missing pinned list stops the ceremony. The static release cannot establish
the latest installed epoch.

The generator derives each candidate public key from its node home and
compares it with the verified inventory before signing the genesis trust
base. This also covers private runs using `--first-generation`.

Private generations reserve a Unicity network ID from 5–23 on the generation
host, excluding the verified public histories. The pre-pass reserves the ID
before generating keys, and the final pass checks the same reservation. Keep
the generation and its pre-pass on the same host and generations root. The
pool reuses IDs once the generation and its pre-pass key home are removed.
The public testnet keeps network ID 3. The EVM chain ID is independent.

### Governed release inputs

Use three clean reviewed checkouts to refresh provisional pins from the repository root.
Keep the legacy bridge contracts pin separate from the VR composer.

```sh
python3 deploy/testnet/repin_governed.py --bft /path/to/binary-source --contracts /path/to/vr-contracts --ureth /path/to/ureth
```

Add `--check` to verify without writing. Review and remeasure any runtime change before refreshing.
The script checks the shared corpus, SealRegistry artifacts and all three VR hook fixtures.
It tracks both issuer calibrations in the governed manifest. When an unchanged host
gets a new merge commit, it updates their release scopes and recomputes their hashes.
Use the new SHA-256 values for issuer admission. A host source change requires separate review.
Build ubft and b1genesis at the BFT source pin before committing the package pins.
For the five-seat example add `--utb --vr-pos --governed-genesis --quality-profile 1 --validators 5
--quality-genesis-units 20000,20000,20000,10001,9999` to the ceremony with the independent
standing measurement and the pinned VR checkout. Each input unit funds 100 UCT, the minimum
bond. Votes use 10 UCT increments up to 200 UCT. The initial minimum top-up is 1 UCT.
Set `FOUNDRY_BIN` to an absolute Foundry
bin directory if the system PATH excludes it. The default pairs are 600 rounds and 1200
UC seconds each. Override both using `--pos-cadence-rounds` and `--pos-cadence-seconds`
for a compressed private trial. The genesis planner reports whether each validator can be
removed on its own if silent, assuming healthy peers and no applicants. Warnings are advisory.

The release includes `network/governed-genesis.json` with source pins, contract code and
layout hashes, gas reservations, protocol, clocks and public file digests. The enclosing
manifest pins its SHA-256. Offline validation repeats deterministic generation with the
same signed inputs. Fresh ceremonies always obtain new keys. Pass `--offline-ureth /path/to/unicity-reth`
to compare the independently initialized block hash without starting a node.
The optional `--export-execution-fixture` writes seven checked public execution files into
a new private sibling directory suffixed `-execution`. It never exports authority, operator
or node homes.

The governed public release carries `vr-input.json`, `funded-accounts.json` and
`vr-hook-measurement-fresh.json` with the deployment. After verifying the release
checksums, run the full registry check from `deploy/testnet` with the pinned
`ubft` and unpacked release directory. No operator home is required.

```sh
python3 -B - /path/to/ubft /path/to/release <<'PYTHON'
import json, sys, tempfile
from pathlib import Path
import vr_genesis
ubft, release = map(Path, sys.argv[1:])
generation = json.loads((release/'manifest.json').read_bytes())['generation']
with tempfile.TemporaryDirectory() as tmp:
    result = Path(tmp)/'vr-deployment.json'
    vr_genesis.verify_compose_pos(ubft.resolve(), release.resolve(), generation, output=result)
    if result.read_bytes() != (release/'vr-deployment.json').read_bytes():
        raise SystemExit('verified deployment differs from release')
print('Registry deployment verified')
PYTHON
```

### Checkpoint voting

For a checkpoint-voting package, run `--prepare-only --prepare-for "$GEN"`
with a fresh `--keys-dir`. `--out` for the pre-pass is a different scratch
path. Once the images are built for the reported UTB genesis ID, generate
with `--out "$GEN" --keys-dir "$KEYS" --checkpoint-voting-generation "$PIN"`.
The generator binds the pre-pass to that final path, chain ID, and root
identities and consumes it before signing. Generate fresh keys for another
generation, including a private rehearsal of a public package.

The Compose project of a generation is its directory's basename (`-p` on every
call), so the generator refuses a `tn-public*` output name unless it is passed
`--public-project-name`: only the published testnet's own regeneration may
select the public project, and never by accident from a copied command line.
An output inside another generation is refused too. Use the `ubft` built from the pinned source: the release's own
`ubft` predates `--url` and `--keys-out`. Keep `prior-utb.cbor` and
`prior-utb-keys.json` with the new generation's evidence.

`utb-verify --url` verifies what the gateway serves. A gateway that lags serves
a valid prefix, and that prefix verifies too. Export from the running
generation right before the regeneration, after its last handoff. Check that
the printed `epochs 1..N` reaches the epoch its roots certify now. `reset.py`
enforces this before it deletes anything:

- the history's `genesisId` must be the old generation's
  `network/utb-genesis.id`;
- its last epoch must reach the newest `network/handoff/trust-base-epoch<N>.json`
  the generation holds;
- the old generation's own `network/retired-root-keys.json` and its manifest's
  genesis keys are kept beside it and passed on as further
  `--prior-generation` inputs.

Keep nginx stopped and disabled during regeneration. At handoff, the owner
checks both HTTP/2 backports before opening the front. Use Ubuntu nginx
`1.24.0-2ubuntu7.20` or later, or an upstream fixed release
(`1.30.7` on the stable branch or `1.31.9` on the mainline branch). Verify the
Ubuntu package changelog and confirm the expected loopback and public listeners.

```sh
dpkg-query -W nginx
zcat /usr/share/doc/nginx/changelog.Debian.gz | grep -c CVE-2026-123007
zcat /usr/share/doc/nginx/changelog.Debian.gz | grep -c CVE-2026-123633
sudo nginx -t
sudo ss -ltnp
```

### VR proof-of-stake package

For a fresh VR testnet with these pins use `--governed-genesis --quality-profile 1`.
The pinned registry requires the quality gate before the first election. The
generator refuses an ordinary VR plan before creating any files. Reset checks
the replacement before teardown. Package validation and rehearsal startup
also check the installed registry against the plan and the UTB profile.
Governed genesis selects revision 5, vote codec 4 and signing scheme 2, including
endorsements after handoff finality. Generation checks `network/utb-manifest.json`
and uses its protocol config ID for every root, shard node and signing authority.
The release and validator image lock carry the same pin. Pass it to seed restore
and checkpoint commands as shown in the [validator handbook](../../docs/operations/validator-handbook.md).
`reset.py` retains the generation's selected rule unless the replacement specifies
one, and derives a new pin from the replacement's genesis. Existing revision 3
ceremonies use `--final-handoff-endorsement` for vote codec 4.

For `pos-propose` on revision 5, the rehearsal submits the handoff once the root
verifies that the readiness receipts meet both the root and coupled shard
thresholds. It lists the entities whose receipts were still missing at submission.
Intent and endorsement delivery use the full incumbent trust base's voting
threshold. The rehearsal reports incumbents that do not answer either call.

Keep the original root database and tuple pin on restart. The first start marks
the root database with the selected protocol. Run `validator exit --check-stop`
before stopping a departing node.

For the testnet profile pass `--vr-pos --validators 4 --utb --governed-genesis --quality-profile 1`, a clean
`--pos-contracts` checkout at `pins.json`'s `vr-contracts` commit, and
`--vr-fresh-measurement deploy/testnet/measurements/vr-hook-pos16-standing-independent.json`.
The initial target equals the genesis validator count, with a ceiling of sixteen.
The public testnet uses
`--block-interval-ms 1000`, a 1-second certified minimum and a 5-second shard T2.
Governed genesis uses these defaults for the build target and certified minimum.

| Quality profile | Target and minimum | Shard T2 | Prepare window and cooldown | Expected block time |
|---|---:|---:|---:|---:|
| Test (1) | 1 s | 5 s | 24 rounds | 2.1 s |
| Main (2, provisional) | 8 s | 18 s | 24 rounds | 9.1 s |

The estimates include 1.1 s for certification in the private run. Revision 5
derives the window from three certified intervals rounded up to nominal root
rounds, with a floor of 24. Root block rate and registry clocks are independent
of EVM pacing.

Outside governed genesis the default 10-second build target uses a 20-second shard T2. Revision 5 commits
a 10-second certified minimum at that target, giving a 30-round Prepare window
with nominal one-second root rounds. Earlier revisions default to a 1-second
certified minimum even at the 10-second build target. The fast rehearsal jobs use
`--block-interval-ms 0` and default to a 1-second certified minimum with a
supporting pinned `ubft`. Shard signers wait from their
first local verification of the execution parent, with a 100 ppm fast-clock
margin. A T2 repeat keeps the prior observation while the signing role is
the same. Shard T2 must cover the longer of the signing wait and the remaining
build pacing, plus two nominal root block intervals and one second for UC
delivery, execution and request collection. This is a healthy-path budget.
Late delivery or slow execution can still cause a repeat.

An enabled generation records policy `v1`, the exact supporting `ubft`
revision, and the immutable shard image in `manifest.json` under
`evm_block.certification`. The generated validator launch commands require
`--require-certified-block-interval-v1` on both `shard-node run` and
`shard-node restore`. A pre-v1 binary exits on that flag before opening the
shard. A v1 binary exits if the configured interval is missing or zero.
For a configured value, the container queries the bundled `handoff-ubft` and
the local helper builds the query executable from its checkout. Any valid zero
duration, including `0s` and `0ms`, leaves the startup flag off and can run with
an older release binary.
Keep the flag and use the generation's pinned image or its digest-verified
release binary through joins, rotations, restores and rollbacks.
For standalone `vr_genesis.py` output, use the executable SHA-256 and startup
flag recorded in `vr-genesis-summary.json`.

Root certification accepts shard signatures even if an operator bypasses
the launch check. The spacing bound therefore requires operators to restrict
each honest validator's signing key or authority credential to enforcing
binaries, including after a takeover or a restore. In weighted terms, the
combined weight of Byzantine and non-enforcing validators must stay below
the shard's certification quorum threshold in every active assignment. Each
certification quorum then contains an honest enforcing signer whose monotonic
clock meets the 100 ppm premise. A deployment that cannot establish this
condition cannot use the one-second bound. Use
`--min-certified-block-interval-ms` to override the minimum (0 disables the
wait). Revision-5 generation and root startup reject cadences that require more
than 120 rounds for a Prepare window. The generator also
keeps it off by default with an older pin and rejects an explicit positive
interval with that pin.

**Election cadence for the next generation.** Use the `--vr-pos` defaults of
600 qualified root progress rounds and 1,200 certified UC seconds. Both must
elapse after the later of the last ordinary acknowledgement and the last
attempt on each clock. At the design limit of two seconds per round the
progress threshold must be reachable within the time interval. The generator
rejects larger round counts. A one-week example is 302,400 rounds and 604,800
seconds. This pairing changes neither root nor EVM timing. A slow EVM block
can cross many intervals but triggers at most one attempt. For a shorter
private run use `--pos-cadence-rounds 150 --pos-cadence-seconds 300`.

Before opening a newly generated network, record `pos.cadence_rounds` and
`pos.cadence_seconds` from `manifest.json`, and the corresponding
`pos.cadenceRounds` and `pos.cadenceSeconds` from `network/vr-input.json`.
Read back the deployed election from the private RPC at genesis and at a
finalized block before the first election attempt.

```sh
election=$(jq -er .pos.election "$GEN/manifest.json")
cast call --rpc-url "$RPC" --block 0 "$election" 'thresholds()(uint256,uint256)'
```

At genesis the results must be 600 and `genesisUcTime + 1200`. The VR PoS
profile pins Unix seconds once at generation, using the root proposal clock.
Check that `network/b1-profile.json` and `network/vr-input.json` (under
`pos`) agree on `genesisUcTime`. The SealRegistry, VR and election all start
at that certified-time baseline. A delayed launch counts toward this first
time interval. The progress floor still starts from zero. At later
blocks, each result is that cadence plus the greater of its acknowledgement and
last-attempt anchors. Compare against `anchorProgress()` and `attemptProgress()`,
and `anchorTime()` and `attemptTime()`, at the same block.

- The open-result alert `vr.rotation` uses three configured cadence periods,
  so it fires after 3,600 seconds at the new defaults. Root and shard stall
  alerts still track their own progress.
- The revision 5 proposer still uses the 10-second readiness grace for a
  cadence below one day when only a sufficient quorum has reported ready.
- [Checkpoint publication](../../docs/operations/sync-seed.md#publishing-execution-checkpoints)
  runs on its own schedule. The default six-hour publishing interval spans
  about 18 healthy epochs. Set the interval from the desired replay gap and
  available storage. The default finality lag remains 128 blocks.
- Check catch-up against the required block gap and available verified archive
  history before the rehearsal. The follower's head catch-up stage has a
  one-hour deadline. The VR late-joiner stage's initial wait for an election
  reservation allows 30 minutes at the new cadence and still allows 15 minutes
  on the short membership track. The custody time floor and evidence windows
  have separate clocks. Keep actionable prior-epoch evidence and provision
  disk for retained votes and history. See the [retention and storage guidance](../../docs/operations/validator-handbook.md#disk-space-for-long-epochs).

For a public generation pass the site's origin or `/rpc` URL as `--public-rpc-url`.
The generator appends the
decimal chain ID and puts the wallet URL in the faucet's `/api/network`, the
release `manifest.json` under `rpc_url` and `nb2-release.json` under
`package.rpcUrl`. The generated nginx routes and the gateway both refuse the
other generations' `/rpc/<chain-id>` paths. Scripts and the demo can use `/rpc`.
The `--captcha-secret-file` must be a regular file with UID 10001 and mode 0400.
This profile mounts it directly. Use a different path with a fixture secret for
the private rehearsal.

VR proof of stake latches the bridge receipt limit at genesis by default.
The emitter table pins the native NB2 vault, recovery and ERC20 factory to
the dedicated deployer's CREATE addresses. A test network generated with
`--no-bridge-receipt-rule` can still export validator files. It cannot deploy
or publish an [NB2 wallet release](bridge/README.md).

The authority starts pending while genesis is finalized. The ceremony checks
the allocated VR and P85 graph against the two-pass assignment, installs the
activation fence, and pins each incumbent's election and identity. These
in-memory keys stay live across shard restarts. This ceremony uses the
test-network late-policy option. The root sees only the authority's
possession-proof credential. The archive-proof RPC and Engine API bind to
validator-pod loopback. A private allow-listed wallet relay in each pod serves
the package gateway and other internal clients.

Run `validate-generation.py --generation G`, `validate-pos.py G`,
`rehearse.py --generation G --stages up,identity,first-tx,pos-smoke`, and
`validate-aggregator.py G` with the tools and loopback RPC address of the
generation.

For the rejection rehearsal, run `rehearse.py --generation G --evidence E --ubft BIN --stages vr-reject`
as a separate invocation. Use a running VR/P85 generation with no joiner from
another stage. `vr-reject` creates its own joiner. A rerun can reuse a fully
admitted joiner only while its election result is still discoverable as open and
`Published`.

- An interruption before registration saves the staking ID causes the resume
  check to fail.
- An interruption between registration and admission can leave the joiner
  ineligible. A rerun with a saved staking ID skips policy provisioning and
  `validator apply`.
- Once the election output clears, a rerun cannot recover the original
  rejection check.

Allow several hours for the 16,384-progress-unit reservation lifetime and the
next election. At two units per second, expiry alone takes about 2.3 hours.

Run `vr_release.py G --out RELEASE --ubft BIN --ureth BIN` after
the first certified blocks. It exports the release manifests, binaries, peer
addresses and independently checked `RELEASE/seed/`. Supply `--wallet-dir`
with the deployment's public NB2 files for the final export.
Export the bootstrap seed while the archive checkpoint is in root epoch one.
Keep the verified `RELEASE/seed/` and pass it as `--bootstrap-seed` on later
releases for generations whose manifests pin both `ureth-flags.txt` and
`fee-collector.txt`. A new successor-epoch seed needs the verified activation bundles
described in [Sync from a seed](../../docs/operations/sync-seed.md).

For every public release, pass `--validator-bundle-url "$ORIGIN/release"`
and `--validator-foundry-archive "$FOUNDRY_ARCHIVE"` to the final export.
Use a Linux amd64 Docker builder with the containerd image store and the Linux Foundry archive pinned by
`.github/workflows/ci-lane.yml`. Confirm the generated peer lists use the
addresses advertised to outside validators. The export builds and seals the
image bundle alongside the chain files. The bundles have separate checksum
manifests because the image pins the chain release's checksum manifest.

Stage the release with `public_routes.py --release-source` and serve it at
`/release/`. Before announcing the release, check the deployed HTTPS route
with `python3 deploy/testnet/public_routes.py verify-release "$RELEASE" "$ORIGIN/release"`.
This downloads both manifests and every file they name. Announce the release
URL, chain ID, execution genesis hash, UTB genesis EntryID, and the digest
from `sha256sum "$RELEASE/validator-container/SHA256SUMS"`. Outside operators
follow the [validator container quick start](../../docs/operations/validator-handbook.md#quick-start-with-the-validator-container).

Keep the already-verified static release for `tn-public-20261122`. Its manifest
predates the startup-file digests. Release re-export starts with the next
generation, whose manifest must pin both files. Release the wallet with its
UTB genesis pin and the published 15-minute freshness policy.

For the on-host operator start `python3 deploy/testnet/validator_rpc.py` on
loopback and use `http://127.0.0.1:18485` as the operator RPC. The wrapper
resolves and pages registration log requests and uses the normal gateway for
transaction fanout. Use `--gateway-port 9545` on the slot-1 rehearsal.

For the join rehearsal use a separate operator home and the
[validator handbook](../../docs/operations/validator-handbook.md). When the
election reserves the joiner's result, the participants supply their proofs
and the relayer publishes it. The VR roots drive the handoff. With a pinned
BFT binary that supports `--follow-root-activations`, each packaged authority
fetches missing committed activation bundles from the root in its own pod.
It verifies each bundle under its own pinned lineage and publishes the new
client credential after an advance. The incumbent shard reloads the credential
in process. Use the matching binary for operator commands on a managed authority.
With `--out` pointing to the managed file, operator rotation and automatic renewal
use the same authority-side publication order. An explicit alternate `--out`
fences the managed file for the current scope. The operator provisions the first
managed session. From then on the authority can recover a session after a lost
operator reply and continue verifying handoffs even during a publication error.
Use the operator's `vr-pos-advance` rehearsal stage for packages built with older
BFT binaries. Check the assignment, quorum and a subsequent UC before recording
the join as complete.

## Monitoring, logs and incidents

Prometheus scrapes root `/api/v1/metrics` and RPC counters, keeps seven days / 1 GiB
and is accessible only on loopback port 9090 (SSH tunnel for operators).
`TestnetTargetDown` and `TestnetRPCFailures` appear in `/alerts`; connect an approved
Alertmanager route when the deployment supplies one. No alert delivery is claimed
until that route is tested. Watch gateway `/healthz`, faucet `/healthz` (budget,
balance, network pin), aggregator internal `/health` (port 8080 in validator 1's namespace), the `mongo` healthcheck, `docker compose ps`, restart
counts, host disk/RAM and shard logs. A responding root metrics target alone does
not prove consensus progress; compare root roundInfo and certified shard heads
between samples. Notify the incident owner if certified heads stop for 2 minutes,
any pod repeatedly restarts, disk >80%, or faucet balance falls below its reserve.
Pause claims on uncertain nonce outcomes; follow the faucet runbook for refill.

### Generation liveness watch

On the Docker host, use an unprivileged account with read access to the
generation files and access to the local Docker socket. Run from the package
checkout and provision the evidence parent before starting the watcher.

```sh
GEN=/srv/testnet/tn-20261007
install -d -m 0700 "$HOME/evidence/liveness"
tmux new-session -d -s liveness-tn-20261007 python3 -B -u \
  "$PWD/deploy/testnet/liveness_watch.py" "$GEN" --evidence-dir "$HOME/evidence/liveness"
python3 -B "$PWD/deploy/testnet/liveness_watch.py" "$GEN" --evidence-dir "$HOME/evidence/liveness" --status
```

When generation-file permissions require elevation, use a trusted root-owned
checkout and a dedicated evidence parent under root-owned directories.

```sh
sudo -n install -d -o root -g root -m 0700 /var/lib/testnet-liveness
tmux new-session -d -s liveness-tn-20261007 sudo -n python3 -B -u \
  /opt/bft-core/deploy/testnet/liveness_watch.py "$GEN" --evidence-dir /var/lib/testnet-liveness
sudo -n python3 -B /opt/bft-core/deploy/testnet/liveness_watch.py "$GEN" \
  --evidence-dir /var/lib/testnet-liveness --status
```

The watcher executes GET requests to literal loopback addresses inside each
validator's existing metrics container. It records the per-validator EVM
finalized height (or head where finality telemetry is unavailable), comparable
height spread, the journal's prune frontier and capacity, root rounds and
commits, and the newest committed UC coordinate for each shard. The generation's
public `network/full-shard-conf.json` and `network/aggregator-conf.json` define
the expected shards from the first sample. Each root's `roundInfo` check degrades
on a failed or incomplete reply. Valid peer readings still contribute UC
coordinates. The journal frontier is expected to advance while certified work
awaits coverage. A shard's first age estimate comes from the certification timestamp
when it matches the committed coordinate. Other shards use time observed at
the same `(epoch, round)` as a lower bound on UC age. The initial observation
starts that timer when there is no timestamp or saved history.

The root quorum check sums installed votes in the latest observed epoch against
the installed quorum threshold. It reports reachable votes and votes from roots
whose rounds and commits both progress. Duplicate seats or conflicting thresholds
degrade the check. Governed generations require vote metrics. Archived unit-vote
nodes without these metrics use `floor(2 * committee_size / 3) + 1`. A
latched execution stop is read from shard health or its recovery-stop counter.
The health endpoint can identify an untrusted journal such as #1395. A root
frontier-fault counter also reports a latched refusal when the binary exports it.

Defaults are 45-second samples, a five-minute stall and UC age window, a
five-block height gap and a 75% journal warning. Change them with `--interval`,
`--stall-seconds`, `--max-height-gap` and `--capacity-percent`. A stalled check
makes the overall status `stalled`. Missing readings, height spread and capacity
warnings are `degraded` when no check is stalled.

Under `<evidence-dir>/<generation>/`, `samples.jsonl` is append-only and
`status.json` is atomically replaced. The watcher creates the generation's
output directory inside the existing evidence parent. The unprivileged default
is `~/evidence/liveness`. Evidence paths must be free of symlinks, and each
output file must have a single link. Timestamps are Unix seconds in UTC. Each
check retains its last good coordinate and the first time its current failure
was detected. Failed configuration reads produce degraded samples and the
watcher retries on the next interval.

`--once` reads the previous status so repeated one-shot checks retain their
timers. Use `--status` over SSH while the tmux watcher is running. It reads
without taking the writer lock and refuses a missing, invalid or stale result.
Set `--max-age-seconds` to change the default freshness limit of 120 seconds.
Both modes accept the generation directory or its `manifest.json` and exit
0 for `ok`, 1 for `degraded`, 2 for `stalled` and 3 for an unavailable status
or a watcher or input error. Alert delivery requires separate owner approval.

Docker collects every container's stdout/stderr with rotation. Export incidents:
`docker compose logs --no-color --timestamps --since 1h > /secure/path/incident.log`.
For each incident record generation, manifest, UTC start/end, affected services,
transaction hashes, heads, restarts and recovery decision. Never publish env-file
secrets, keystores, authority stores or `docker inspect` output containing keys.
Roles, not persons: the **network operator** owns pause/restart and routine operation,
the **incident owner** owns an incident from detection to the recorded recovery decision
and restore verification, the **release manager** owns the pinned manifest and approves
a destructive reset, and the **faucet operator** owns refill and the faucet's alerts.
Before public launch the deployment records which people hold these roles in its own
handover and verifies the public status URL is reachable. This package creates no
production SLA.

## Quiesced backup and same-generation restore

**There is no signing-authority key export, backup or restore.** Do not add key
persistence to work around this protocol property. Authorities must survive a
same-generation recovery, as in [H6 scenarios](../../docs/operations/h6/scenarios.md).
The single host is therefore a shared key-loss failure domain as well as a
shared availability failure domain. Total host/daemon loss requires fresh genesis;
archives can preserve evidence but cannot revive the lost authority lifetimes.

[backup.py](backup.py) stops **all non-authority services**, checks every authority
is live/enrolled/healthy, records its fingerprint, session, enrollment and signing
reservation, then archives the quiesced paired DBs/trust history, ureth DBs,
execution journals, archives, faucet caps, configs and credentials. Credentials
are not signing keys; no tar file contains those memory-only keys.

```sh
# Stop public routing/claims first. Destination must be outside generation.
sudo -E python3 /path/to/repo/deploy/testnet/backup.py backup \
  /srv/testnet/tn-20261007 /srv/backups/tn-20261007.tar.gz
# Keep authorities live and all other services stopped. Restore in place.
sudo -E python3 /path/to/repo/deploy/testnet/backup.py restore \
  /srv/testnet/tn-20261007 /srv/backups/tn-20261007.tar.gz \
  --live-generation /srv/testnet/tn-20261007
sudo -E python3 /path/to/repo/deploy/testnet/start_generation.py /srv/testnet/tn-20261007
```

Use the **original directory** under the generations root (default
`/srv/testnet`, configurable with `CHECKPOINT_GENERATIONS_ROOT`). The target and
`--live-generation` must resolve to that same directory. The stopped services
still own their networks. A second project could claim the same subnets or
start a second signer. Leave automation and all other operators idle throughout.

If the stopped containers’ IDs or start times have changed or the backup
lacks this record, restore requires a fresh reset because a root may have
voted since backup and could vote again in the same rounds after a rollback.

Allow space for a private staging copy beside the generation. The tool checks
the archive, manifest, Compose configuration and live authority state before
replacing data. It preserves the network and authority directories, including
the live sockets. If installation fails, it rolls back the moves. If interrupted
with `compose.yaml` missing, keep services stopped. Move already installed
entries aside first, then move the saved entries from the private
`.restore-*/previous` directory back to their original paths, restoring
`compose.yaml` last. Leave the live authority directories in place.

Verify every node's genesis/certified head, original
successful receipt, authority fingerprint/session/high-water status and preserved
faucet duplicate cap, then a fresh funded transaction. Keep ingress closed until
all checks pass. For periodic backup, resume only non-authority services using
the same explicit service list; after signing state advances, an older archive
cannot be blindly restored by this command. Use the existing H6 archive replay
procedure against the surviving authority, not a bare DB rollback or clone.

Copy encrypted archives, digest, exact `docker save` images and checkout off host.
Check decrypt/load before relying on them. Backups contain disposable root/shard
keys, ureth node keys (`validator<N>/ureth-key`), Engine JWTs, faucet key/password, the funder key/password (`funder-secrets/`), operator/client credentials, the aggregator
key (`aggregator/keys.json`) and the aggregator's MongoDB data; restrict access. SHA-256 checks integrity, not authentication against a
malicious supplier. Off-host archives support investigation and retained history;
they are **not full-host same-network disaster recovery**. Coupled rotation,
interrupted handoff/abort and replay remain #432 acceptance work. If those
constraints prevent recovery, use the explicitly asset-losing reset below.

## ASSET-LOSING arbitrary reset

Stop public nginx routing/claims; export public evidence and a quiesced backup if
wanted. Before the teardown, export the old generation's signed UTB history keys
(`ubft trust-base utb-verify --url ... --keys-out`, see "Retired root keys"):
`reset.py` refuses without them. The following **deletes the old generation, including all balances,
history, keys, authority state and faucet budgets**. It records the old public
manifest beside the old directory and builds a new network. A failed regeneration
leaves the old network destroyed: retain a backup first when recovery is desired.

```sh
sudo -E python3 /path/to/repo/deploy/testnet/reset.py \
  --old /srv/testnet/tn-20261007 --lose-all-assets -- \
  --out /srv/testnet/tn-20261008 --validators 4 --chain-id 31338 \
  --prior-generation /srv/evidence/tn-20261007-utb-keys.json \
  --ubft /srv/src/bft-pinned/build/ubft \
  --keygen /path/to/repo/build/tn-keygen \
  --captcha-sitekey YOUR_SITE_KEY --captcha-secret-file /srv/secrets/hcaptcha-secret
sudo chown -R 10001:10001 /srv/testnet/tn-20261008
```

A disposable `--no-utb` rehearsal generation has no signed history and no
root-genesis pin, so nothing can bind an inventory to it: `reset.py --old ...
--lose-all-assets --disposable -- ...` resets it with a fresh inventory
(`--first-generation`). `--disposable` is refused for any generation with a UTB
pin, so the public reset stays bound to its verified history. `rehearse.py`'s
reset stage uses `--disposable` for a `--no-utb` generation and otherwise
exports the generation's own served history with `--keys-out`.

Start as above. Require changed block-zero hash, new keys/account, all validators
matching the new manifest, old wallet claim 409, new-wallet faucet claim and a
paid external-client transaction. Update public manifests/wallets/status and
announce asset loss before restoring ingress. No compatibility or migration.

## Reward pool (PoS profile)

The PoS deployment record carries the funded reward pool (`rewardPool`, `rewardPoolCodeHash`), and generation checks the pool's code hash and its exact
funding against the genesis state. The generation's `manifest.json` publishes the address as `pos.rewardPool` for clients such as the PoS visualizer.
The pool's commands are the relayer's `ubft pos-relayer tx reward` (each takes `--eth-rpc`, `--pos-deployment` and `--sender-key`,
the account that pays for the transaction):

- `settle`: anyone. It reads the pool's next authenticated root records and closes the next intervals until the pool accepts no more (`--max-steps` bounds a run).
  No operator privilege is involved: the pool decides from the authenticated records.
- `claim`: the payee, the sender being the payee (`--amount-wei`, `--to` the recipient). It pays out a credit the payee has earned.
- `fund`: adds value to the pool (`--value-wei`). Only value sent through `fund` is allocated to rewards: a plain transfer to the pool address is not.

## Driving a handoff (PoS profile)

For `--vr-pos`, Compose starts a `participantN` service in each genesis validator's pod. Its own authority supplies assignment proofs and its dedicated gas account starts with 10 test UCT. Keep the participant running after the first activation. Check that the open result collects the frozen roster's proofs, is published and acknowledged, and that certification continues under the next epoch. The liveness watcher reports `vr.rotation` as stalled when a result remains open for three configured cadence periods after its certified reservation. Use the [validator handbook](../../docs/operations/validator-handbook.md) to run the same publication loop for a validator outside the generated stack.

The named VR proof, handoff and finalizer rehearsal stages drive their own transactions, so their `up` skips the participants. For a manually driven rehearsal on an already running private generation, stop its `participantN` services before starting the manual stages.

When the election reserves a result, the roots reject it unless its handoff is prepared within 16,384 registry progress rounds (about two hours). One host command
drives it (owner decision 2026-11-12; no daemon yet, the command is its core):

```bash
sudo -E env "PATH=$PATH" python3 deploy/testnet/handoff_drive.py $G [<resultID>] --ubft $UBFT [--restore-pin $H4PIN] [--plan]
```

It runs OPERATOR.md 5b (the rehearsal's pos-proposal, pos-propose, pos-install and pos-advance) as the steps `preflight`, `trust-base`, `proposal`, `propose`,
`install`, `advance`, `verify`, each printed with its timing and recorded in `$G/handoff/log.jsonl` (event `drive`). After a failure the same
command continues after the last completed step or sub-step (a root already installed, an entity already advanced). The trust base's epoch start is set above the root's current round
(at least the rehearsal's `200000*(N-1)` for epoch N); it is a numbering floor in the file, not a round the install waits for: the activation round comes from the
committed handoff. An entity's advance is three sub-steps (`advance-epoch`, `replace-session`, `shard-start`); the authority's `status` is read first, so an advance
it already holds is never sent again (the authority refuses a repeat), and `client.cred.pre-epoch-N` is kept once and never overwritten. It refuses, and changes nothing, when the
reservation has fewer than `--min-window-rounds` (1800) rounds left before the Prepare, or when the election's members are not the committee, a prepared joiner
(`--joiner STAKINGID=ENTITY` or `$G/handoff/joiners.json`) or a retirement (`--allow-unrehearsed-retirement`: never rehearsed). Only roots are recreated (with
`compose.install-epoch-N.json`) and shard nodes stopped and started; signing authorities are never restarted. `verify` checks every root at the new epoch, the result Acknowledged (and the block that acknowledged it), the served
`/api/v1/trustbases` history reaching the epoch (with `--utb`), new blocks and `recordCursor == recordCount`. `--plan` prints the result, the epochs, the change and
the window. Unrelated no-change results that nobody drives keep being rejected in between; that is harmless.

Unattended (Q35): `handoff_auto.py $G --members 1,2,3,4 --log DIR -- --ubft $UBFT [--funder DIR]` is one pass for a timer (its docstring has a
`systemd-run --user --on-calendar` line). It runs the drive with `--only-if-members`: a result whose elected committee is anything else (a joiner, a retirement)
is skipped before any step (exit 4) and stays an operator act. Every drive, manual or not, holds `$G/handoff/drive.lock`; one started meanwhile exits 5 and
does nothing. The owner's gas top-up comes from the generation's funder account (`funder-secrets/`), or from an operator account given as `--funder` (a directory with
`keystore.json` and `password`); never from the faucet account, whose nonces the public faucet's signer owns (bft-core#1287). Each pass appends a line to `DIR/auto.log` and keeps the output of a pass that drove,
stopped or was refused in `DIR/drive-<time>.log`. A skip (exit 4, e.g. an operator's join drive that stopped half way) is an idle pass: one `auto.log` line per
result per hour, no drive log, and the unit does not fail.

**The timer and a laptop join.** The pass stands down, without starting a drive, while any `$G/handoff/remote-joiners/<entity>.json` is `registered`,
`bonded`, `prepared` or `retiring` (from `remote_joiner.py init` until the join's drive makes it a `member`), logging that once an hour: the join drives its own
results, and a timer drive of a no-change result under a prepared joiner would move the epoch past its authority's scope. A timer pass that started just before
the marker appeared can still hold the lock: the join's drives wait for it (exit 5, retried every 10 s for at most `--busy-wait`, 600 s). A joiner that never
completes keeps the timer down: finish the join, or move its file aside, before relying on unattended handoffs again. After a join the committee is
[1..5]: a timer still on `--members 1,2,3,4` then skips every later result (one hourly line each), so restart it with the new `--members`.

### A validator on another machine (a laptop behind NAT)

`remote_joiner.py` (on the laptop) and `remote_entity.py` (on the host) add a fifth entity whose services run on a laptop's docker (colima on macOS was the
target) and whose keys never leave it: root and shard node keys in docker volumes of the laptop's VM, the EVM key in its signing authority's memory, the owner,
withdrawal and payee keys in a volume (`evm_keys.py`, standard library). Only public material crosses: node ids and node-info, trust bases and the joiner's
signature, possession proofs, readiness receipts, shard configurations, the restore pin. The handoff drive runs each of that entity's per-entity steps (trust-base
sign, evm-pop, sign-pop, q3-readiness, the root's install restart, complete-enrollment or advance-epoch and replace-session, the shard node's restore) through the
laptop's agent instead of `docker compose exec`; `handoff_ops.py propose` reaches its root the same way once it is an incumbent.

```bash
python3 deploy/testnet/remote_joiner.py init --host $HOST --generation $GEN   # keys, volumes, compose.json; host: ~/rjoin/$GEN, relay container, registration
python3 deploy/testnet/remote_joiner.py start                                 # peer stubs, pod, ureth, root (follower); agent + ssh tunnel under caffeinate
python3 deploy/testnet/remote_joiner.py join [--stop-after bonded]            # host unit: fund, register, bond, [drive the open result], prepare, admit, drive
```

Network: one `ssh -N` from the laptop, with no TCP listener on the host and no sshd change (`GatewayPorts no` stays): the host container
`<generation>-laptop-relay` (rpc image, `tunnel_relay.py`, uid of the ssh user, `--restart unless-stopped`) sits on the internal `validators` network with the
aliases `root5`/`shard5` and joins TCP and Unix sockets in `~/rjoin/<generation>/sock/` (mode 0700):

| laptop (127.0.0.1) | ssh | host socket | host target |
|---|---|---|---|
| 18001-18004 | -L | `root<i>.sock` | `root<i>:8000` |
| 19001-19004 | -L | `shard<i>.sock` | `shard<i>:9000` |
| 18541-18544 | -L | `ureth<i>.sock` | `ureth<i>:8545` (the join transactions, sent to every pool) |
| 28000 (colima publishes `pod5:8000`) | -R | `root5.sock` | the relay's `root5:8000` |
| 29000 (`pod5:9000`) | -R | `shard5.sock` | the relay's `shard5:9000` |
| 28700 (the agent) | -R | `agent.sock` | the drive (root), bearer token |

On the laptop, peer stubs `peer1..4` (aliases `root<i>`, `shard<i>`, `ureth<i>`) forward to the `-L` ports through `host.docker.internal`; the laptop's root and
shard node announce `/dns4/root5/tcp/8000` and `/dns4/shard5/tcp/9000`. Operator RPCs (8002, 9101) never cross the tunnel.
On a Linux docker host, pass the bridge gateway as `--mac-host` (an IP literal, e.g. `172.17.0.1`): the `-L` listeners then bind that address, because a
container cannot reach the host's loopback. Every container on that bridge can then reach the forwarded root, shard and EL ports. The p2p ports authenticate
their peers; the execution clients' 8545 does not.

A second entity on the same Linux host is not separated from the generation by default: Docker routes between bridges, so after its activation it can
dial the validators' private container addresses directly instead of going through the tunnel, which a real external machine could not.
`remote_joiner.py start --isolate-bridge` (opt-in, bft-core#1075) adds three DOCKER-USER rules for this project's bridge only: its own containers
talk to each other, and anything forwarded out of or into the bridge is dropped. The host's own addresses stay reachable (INPUT, not FORWARD): the
`-L` listeners on the gateway and the published loopback ports, which is exactly what an external party reaches over its ssh connection.
`--emulate-wan MS` (MS > 0) adds a netem delay of MS ms on the bridge; netem on a bridge delays only its egress (host to container), so the added round trip is MS. Both apply after the network and containers are created and before any of them starts, and a re-run replaces the project's rules in one pass (RETURN first).
The rules carry the comment `unicity-joiner <project>`; `remote_joiner.py unisolate` removes them and the delay, and touches nothing else.

The registry `$G/handoff/remote-joiners/<J>.json` is written only under `handoff/drive.lock`, over the file's current content, by an atomic, fsynced
replacement. Its state only moves forward (`follower`, `registered`, `bonded`, `preparing`, `prepared`, `member`, `retiring`, `retired`); a writer holding a
stale copy is refused. A drive reads it afresh for its guard and refuses when a record is unreadable. Nothing rolls a root store back: an install
interrupted before its record prefix was fetched completes on the root's next start (bft-core#1028). The `root-pre-epoch-N` copy is forensic only.

`join` funds the owner from the operator account given as `--funder DIR` (a directory on the host with `keystore.json` and `password`), or else from the
generation's funder account (100 UCT and gas; the key stays on the host), and passes `--funder` on to its drives; it registers and bonds (the laptop signs), and then prepares only
right after an acknowledgement, driving an open result that predates the joiner first: the trust base of E+1 over the committee and the joiner, the joiner's
authority started at that scope, `admitDelegation`. While `$G/handoff/remote-joiners/5.json` says `prepared`, `handoff_drive.py` refuses a result that leaves the
joiner out (it would move the epoch past the authority's scope) unless `--allow-excluding-joiner`; `--require-member ENTITY` makes the same refusal explicit.

Prerequisites and what they expose:

- The ssh user needs **passwordless sudo on the host**. `init` (relay container, registration), `join` (the drive) and the archive seeding run
  `sudo` over a BatchMode ssh session, and the generation directory is uid 10001, mode 0700.
- The host runs **the laptop's copy of `deploy/testnet/*.py` as root**. `init` refuses a dirty or uncommitted checkout and records the commit, the
  dirty flag and a digest of the copy in `~/rjoin/<gen>/testnet/SOURCE.json`. `join` logs that record in its run log. Both refuse a copy whose digest is not the
  recorded one, or not the laptop checkout's. `--allow-dirty` overrides these checks.
- The laptop gets **the host validators' execution-client RPC on its loopback** (`127.0.0.1:18541-18544` -> `ureth1..4:8545`). That is the full HTTP API
  the package enables, `eth,net,web3,debug`, unauthenticated, and it is not the gateway's allow-listed subset. The join transactions need it. Anyone with a shell on
  the laptop can use it while the tunnel is up. The root and shard peer ports (18001-18004, 19001-19004) are libp2p, authenticated by peer id. The operator
  RPCs (8002, 9101) are never forwarded.

Trust model: the laptop's keys never leave it, but **the laptop adds no independence against a compromised host**. Its agent signs what the host's drive
asks: trust bases, possession proofs, readiness receipts and the session orders. It checks only that a trust base names its own root, and that the operation
is one of its fixed list. A host that runs the drive can therefore make the laptop sign a successor of its choosing, as it can with its own four entities.
The separation protects the laptop's keys from being copied, not the laptop's vote from being steered. An independent fifth validator needs its own operator
deciding what it signs (for example, checking the trust base and the assignment against the election's published result before signing). That is not built.

With five unit weights the quorum is four: while the laptop is away the network has no fault tolerance left. Do not sleep the laptop, restart colima or its VM,
or `docker compose down` its project: a restarted signing authority is a new EVM key that the delegation does not name, and nothing replaces it yet.
`remote_entity.py retire-plan` prints the retirement sequence. `remote_joiner.py retire` runs it:
1. It records `retiring`, then sends the owner's requestRetirement (signed on the laptop) unless custody already shows one. A rerun never sends it twice.
2. It drives the result that excludes the entity (`--allow-unrehearsed-retirement`).
3. It leaves the retired validator running as a follower, unless the operator passes `--evidence-retained NOTE`. NOTE is a statement, recorded in the
   registry, that the surviving providers hold the UTB/Q3 lineage, the record cuts and logs and the other recovery evidence through this handoff.
4. With that statement, it waits until every host writer's `archivePolicy` passes the gate, records the statement, and only then stops the validator
   services. Volumes and keys are kept.

A writer passes the gate when:
- its `checkedShardEpoch` is at least the shard epoch the excluding handoff activated. A node without that field (before bft-core#1047) fails closed,
  and `shardEpoch` is not used;
- its `replicas` are exactly the ones archivepolicy derives for it from that epoch's installed shard configuration;
- the retiree is in neither `replicas` nor `retained`;
- `migrationComplete` is true.

An unreadable report fails closed.

`remote_joiner.py claim` matures and claims the bond once its holds pass. A join reuses an on-chain registration of the laptop's root key instead of
registering again. One join, retire, claim or catch-up command per entity runs at a time; another is refused.

## Observation/fault campaign and evidence limits

Second operator records checkout, pins, image IDs/hashes, host specs, exact commands
and public outputs. Run a 24-hour initial observation (no SLA): sample certified
heads/rounds, health, restarts, memory/disk and public RPC/faucet each minute. With
N=4 stop/restart **one validator's root/shard/ureth at a time while keeping its authority alive**, check survivor progress and convergence,
then quiesced backup/restore and deliberate reset. N=3 is a constrained local smoke
profile: it does not establish one-validator fault tolerance. Never claim a
single-host run proves independent failure domains. Test malformed/limited requests
during observation and confirm recovery of normal requests. Preserve receipts,
certification logs and before/after manifest IDs. Record failures as failures.

The sampler is `observe.py` (read-only: no key, credential or signing method): `python3 deploy/testnet/observe.py $G --out /secure/path/observe` takes one sample a minute for 24 hours (`--interval`, `--duration`, `--samples`): every root's certified epoch and round, the gateway's `/healthz` and block number, the faucet guard's `/healthz` (its body, with the budget and balance, is kept for the OPERATOR to compare with the reserve: not judged by the tool; the aggregator's `/health` and the `mongo` healthcheck are likewise manual), every service's state, health and restart count, memory of this project's containers and disk use. It prints an `ALERT` and exits 1 for the notification rules above: certified heads stopped for `--stall` seconds (120; no root's round moved, or the execution chain's block at the gateway did not: the roots keep certifying while a stuck shard does not), a service not running or unhealthy, a restart count that went up, disk above `--disk-limit` percent (80), the gateway or faucet not answering 200, a container's memory above `--mem-limit` percent (90) of its limit for `--mem-samples` (5) samples in a row while its tasks stall on memory (cgroup memory pressure, PSI full avg60, at least `--mem-pressure` percent, 1.0; docker's figure counts page cache, which can sit at a limit for a whole run without stalling anyone; without pressure figures the samples in a row alone), an OOM kill in a container, and the execution chain's block rate over the last `--rate-window` seconds (3600) below `--rate-drop` (0.5) of the median of such rates, counted after the first `--rate-warmup` seconds (one window) so that a catch-up when sampling starts, or a later burst, is not the usual rate. These catch a starving shard hours before it stalls (#1018: the rate fell from 2800/h to 350/h over four hours, and the memory sat at its limit throughout, at 4 to 11 % memory pressure). The rehearsal runs it as a four-sample smoke (stage `observe`, `--no-faucet`: the faucet guard's health needs the signer, which a rehearsal does not start); that proves the collection and the alert rules on a runner, not a day on the host.

For a generation made with `--pos`, `pos_sample.py` (same options, same read-only rule, reuses `observe.collect` and `observe.Watch`) adds the contracts' clock and books to every sample, read through the gateway: the registry's `progress()`, `ucTime()`, `recordCount()`, the custody's `recordCursor()`, the election's `thresholds()`, `openResult()`, `liveCount()`, and the reward pool's balance, `available()`, `totalCredits()`, `accounted()`, `nextStart()`. Extra alerts: registry progress stopped (`--stall`), the custody behind the registry's record count for more than `--lag` s, an election result open for more than `--open-limit` s (while one is open the pool closes the tail only up to the reservation progress, contracts#72), the pool holding less than it has accounted for, no funded balance left, an unreadable view. On a rehearsal runner use `--no-faucet`; the gateway needs the forwarded address, which the sampler sets. The rehearsal stage `pos-observe` runs it for two samples against the running package. It samples the package where it runs; it says nothing about a host unless it runs on that host.

The hosted rehearsal (`.github/workflows/testnet-rehearsal.yml`) builds the images once
and runs fresh generations on separate runners. Manual dispatch selects from
the PoA package (up, identity, first transaction, gateway limits, faucet guard, load, observation smoke, pod restart, backup/restore, reset); a PoS package (the 5a smoke, the
reward pool, the election, the first handoff, Abort before and after H, restarts, stale credentials, the second handoff, recreate without the install flag, the resource smoke and the
owner-key operations); and a PoS **join** package (a fifth entity registers, bonds and is delegated, the election has five members, the handoff takes it in, its signature is needed for
the quorum, it restarts, and a weight-2 candidate yields no committee change: unequal weights are not reachable at D <= 1/2, nMax 6, owner decision §42). The opt-in crash stages (#843) and `pos_stages` dispatches run on the PoS package only.

Use `rehearse` to test the packaged BFT revision or `rehearse-head` to test
the PR’s exact BFT head. The latter takes precedence if both labels are present.
It builds fresh, pairing the head with the VR contracts in its `xrepo/fixtures.json`.
The release tool derives temporary pins and governed inputs for all runners.
No pins are committed. The image job reports the mode and the full revision
from the built ubft binary, including on package cache hits.

Both PR labels also run **governed PoS** in parallel. The profile uses
`vr-contracts`, UTB and five equal voters on a dedicated runner. After verifying
a signed certificate, `governed-removal` stops validator 5's participant, root,
shard and execution client while keeping its signing authority alive. The test
waits for 600 progress rounds and 1,200 certified seconds. It checks the silent
member's poor-service departure, the acknowledged four-seat repair and continued
root and EVM certification. See `testnet-rehearsal-governed-evidence` for the
assessment, service lifetimes and certificates.

The same labels also run **governed stake raise**, on a runner of its own from
the same images: five equal governed voters, stages `up,governed-raise`, with
election clocks of 300 rounds and 600 certified seconds. One validator adds one
vote unit with `validator top-up`. No installed weight may change before the
epoch boundary; after the next routine election the new weight must be in the
frozen result, the trust base, the shard configuration and `validator status`.
Five seats are needed: with four, the quarter limit leaves every seat one equal
share. See `testnet-rehearsal-raise-evidence`.

**Governed join** starts with four equal voters and uses manual publication.
The first bidder joins with 100 UCT. With root 2 stopped, a new certified block
and a committed quorum certificate must show the fifth root signing. Removing
its weight from that certificate must put the remaining weight below quorum.
Root 2 must then catch up and sign again. The next election seats a 200 UCT
bidder with ten votes. The service margin rules out the larger entry awards,
so the old `WeightChurn` refusal does not apply. Both handoffs must appear in
the served history verified from genesis. See `testnet-rehearsal-join-evidence`.

CI runs gateway refusal/topology tests, existing faucet tests, two fresh genesis
ceremonies with fixture image IDs, Compose validation, Prometheus rule/config
validation and RPC-image build. It does not run four ureths. Native previous
faucet evidence is retained; its explicit limits still apply. Local Docker bring-up,
external client transfer, faucet dispense, restart, quiesced restore and real reset
are **pending** when no daemon/server is available; see evidence/README.md. Do not
close #432/#434 without server rehearsal, second-operator results and independent
internal review. No merge is authorized by this package.

## Package regression checks

PR CI requires `docker compose config --quiet` for generated fixture topologies
N=3,4,7; this parsing step needs no Docker daemon. Package tests check the
signer's generated invocation against the tracked script permissions (the image
copies a readable script and invokes it through `/bin/sh`), the aggregator-go and
MongoDB service settings, and rejection of an otherwise valid allowed JSON-RPC request larger
than 16 KiB before any relay call (`eth_sendRawTransaction`, `eth_call` and `eth_estimateGas` up to 4.5 MiB pass, within two
large-request slots), the native bridge v2 wallet evidence reads (`eth_getBlockByHash`, `eth_getBlockReceipts`, `eth_getLogs`, `eth_getProof`,
`unicity_getSealCompanionV1`, `unicity_sealCompanionHorizonV1`, `unicity_getBlockHistoryProofV1`) with their exact parameters, the `eth_getLogs` bound (one address,
a `blockHash` or a numeric window of at most 10,000 blocks, at most 4 topic positions of hashes), the separate rate limit of
`eth_getLogs`, `eth_getBlockReceipts`, `eth_getProof` and `unicity_getBlockHistoryProofV1`, the 8 MiB cap on a relayed answer (413), and the aggregator route's allow-list, bound and
separate rate limit.

The gateway and the validator execution guard admit NB2 `eth_getProof` with a
`blockHash` selector and literal `requireCanonical: true`. An account proof
uses an empty storage-key array. Storage proofs require a generation-pinned
vault and accept three shapes in order as 32-byte hex keys.

- `[0, 1, 2]` opens the packed accounting word and the two archive heads.
- `[0, 1, 2, 5]` also opens the last seal height.
- A contiguous prefix of 1 to 63 live ID slots starts at `16` or `80`, the two
  segment buffers for the production vault's `K = 64`.

The registry at `0xff00000000000000000000000000000000000002` accepts proofs of
exactly two storage words, the block history record of one epoch. A wallet opens
it for a deposit or seal whose certificate is more than one epoch old, together
with `unicity_getBlockHistoryProofV1`. The gateway tries the other validators if
one can't answer, and passes on the answer "not ready yet" before a lasting error.

The deployer writes `network/nb2-proof-vaults.json` after finalized graph
readback. Both listeners read it from their read-only network mount and require
matching chain ID and genesis hash for every vault storage proof.

CI also builds aggregator-go from `pins.json`'s revision and runs
`validate-generation.py --aggregator <pinned-binary>`: a native three-root probe
using generated keys, partition configurations and aggregator environment, with
host paths and loopback transport addresses substituted, against the pinned MongoDB
image started in Docker as a one-member replica set. It checks that the aggregator
partition asks for no consistency proof, submits a real SDK request, waits for its certified inclusion proof, and requires the root's
partition-7 certified round and state root to advance. HTTP admission or empty
rounds alone cannot pass. No EVM validator or faucet is started by this probe;
it does not supply the owner-server deployment, recovery or campaign evidence
required above. Local validation is deferred to PR CI for this revision.

### Signed trust-base history (UTB) profile

`generate.py --utb` (ON by default since the VR/UTB work; `--no-utb` generates the package without the profile, as the two legacy PoS jobs do) gives every root, shard node and the aggregator the signed-history profile with one pin (the genesis EntryID in `network/utb-genesis.id`, passed as its own argument). `--utb-aggregator integration` (default) is the integration aggregator (genesis entry file, own append-only store); `--utb-aggregator upstream` is the upstream-facing aggregator (a one-entry tagged bundle `network/utb-bundle.cbor`, `UTB_EXPECTED_NETWORK`, its history in its MongoDB). The images must be built with the matching `build-images.py --aggregator-variant` (pins `aggregator-go` / `aggregator-go-upstream`); `generate.py` refuses a mismatch. The hosted PoA rehearsal passes the pinned binary with `--ubft`. At startup and after reset it fetches the gateway's trust-base history and verifies the single genesis entry against the generation's pin. After the handoff stages, the rehearsal stage `utb-live` checks that the aggregator's history holds exactly the roots' epochs, each entry admitted once, nothing refused and no version 1 trust base consulted.
