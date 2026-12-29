# Testnet package

Read [NOTICE.txt](NOTICE.txt). Use test UCT and disposable accounts. For a public governed network follow the [launch sequence](LAUNCH.md). For an independent validator use the [join guide](../../docs/operations/testnet/UPGRADE.md#validator-operators).

Each validator entity is a **four-container pod**: root, paired ureth, shard,
signing authority. Separate containers give each process bounded resources,
observable logs and independent restarts without a custom process supervisor.
Each pod has separate root/shard/authority keys, Engine JWT, journals and archive.
Each root records vote evidence in `validatorN/root/evidence.db` on its persistent volume.
The default budget is 1 GiB encoded per root. Allow about 2.8 GiB of disk at the measured allocation ratio, plus space for the rest of the node. Set `--evidence-journal-budget-bytes` to adjust the budget. Check [disk sizing and recovery](../../docs/operations/validator-handbook.md#disk-space-for-long-epochs) if recording stops.
The shard archive stores one file per block under `archive/records/<hh>/` and keeps handoff bundles under `archive/bundles/`. Use the matching archive tools. Older readers can miss packed records or bundles.

Only its shard and authority share the authority directory/Unix sockets. Operator
credentials are privileged host material; these pods are not a hostile-container
security boundary. Never mount one validator's private directory into another.
Authority keys exist only in process memory by protocol design. Authorities use
`restart: no`; all other services use `unless-stopped`. Restarting an authority
changes its key and requires a separately authorized validator replacement. The
generator enrolls keys inside the long-lived Docker authorities, never in a
throwaway init process. Full host/daemon loss requires a fresh testnet reset.

**ureth's node key.** The execution client signs nothing (block seals are verified, not made, by it; the EVM signing
key is the signing authority's), but it has one key of its own: its devp2p node key, its RLPx peer id. The generator and `joiner.py prepare` create it once as `validator<N>/ureth-key/p2p-secret` (directory 0700, file 0600, UID 10001), outside the data
directory `validator<N>/ureth`, and mounts it read-only into `ureth<N>` only (`--p2p-secret-key /ureth-key/p2p-secret`). It is kept across
restarts, `up --force-recreate`, image upgrades and a cold restore that empties `validator<N>/ureth`. A preflight in the service's entrypoint
refuses to start when the file is missing, empty, unreadable or not a regular file (a symbolic link is refused) (exit 78, "refusing to start under a new identity"): ureth then restart-loops with that
message instead of making a new key. Restore the file from the generation's backup (backup.py archives it); never create a new one in its
place for a running generation. The Engine JWT (`validator<N>/jwt/jwt.hex`) is the one
secret ureth shares, by design and only within its entity: the HMAC secret of its shard node's Engine API calls (the root reads it too, for
q3-readiness).
The one aggregator is aggregator-go: partition 7, one full-range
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
package. EVM is partition 8 with a single shard. The public governed profile uses revision 5 signed history, the registry, staking contracts and the bridge. The private PoA profile has no staking allocation. The registry bytecode and
engine protocol are supplied by the pinned BFT/ureth builds.

The generated `compose.yaml` is JSON (valid YAML), default N=4, with 4 to 16 validators for governed genesis.
All services have CPU/memory/PID limits, explicit restart policies, read-only root filesystems
and bounded Docker JSON logs (30 MiB/service). Each pod caps memory at about 9.8 GiB (including the root's 6 GiB memory limit and the shard node's 2 GiB, which also covers the kernel cache of its archive tree, plus the execution client, authority, 16 MiB namespace holder and 64 MiB metrics relay, with another 256 MiB per pod in VR mode). Each record uses one file, measured at 1.05 inodes and about 3 KB of slab per archived block (13 inodes and about 20 KB in the
directory layout before it), so at about 2800 blocks/h the archive slab reaches 1.4 GB after 7 days if the kernel never reclaims it; a node
started on an archive an earlier binary wrote migrates it in the background, giving back about 17 KB per block. Watch the observer's memory alert. Shared services cap another 2.375 GiB, approximately **41.7 GiB for N=4** and
**31.9 GiB for N=3**, plus Docker/OS/page cache/build overhead. Plan at least 48 GiB
server RAM (each root has a combined memory and swap limit of 8 GiB), 8 cores, 100 GiB initial SSD and off-host backup space; these are initial
planning budgets, not measured capacity. Each root node gets `--root-cpus` CPUs (default 2: its per-round work grows with the epoch count, and
at 0.5 the staging roots were throttled after 34 handoffs). Allow separate capacity for builds.
Monitor disks: retention bounds metrics/logs but does not bound chain databases.

RPC (8545), faucet (8088) and Prometheus (9090) bind **host loopback** (`generate.py --port-offset N` adds N to all three, so a second generation can share the host). Tools acting on a generation derive these ports from its `compose.yaml`; `TN_PUBLIC_RPC` and `TN_FAUCET`, when set, must name the same generation's addresses.
No root admin, shard admin, authority or Engine endpoint has a published port.
The validator network is internal (each ureth serves `eth,net,web3,debug` there: the shard node needs `debug_getRawHeader`; the public gateway allow-lists methods and has no `debug_*`). The faucet's isolated signer has Internet
access for hCaptcha but cannot reach validators; only its relay bridges networks.
RPC permits an explicit public method list, no batches, bodies <=16 KiB except
`eth_sendRawTransaction`, `eth_call` and `eth_estimateGas` (<=4.5 MiB, so a
bridge redemption up to the 2 MiB envelope fits as hex, and so do the call and
the estimate a wallet makes on it first; at most two such bodies at once), eight
concurrent upstream jobs, five-second client read timeout, 20 requests per address per second,
400 requests per second overall and bounded client bookkeeping. The same gateway
serves the aggregator's JSON-RPC on `POST /aggregator` (the SDK's methods only,
bodies <=64 KiB) and its trust-base pages on `GET /api/v1/trustbases`, with their
own limit of 20 requests per address per second and 200 overall. Logs, block receipts, account proofs and block history proofs also share a 4 per address and 40 overall limit. Trace, debug and signing methods are excluded. `eth_call`/estimate run under these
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
running authority keeps using the namespace it started in. Keep each authority's original namespace and loopback execution client.

## Build artifacts on Linux

Use the exact source revisions in [pins.json](pins.json) and clean checkouts. Build on Debian 12 or use the [Debian builder](../../docs/operations/testnet/OPERATOR.md#3-build-images-from-exact-revisions) on a newer host. Set `umask 022` before checkout so UID 10001 can read the binaries. The [launch sequence](LAUNCH.md) builds the host tools first and the images with the checkpoint pin after the pre-pass.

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
qualified the default integration aggregator at the pinned revision. Replacing the
exception requires a merged upstream-facing build and rehearsal evidence for
that variant. [Release evidence](evidence/release-manifest.md)

## Host network setting

Follow the [validator handbook's BBR setup](../../docs/operations/validator-handbook.md#tcp-congestion-control) before running `generate.py`. Validator network namespaces inherit the host setting when created. `start_generation.py` checks the first validator and warns if it finds a different setting.

## Generate and deploy

Use a private state directory outside the checkout. For a public generation follow [the launch sequence](LAUNCH.md). For an isolated private rehearsal use a fresh generation name, separate ports and a test captcha configuration. Supply the verified prior history or use `--first-generation` only for a first generation. Run the generator as root on Linux. It starts the authorities. Check the clock before starting the other services.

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
funds two dedicated accounts: the faucet account (`--faucet-balance`,
paid out only by the faucet signer) and the funder account (`--funder-balance`, default
5,000 UCT, `funder-secrets/`, `funder_address` in the manifest), which signs every transfer
the package's tools make (rehearsals, owner top-ups, joins, the bridge deployment). Never
send from the faucet key outside the signer: the signer counts its nonce locally, and a
foreign transaction leaves it stale. Their V3
keystores and random passwords stay in private files. A governed deployment also funds validator owners and the five Foundation addresses. Engine JWTs and reset entropy are fresh. The printed block-zero hash
is derived by ubft from the finalized genesis, not its file SHA-256. It writes that
identity directly into the faucet config and public manifest. Verify every node's
`eth_chainId` and `eth_getBlockByNumber("0x0", false)` against the manifest before
opening routing. On Linux `docker compose exec ureth1 ...` has no curl; use a
trusted client container joined to the project's internal validator network, or
`docker compose exec rpc python3 -c` with urllib. Never publish Engine/admin ports
to make verification easier. Startup races retry through restart policies;
persistent restart loops are failures, not readiness.

Use the generated nginx routes with TLS and the scoped RPC. Expose only HTTPS, the advertised peer ports and any required certificate renewal endpoint. Keep RPC, faucet and monitoring upstreams on loopback.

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
transfer through the scoped RPC in the release. Record hash, successful receipt, block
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

For the next public network follow [the launch sequence](LAUNCH.md). Use the public opt-in for the final generation and the guarded startup.

`public_routes.py` writes `G/public/nginx/{zones,routes}.conf` (/rpc/<chain-id>, /rpc, /aggregator,
/api/v1/trustbases, /faucet/ with /api/network and /api/claim, /demo/, /release/); its docstring has
the install steps. Publish the native bridge files with the release. Test the routes in an isolated preview before the switch.

### Public testnet regeneration

Use distinct ports and subnets for the old and new networks. Verify the node and bridge pins, the genesis identities and both inventories. A public launch needs the Foundation's `signers.txt` for both passes. See [launch instructions](LAUNCH.md).

Use `public_routes.py --release-source RELEASE_DIR` to verify and stage the
regular artifacts listed in the operator release's `SHA256SUMS`. Install the
resulting `OUT/release/` under the web root. Include the files required by the
[validator handbook](../../docs/operations/validator-handbook.md), the generation
manifest, and the NB2 release and trust files. Check the digests before copying.
Keep the faucet credential as a file mount readable by the container UID. Run
the route tests on loopback before the owner opens ingress.

#### Retired root keys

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
The release ships it. `joiner.py`, `ubft validator apply` and `rotate` refuse any key on it by default.

Before retiring a public generation, keep its gateway and roots running. Use the
authenticated genesis pin and a fresh destination outside the generation.

```sh
sudo python3 deploy/testnet/root_keys.py "$OLD" --public --ubft "$UBFT" --utb-genesis-id "$OLD_PIN" --out "$FINAL"
```

The tool checks the signed history against the installed epochs before publishing
`history.cbor`, `history-keys.json` and `retired-root-keys.json` together.

The generator checks each public generation under the configured generations root and the final output's parent.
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
Check the bridge contracts pin separately from the registry build.

```sh
python3 deploy/testnet/repin_governed.py --bft "$BFT" --contracts "$CONTRACTS" --ureth "$URETH"
```

Add `--check` to verify without writing. Review and remeasure any runtime change before refreshing.
The script checks the shared corpus, SealRegistry artifacts and the three registry fixtures.
It tracks both issuer calibrations in the governed manifest. When an unchanged host
gets a new merge commit, it updates their release scopes and recomputes their hashes.
For a bridge contracts repin, update `bridge/pins.json` first and keep both the
old and new commits available in the contracts checkout. The script refreshes
both calibration scopes only when the bridge build inputs are unchanged.
Use the new SHA-256 values for issuer admission. A host source change requires separate review.
Build ubft and b1genesis at the BFT source pin before committing the package pins.
For the five-seat example add `--utb --vr-pos --governed-genesis --quality-profile 1 --validators 5
--quality-genesis-units 20000,20000,20000,10001,9999` to the ceremony with the independent
standing measurement and the pinned VR checkout. Each input unit funds 100 UCT at genesis.
The defaults are a 100 UCT minimum bond and a 200 UCT voting limit. To set different
starting values, pass both `--quality-min-bond` and `--quality-voting-limit` in UCT.
Each initial stake must meet the minimum. The vote unit stays at 10 UCT and the initial
minimum top-up is 1 UCT. The Foundation can change the minimum bond and voting limit
after launch. Check [Stake and votes](../../docs/operations/validator-handbook.md#stake-and-votes)
for the values in force.
Set `FOUNDRY_BIN` to an absolute Foundry
bin directory if the system PATH excludes it. The default pairs are 600 rounds and 1200
UC seconds each. Override both using `--pos-cadence-rounds` and `--pos-cadence-seconds`
for a compressed private trial. Check the genesis planner’s warnings and the [removal rules](../../docs/operations/validator-handbook.md#removal-and-return).

The release includes `network/governed-genesis.json` with source pins, contract code and
layout hashes, gas reservations, protocol, clocks and public file digests. The PoS genesis
script exports the deployed contracts' compiler artifacts beside the allocation. The ceremony
reads the layouts there, while the rehearsal ABI check builds separately for SealRegistry.
The enclosing
manifest pins its SHA-256. Offline validation repeats deterministic generation with the
same signed inputs. Fresh ceremonies always obtain new keys. Pass `--offline-ureth "$URETH/target/release/unicity-reth"`
to compare the independently initialized block hash without starting a node.
The optional `--export-execution-fixture` writes seven checked public execution files into
a new private sibling directory suffixed `-execution`. It never exports authority, operator
or node homes.

The governed public release carries `vr-input.json`, `funded-accounts.json` and
`vr-hook-measurement-fresh.json` with the deployment. After verifying the release
checksums, run the full registry check from `deploy/testnet` with the pinned
`ubft` and unpacked release directory. No operator home is required.

```sh
python3 -B - "$BFT/build/ubft" "$RELEASE" <<'PYTHON'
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
with a fresh `--keys-dir`. Give the scratch output its own valid generation
name, such as `--out "$PRE"`. If you pass
`--chain-id random`, record the printed EVM chain ID. Read the UTB genesis
EntryID from the pre-pass output and pass it to `build-images.py` with
`--checkpoint-voting-generation "$PIN"`. For the final ceremony use
`--out "$GEN" --keys-dir "$KEYS" --checkpoint-voting-generation "$PIN"`
and the same numeric chain ID and validator count.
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

On revision 5 the election publishes the assignment under standing consent.
The roots check readiness against both successor weight thresholds and order the
handoff in one root block. The outgoing committee signs the successor trust
history after finality. The first certified successor EVM block acknowledges
the assignment. See [the handoff runbook](../../docs/operations/testnet/OPERATOR.md#5b-governed-handoffs-and-exact-recovery).

Keep the original root database and tuple pin on restart. The first start marks
the root database with the selected protocol. Run `validator exit --check-stop`
before stopping a departing node.

For the testnet profile pass `--vr-pos --validators 4 --utb --governed-genesis --quality-profile 1`, a clean
`--pos-contracts` checkout at `pins.json`'s `vr-contracts` commit, and
`--vr-fresh-measurement deploy/testnet/measurements/vr-hook-pos16-standing-independent.json`.
The initial target equals the genesis validator count, with a ceiling of sixteen.
The [public launch](LAUNCH.md) uses test profile 1 with `--block-interval-ms 8000 --min-certified-block-interval-ms 8000`. The table shows genesis values. All three rows start with an 800 ms root round and a 500 ms early end while a shard request is waiting.

| Quality profile | Target and minimum | Shard T2 | Prepare window, and the pause after it | Expected block time |
|---|---:|---:|---:|---:|
| Public testnet (1) | 8 s | 18 s | 30 rounds and 24 s | 9.1 s |
| Test default (1) | 1 s | 5 s | 24 rounds and 3 s | 2.1 s |
| Main (2, provisional) | 8 s | 18 s | 30 rounds and 24 s | 9.1 s |

For full blocks with four validators, budget at least 1.5 CPU cores per shard node and 1.0 per execution client. With that allocation the trial averaged 9.5 s between blocks at 97% fill. With 0.6 and 0.4 cores respectively it averaged 10.0 s, with a 95th percentile of 12.2 s.

The manifest's `timing` object records the four starting values in milliseconds. Three of five Foundation signers can approve a [change](../../docs/operations/foundation-handbook.md#changing-network-timings). After 2,000 progress units and 3,600 certified seconds, the change can take effect at its own epoch boundary. The roots switch together at acknowledgement. Every shard node reads that certified parent for the next EVM block. No restart or new configuration is needed. See [how to check the live values](../../docs/operations/testnet/OPERATOR.md#5-verify-before-opening-to-the-public).

Allow about 9 s between EVM blocks at launch. Certification typically takes under 2 s after a block is ready. The estimates use 1.1 s for certification from a private run. Revision 5
derives the window from three certified intervals rounded up to nominal root
rounds (800 ms in a governed genesis), with a floor of 24. The window ends when
these rounds and three intervals of certified time have both passed. Root block
rate and registry clocks are independent of EVM pacing.

Outside governed genesis the default 10-second build target uses a 20-second shard T2. Revision 5 commits
a 10-second certified minimum at that target, giving a 30-round Prepare window
with nominal one-second root rounds. Earlier revisions default to a 1-second
certified minimum even at the 10-second build target. The fast rehearsal jobs use
`--block-interval-ms 0` and default to a 1-second certified minimum with a
supporting pinned `ubft`. Shard signers wait from their
first local verification of the execution parent, with a 100 ppm fast-clock
margin. A repeat of the same execution parent keeps the prior observation
across a T2 timeout or a handover. A new process starts its own wait.
On a governed network, T2 must cover both the signing and follower waits.
See the [timing rules](../../docs/operations/foundation-handbook.md#changing-network-timings).
The generator uses the launch values to allow time for delivery, execution and collection.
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

Root certification accepts shard signatures even if an operator bypasses
the launch check. The spacing bound therefore requires operators to restrict
each honest validator's signing key or authority credential to enforcing
binaries, including after a takeover or a restore. In weighted terms, the
combined weight of Byzantine and non-enforcing validators must stay below
the shard's certification quorum threshold in every active assignment. Each
certification quorum then contains an honest enforcing signer whose monotonic
clock meets the 100 ppm premise. A deployment that cannot establish this
condition cannot rely on the certified minimum. On networks without a timing
record, `--min-certified-block-interval-ms` overrides the minimum (0 disables the
wait). Governed genesis requires a positive interval in whole seconds. Revision-5 generation and root startup reject cadences that require more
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

Before opening a newly generated network, check `pos.cadence_rounds` and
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
other generations' `/rpc/<chain-id>` paths. Use the scoped path for the demo and external wallets.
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
`scripts/ci/lane-pins.json`. Confirm the generated peer lists use the
addresses advertised to outside validators. The export builds and seals the
image bundle alongside the chain files. The bundles have separate checksum
manifests because the image pins the chain release's checksum manifest.

Stage the release with `public_routes.py --release-source` and serve it at
`/release/`. Before announcing the release, check the deployed HTTPS route
with `python3 deploy/testnet/public_routes.py verify-release "$RELEASE" "$ORIGIN/release"`.
This downloads both manifests and every file they name. Announce the release
URL, chain ID, execution genesis hash, UTB genesis EntryID, both inventory
digests and the image ID and handoff revision from
`validator-container/manifest.json`. The export writes the two inventories.
Publish the authenticated announcement separately. Outside operators
follow the [validator container guide](../../docs/operations/testnet/UPGRADE.md#validator-operators).

Start [execution checkpoint publication](../../docs/operations/sync-seed.md#publishing-execution-checkpoints)
once the generation and release routes are live. The command provisions the
independent replica and starts scheduled exports and catalog alerts.

Keep the verified static release and its trust pin. Use the published freshness policy for the wallet.

For the on-host operator start `python3 deploy/testnet/validator_rpc.py` on
loopback and use `http://127.0.0.1:18485` as the operator RPC. The wrapper
resolves and pages registration log requests and uses the normal gateway for
transaction fanout. Set `--gateway-port` to the gateway's actual loopback port if using an offset.

For the join rehearsal use a separate operator home and the
[validator handbook](../../docs/operations/validator-handbook.md). The election
publishes the joiner's assignment under standing consent. With a pinned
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
checkout. Set `GEN` to the generation directory and provision the evidence parent before starting the watcher.

```sh
install -d -m 0700 "$HOME/evidence/liveness"
tmux new-session -d -s liveness-${GEN##*/} python3 -B -u \
  "$PWD/deploy/testnet/liveness_watch.py" "$GEN" --evidence-dir "$HOME/evidence/liveness"
python3 -B "$PWD/deploy/testnet/liveness_watch.py" "$GEN" --evidence-dir "$HOME/evidence/liveness" --status
```

When generation-file permissions require elevation, use a trusted root-owned
checkout `PACKAGE` and a dedicated absolute path `EVIDENCE` under root-owned directories.

```sh
sudo -n install -d -o root -g root -m 0700 "$EVIDENCE"
tmux new-session -d -s liveness-${GEN##*/} sudo -n python3 -B -u \
  "$PACKAGE/deploy/testnet/liveness_watch.py" "$GEN" --evidence-dir "$EVIDENCE"
sudo -n python3 -B "$PACKAGE/deploy/testnet/liveness_watch.py" "$GEN" \
  --evidence-dir "$EVIDENCE" --status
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
The health endpoint can identify an untrusted journal. A root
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
`docker compose logs --no-color --timestamps --since 1h > "$INCIDENT_LOG"`.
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
# Stop public routing and claims first. Keep the archive outside the generation.
sudo python3 deploy/testnet/backup.py backup "$G" "$ARCHIVE" --public
# Restore only if needed, before any service resumes.
sudo python3 deploy/testnet/backup.py restore "$G" "$ARCHIVE" --live-generation "$G" --public
sudo python3 deploy/testnet/start_generation.py "$G" --public
```

For a public project, close ingress and stop the [snapshot services](../../docs/operations/sync-seed.md#publishing-execution-checkpoints)
first. Omit `--public` for a private project. Verify the chain before
starting the signer separately and resuming snapshots.

Use the **original directory** under the generations root (set with `CHECKPOINT_GENERATIONS_ROOT` for a private rehearsal). The target and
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
they are **not full-host same-network disaster recovery**. If recovery is impossible, follow the launch sequence for a fresh generation.

## Reset

A reset loses all assets. For a public network follow the [launch sequence](LAUNCH.md). Verify and save the old signed history while the roots and gateway are still live. Keep the old authorities live until duties end. Use fresh keys and a new chain ID. Check that the old wallet pin is refused and that the new network accepts a funded transfer.

`reset.py` is for private rehearsals. It destroys the old generation before creating the next one. Supply the verified prior history for a signed generation. The disposable option applies only to a rehearsal without signed history.

## Reward pool (PoS profile)

The governed deployment record in `network/deployment.json` carries the funded reward pool (`rewardPool`, `rewardPoolCodeHash`). The generation's `manifest.json` publishes the address as `pos.rewardPool` for clients such as the PoS visualizer.
The default rate is 2 UCT per 1,000 certified seconds for the whole committee. The pool divides the interval's budget by installed voting weight among the operator payees, up to the available balance.

The pool's commands are the relayer's `ubft pos-relayer tx reward` (each takes `--eth-rpc`, `--pos-deployment` and `--sender-key`,
the account that pays for the transaction). The relayer takes a restricted
deployment file. See [the reward example](../../docs/operations/testnet/UPGRADE.md#6-check-membership-and-signing) for the required fields. The deployment option belongs to the reward relayer.

- `settle`: anyone. It reads the pool's next authenticated root records and closes the next intervals until the pool accepts no more (`--max-steps` bounds a run).
  No operator privilege is involved: the pool decides from the authenticated records.
- `claim`: the payee, the sender being the payee (`--amount-wei`, `--to` the recipient). It pays out a credit the payee has earned.
- `fund`: adds value to the pool (`--value-wei`). Only value sent through `fund` is allocated to rewards: a plain transfer to the pool address is not.

## Driving a handoff (PoS profile)

For `--vr-pos`, Compose starts a `participantN` service in each genesis validator's pod.
The participant checks the network and runs `validator pos-publish --participate`
for an open result. With standing consent that command sends no election
transaction. Keep the participants running. The liveness watcher reports
`vr.rotation` as stalled when a result remains open for three configured cadence
periods after its certified reservation.

The [governed rehearsals](../../.github/workflows/testnet-rehearsal.yml) cover removal, stake increases, two admissions, recovery followed by an ordinary election, outages and penalties. The [bridge workflow](../../.github/workflows/testnet-bridge-pos.yml) also checks wrapping and partial withdrawal, a refused two-seat change and archive restore across a rotation.

See [section 5b](../../docs/operations/testnet/OPERATOR.md#5b-governed-handoffs-and-exact-recovery)
for the operator checks and [the validator handbook](../../docs/operations/validator-handbook.md)
for joining from another machine.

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

For a public project, use `python3 deploy/testnet/observe.py "$G" --public --out "$OUT"` or
`python3 deploy/testnet/pos_sample.py "$G" --public --out "$OUT"`. Use a fresh output directory for each run.

The sampler is `observe.py` (read-only: no key, credential or signing method): `python3 deploy/testnet/observe.py "$G" --out "$OUT"` takes one sample a minute for 24 hours (`--interval`, `--duration`, `--samples`): every root's certified epoch and round, the gateway's `/healthz` and block number, the faucet guard's `/healthz` (its body, with the budget and balance, is kept for the OPERATOR to compare with the reserve: not judged by the tool; the aggregator's `/health` and the `mongo` healthcheck are likewise manual), every service's state, health and restart count, memory of this project's containers and disk use. It prints an `ALERT` and exits 1 for the notification rules above: certified heads stopped for `--stall` seconds (120; no root's round moved, or the execution chain's block at the gateway did not: the roots keep certifying while a stuck shard does not), a service not running or unhealthy, a restart count that went up, disk above `--disk-limit` percent (80), the gateway or faucet not answering 200, a container's memory above `--mem-limit` percent (90) of its limit for `--mem-samples` (5) samples in a row while its tasks stall on memory (cgroup memory pressure, PSI full avg60, at least `--mem-pressure` percent, 1.0; docker's figure counts page cache, which can sit at a limit for a whole run without stalling anyone; without pressure figures the samples in a row alone), an OOM kill in a container, and the execution chain's block rate over the last `--rate-window` seconds (3600) below `--rate-drop` (0.5) of the median of such rates, counted after the first `--rate-warmup` seconds (one window) so that a catch-up when sampling starts, or a later burst, is not the usual rate. These catch a starving shard hours before it stalls . The rehearsal runs it as a four-sample smoke (stage `observe`, `--no-faucet`: the faucet guard's health needs the signer, which a rehearsal does not start); that proves the collection and the alert rules on a runner, not a day on the host.

For a generation made with `--vr-pos`, `pos_sample.py` (same options, same read-only rule, reuses `observe.collect` and `observe.Watch`) adds the contracts' clock and books to every sample, read through the gateway: the registry's `progress()`, `ucTime()`, `recordCount()`, the custody's `recordCursor()`, the election's `thresholds()`, `openResult()`, `liveCount()`, and the reward pool's balance, `available()`, `totalCredits()`, `accounted()`, `nextStart()`. Extra alerts: registry progress stopped (`--stall`), the custody behind the registry's record count for more than `--lag` s, an election result open for more than `--open-limit` s, the pool holding less than it has accounted for, no funded balance left, an unreadable view. On a rehearsal runner use `--no-faucet`; the gateway needs the forwarded address, which the sampler sets. The rehearsal stage `pos-observe` runs it for two samples against the running package. It samples the package where it runs; it says nothing about a host unless it runs on that host.

The hosted rehearsal (`.github/workflows/testnet-rehearsal.yml`) builds the images once
and runs fresh generations on separate runners. Manual dispatch with a stage
list runs the selected PoA checks. With an empty list it runs the full PoA
rehearsal and six governed jobs. Select just one of `recovery_only`, `raise_only`, `outages_only` or `penalties_only` to run a single profile.

Use `rehearse` to test the packaged BFT revision or `rehearse-head` to test
the PR’s exact BFT head. The latter takes precedence if both labels are present.
It builds fresh, pairing the head with the VR contracts in its `xrepo/fixtures.json`.
The release tool derives temporary pins and governed inputs for all runners.
No pins are committed. The image job reports the mode and the full revision
from the built ubft binary, including on package cache hits.

Both PR labels also run **governed PoS** in parallel. The profile uses
`vr-contracts`, UTB and five equal voters on a dedicated runner. Before the
outage it checks gateway and faucet refusals, sends 20 transfers per second for
20 seconds and verifies mining and nonce agreement. After verifying
a signed certificate, `governed-removal` stops validator 5's participant, root,
shard and execution client while keeping its signing authority alive. The test
waits for 600 progress rounds and 1,200 certified seconds. It checks the silent
member's poor-service departure, the acknowledged four-seat repair and continued
certification. The independent quality model replays the certified service rows
and checks the classifications, departure and successor weights. With a build
supporting `--activation-rpc`, it then
publishes an execution checkpoint in epoch 2 using the surviving root's journal.
See `testnet-rehearsal-governed-evidence` for the assessment, service lifetimes,
certificates and checkpoint manifest.

The same labels also run **governed stake raise**, on a runner of its own from
the same images: five equal governed voters, stages `up,governed-raise`, with
election clocks of 300 rounds and 600 certified seconds. One validator adds one
vote unit with `validator top-up`. No installed weight may change before the
epoch boundary; after the next routine election the new weight must be in the
frozen result, the trust base, the shard configuration and `validator status`.
Five seats are needed: with four, the quarter limit leaves every seat one equal
share. The job restarts two validators, checks session fencing and requires a
decisive vote after recreating a root container with its original store. It
uses `--empty-reward-rehearsal` to close an empty interval before funding the
pool. It closes three consecutive intervals, replays the credits, checks one full claim and refuses the same claim again. It then checks retirement and premature maturity. Finally, the disposable run starts the old identity with an empty
store. It must report a signing conflict while the other roots keep certifying.
See `testnet-rehearsal-raise-evidence`.

**Governed stake values** use the existing `governed-foundation` stage on a private eight-validator generation.
Use `--quality-genesis-units 1,2,2,2,2,2,2,2` with the test profile and its default election clocks.
The optional pair `--quality-min-bond` and `--quality-voting-limit` sets genesis values in UCT. Leave both
out for this rehearsal to start at 100 and 200 UCT. The stage uses `foundation.py change stake-values
--min-bond 120 --voting-limit 150` and saves both elections in `stake-values.json`. The first keeps all eight
members and their votes. The next must remove the member below the minimum and give each survivor 15 votes.
Use the same two disposable signer sets and private RPC adapter as for the five-validator Foundation stage.

**Governed timing change** (`governed-parameters`) runs by hand on its own generation: five equal voters,
`--block-interval-ms 2000`, election clocks of 300 rounds and 600 certified seconds, and the signers of a
disposable `foundation.py init` directory passed with `--governor-signers`. Start `validator_rpc.py` on the
private gateway, then run `rehearse.py --stages up,governed-parameters` with `--foundation-dir` and
`--foundation-rpc`. The stage queues a change of all four timing values and the way back together, stops one
validator over the first switch and requires it to catch up. After each switch it checks the record in every
validator's state and the block interval over 60 blocks. The registry requires both 2,000 progress units and one certified
hour. Allow 80 minutes for this rehearsal. The result is `timing-change.json`.

**Governed join** starts with four equal voters and runs the participant command from the rehearsal.
The first bidder joins with 100 UCT. With root 2 stopped, a new certified block
and a committed quorum certificate must show the fifth root signing. Removing
its weight from that certificate must put the remaining weight below quorum.
Root 2 must then catch up and sign again. The next election seats a 200 UCT
bidder with ten votes. At the certified freeze parent the rehearsal checks
the published award and the refused twenty-vote trial against the same
assignment. Both handoffs must appear in
the served history verified from genesis. See `testnet-rehearsal-join-evidence`.

**Governed recovery** runs on its own four-validator generation. It uses
`up,governed-recovery`, automatic recovery off, and a tagged binary only on
the private roots. It checks the next ordinary handover, all four voters, payments before, during and after, and signed history through the successor. The nightly schedule and single-profile dispatch use the package pins. A ready, unlabelled PR touching recovery, handover or root consensus can also select other affected profiles. See
`testnet-rehearsal-recovery-evidence` and [CI lanes](../../docs/ci-lanes.md).

The nightly run also selects outages and penalties. Outages stops all shards for 300 seconds, restarts the roots together, then restarts one validator and its execution client. It compares certified block bytes, applied records and balances. Penalties checks two offences, settlement, reporter claims and a lost election result. The bridge workflow's `rest_only` dispatch checks native wrapping and partial withdrawal, a refused replacement and a restored archive with signed history.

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

`generate.py --utb` (enabled by default) gives every root, shard node and the aggregator the signed-history profile with one pin (the genesis EntryID in `network/utb-genesis.id`, passed as its own argument). `--utb-aggregator integration` (default) is the integration aggregator (genesis entry file, own append-only store); `--utb-aggregator upstream` is the upstream-facing aggregator (a one-entry tagged bundle `network/utb-bundle.cbor`, `UTB_EXPECTED_NETWORK`, its history in its MongoDB). The images must be built with the matching `build-images.py --aggregator-variant` (pins `aggregator-go` / `aggregator-go-upstream`); `generate.py` refuses a mismatch. The hosted PoA rehearsal passes the pinned binary with `--ubft`. At startup and after reset it fetches the gateway's trust-base history and verifies the single genesis entry against the generation's pin. After the handoff stages, the rehearsal stage `utb-live` checks that the aggregator's history holds exactly the roots' epochs, each entry admitted once, nothing refused and no version 1 trust base consulted.
