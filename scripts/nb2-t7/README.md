# NB2 v1.1 paired smoke lane

Run this in a dedicated bft-core checkout on the dev server. It takes a lane slot,
starts MongoDB and the four paired validators, enrolls their signing authorities,
and enables signed UTB history at genesis. On exit it stops the processes and
MongoDB it owns and releases the slot. Check out a BFT merge commit in a fresh
worktree without `test-nodes` and build both BFT tools from that commit. Keep
the run's output outside that checkout.

On cancellation, the launcher sends TERM to the lane's process group and
escalates to KILL if any member is still running after 60 seconds. It releases
the slot by owner and token once the processes have exited and Docker confirms
the run's MongoDB container is gone. A failed teardown leaves the claim held.

The launcher defaults to [qualification-pins.json](qualification-pins.json) for
the historical lane. For the bridge campaign, set `NB2_PINS` to
[pins.json](pins.json), which also supplies the packaged deployment's reviewed
artifact hashes. The launcher checks the selected source and binary revisions
and writes the verified selection to `$NB2_OUT/pins.json`. Both the driver
and the descriptor generator consume that file. Historical replays continue to
use the pins recorded with their original evidence. The campaign's
`wireProfileSource` is the bft-core commit whose documents the wire profile names. The build
index verifies and binds the current specification and holder amendment.
Clone the pinned contracts, plug-in, Ureth and aggregator repositories separately.
Use Linux, Go, Node 22, Forge
and Cast 1.8.1, and solc 0.8.37. Build at most four jobs in parallel.

```sh
# In the pinned unicity-pos-contracts checkout.
git submodule update --init --recursive
forge build --force --use /path/to/solc-0.8.37 -j 4

# In the pinned aggregator-go checkout.
CGO_ENABLED=1 go build -p 4 -trimpath -o /path/to/bin/aggregator ./cmd/aggregator

# In the pinned Ureth checkout, or use its attested executable.
cargo build --locked --release -j 4 -p unicity-reth

# In the dedicated bft-core checkout, with all paths absolute.
GOFLAGS=-p=4 make build
go build -p 4 -o build/utb-evidence ./scripts/utb-evidence
NB2_CONTRACTS=/path/to/contracts NB2_PLUGIN=/path/to/plug-ins \
NB2_URETH_SOURCE=/path/to/ureth-source NB2_LANE_SLOT=2 \
AGG_BIN=/path/to/bin/aggregator URETH_BIN=/path/to/ureth \
NB2_OUT=/path/to/new/smoke-evidence scripts/nb2-t7/run.sh
```

The launcher builds the plug-in from a Git archive of the pinned commit in a
fresh directory before acquiring a slot. It installs from the tracked lockfile,
records the generated files in `plugin-lib.sha256`, and removes the build tree
after the lane stops.

On the shared dev server, use a free private slot 2 and set `NB2_LANE_SLOT=2`.
Slot 0 serves the public testnet. Avoid `wait` there because it tries slot 0
first. The launcher takes its claim before starting MongoDB. The driver
authenticates UTB history under the deployed genesis pin and waits for finalized
B1 import of every required signer epoch before broadcasting a return. The
resulting descriptors bind the imported-tip verifier and the wallet build.

The current campaign pins require the governed registry with block history.
The paired launcher starts the older registry. With these pins the driver
stops at the registry check before deploying the vault. The historical pins
and the governed package exercise different deployments.

The smoke lane deploys the full production graph at K=64/B=16. It checks the T3/T4
artifact hashes and the registry runtime, then binds the deployed runtime hashes in
Γ and the dependency pins. Creation uses the testnet package's retry-aware Cast
path. The paired genesis funds the development sender. The recipient accounts and
the vault use test value.

The default workload deposits 100 wei, splits the root into 40 and 60 wei branches,
pays the first by ordinary redeem, transfers the second to another holder, and
pays it by recovered redeem after receipt-chained packets. The driver uses the
merged T2/T5 plug-in for signatures, verification, proof acquisition and recovery
packets. It compares each deposit, progress, completion and payout log in full
against the certified receipt and checks custody and recipient balances. The evidence
directory contains Γ, dependency descriptors, build hashes, exact calldata, signed
lineages, packet checkpoints, mined receipts, and canonical receipt proofs with
transaction hashes, resulting block hashes/heights, transaction indices and
receipt-local log indices.

The driver takes these workload parameters.

| Variable | Default | Meaning |
| --- | --- | --- |
| `NB2_ROUTE` | `both` | Use both payouts from one split or use `recovered` to dedicate the deposit to the recovery workload. |
| `NB2_TRANSFERS` | `1` | Number of ordinary holder transfers on the recovered branch, 0 through 600. |
| `NB2_SPLIT_DEPTH` | `1` for both, `0` for recovered | Total ancestors split along the recovered branch up to 20. Extra splits leave one-wei sibling balances outstanding. |
| `NB2_PACKET_OPERATIONS` | `2` | Maximum cut size, 1 through 16. A cut shrinks to fit the hard transport caps. Use 1 for the one-source control. |
| `NB2_RECEIPT_PRIMARY_RPC` | local validator | Loopback receipt source, checked against the paired genesis. |
| `NB2_RECEIPT_ALT_RPC` | unset | Comma-separated loopback alternatives tried when receipts are missing, pruned, not yet certified or over a provider's response limit. |
| `NB2_SEAL_SPACING` | `11` with paced artifacts and a certified block interval of at least 1 s, otherwise `0` | Blocks between seals in the native vault and every factory-activated vault (contracts#114). Only the paced pins support a positive override. The lane records the applied spacing in `seal-spacing.txt` and each `deployment.json`. |

For a post-T6 scenario, set `NB2_SCENARIO_DRIVER` to an absolute executable path.
It receives the evidence directory, the lane RPC URL and the aggregator URL as
arguments after the pinned contracts deploy. It starts with a fresh vault and
can drive the load generator and separate signer, relayer and archive processes.
The built-in smoke is the default scenario.

The driver checks the finalized imported tip through the local paired validator. The T7
launcher enables replicated shard archives so long runs can pass the default
256-block live journal bound. It retains the full execution proof sources.

## Qualification measurements

Use the same setup and a new output directory per generation.

| Variable | Workload |
| --- | --- |
| `NB2_QUALIFY_COSTS=1` | Exercise all three application-sized lineages through payout. Use `NB2_QUALIFY_CASE=transfer-600`, `transfer-600-split-1` or `split-20` to run one. |
| `NB2_QUALIFY_CUSTODY=1` | Pay 129 one-wei returns across two rotations, refuse the first payment on both routes, authenticate the mined failed retry, and race independently funded ordinary and recovered bidders for the last payment. |
| `NB2_QUALIFY_OFFLINE=1 NB2_QUALIFY_CASE=transfer-600-split-1 NB2_PACKET_OPERATIONS=16` | Stop the wallet after persisting its signed burn. Certify it in a relayer, checkpoint after 336 operations and stop the preferred archive. Seal two real segments, restore Progress from a second validator and settle the recovered burn after folding those seals. |

On the offline workload, set `NB2_ARCHIVE_SEGMENTS` for the number of real
seals and `NB2_ARCHIVE_WINDOW` for the number of segments prepared in each
window. Each new window uses the previously certified head for its burn
anchors. Use `NB2_QUALIFY_CASE=archive-only` for the short-lineage control.
At 1,026 segments or more the runner checks that both eligible ordinary
transactions exceed the signed-byte cap before payout. Use at least 2,080
segments for the short-lineage control at the 524,288-byte cap. Set
`NB2_OFFLINE_PEAK=1 NB2_ARCHIVE_SEGMENTS=12 NB2_LOAD_SKEW=1` to restore
from the late checkpoint during a concentrated load window. It uses separate
load and relayer payers and records seal arrivals and backlog during each
advance.

Set `NB2_OFFLINE_EXTERNAL=1` to run settlement from another device over
loopback forwarding. After the holder exits and the preferred archive stops,
the launcher writes `.offline-handoff` with the private scratch path. The
device needs the signed burn backup, its certified bytes, the deployment and
checkpoint evidence, and a funded relayer key. Omit the holder's spending key.
Run the driver with `NB2_RESUME_STAGE=settle` and the alternate archive. Copy
the resulting settlement evidence back before removing the handoff marker.

Set `NB2_RECEIPT_LIMIT=1` on the custody workload to check the 4,083-byte
bridge-receipt limit (bft-core#1355). It runs only on a VR generation with the
rule latched at genesis. From the campaign harness checkout, use the standard
launcher with the campaign pins. Place `ubft` and `utb-evidence` built from the
`bft` merge commit in those pins under the harness checkout's `build/`. Supply
clean checkouts, Forge artifacts and binaries at the selected revisions, and the
fresh VR hook measurement taken with that Ureth build:

```sh
NB2_PINS="$PWD/scripts/nb2-t7/pins.json" \
NB2_CONTRACTS=/path/to/contracts NB2_PLUGIN=/path/to/plug-ins \
NB2_URETH_SOURCE=/path/to/ureth-source AGG_BIN=/path/to/aggregator URETH_BIN=/path/to/ureth \
NB2_LANE_SLOT=2 NB2_OUT=/path/to/new/wrapped-controls-evidence \
VR_LANE=1 VR_AGG=1 VR_UTB=1 BRIDGE_RULE=1 BRIDGE_NATIVE=1 \
VR_FRESH_MEASUREMENT=/path/to/fresh-vr-hook-measurement.json \
NB2_QUALIFY_CUSTODY=1 NB2_RECEIPT_LIMIT=1 scripts/nb2-t7/run.sh
```

Leave `NB2_QUALIFY_COSTS`, `NB2_QUALIFY_OFFLINE`, `NB2_QUALIFY_ERC20`,
`NB2_ERC20_MODE` and `NB2_RESUME_STAGE` unset. The driver refuses to start if
`NB2_RECEIPT_LIMIT=1` would select any workload other than native custody, or if
the genesis pins no emitters. The driver deploys a forwarder contract. The
forwarder makes the inner call, passes its value on and then logs padding of its
own. The driver covers three calls: the load deposit, each packet of the late
return's recovery run, and the payout that seals segment 0. It first sends each
call with 6,000 bytes of padding and checks the following:

- `eth_call` returns `-32055` with a projected length over the limit;
- no block includes the transaction in the eight blocks after the head seen
  before submission;
- neither emitter logs in that window;
- the vault state, both emitters' storage roots, and the sender's nonce and
  balance are unchanged.

It then clears that nonce and sends the same call with 32 bytes of padding. That
receipt must fit within the limit, end with the forwarder's log, and yield a
verified receipt proof. The forwarded deposit backs every load claim.
Late-advance consumes the forwarded Complete and the forwarded seal-0 receipt on
chain. The results are in `receipt-limit.json`, and each call's files are named
`*-oversized.receipt-limit.json` and `*.receipt-length.json`.

The wait for those eight blocks has an elapsed deadline set by
`NB2_EXCLUSION_TIMEOUT_MS` (default 300,000). If the chain stalls, the driver
fails and names the call, the transaction hash and the last height it observed.
`drive.sh` sets no deadline of its own and relies on the driver's deadline for
this wait.

Set `NB2_LOAD_SEGMENTS=12 NB2_LOAD_SKEW=1` on the custody workload for
concentrated bucket traffic and simultaneous gap advancement. Set
`NB2_COMPARE_SINGLE_SOURCE=1 NB2_PACKET_OPERATIONS=16` on the smoke workload
to compare the same lineage and terminal verdict with one-source and packed cuts.

These runs use disposable value and a wallet input marked for measurement. The
driver records the wallet's admission result separately from the explicitly
authorised test burn. Private wallet files and the signed handoff live in the
driver's private scratch directory. The offline run covers two real seals.
Qualification of the peak window and oversized archive history requires further
measurements.

The throughput report keeps the former twice-peak ratio as telemetry. Qualification
requires positive net progress `q > A(τ)`, the funded holder and service windows,
and certified payment after restore. Oversized runs beyond the holder window are
stress evidence.

During a run, `probe-qualification.py RUN LANE RECEIPT_PATH` checks the chain
identity, graph and proof settings on all four validators, then reads that raw
transaction by block hash and index through the public relay. Pass a mined
failed receipt path to exercise the failed-retry read.

`check-qualification.py --repo BFT_CORE --ureth URETH --artifacts FORGE_OUT --plugin PLUGIN --ureth-bin URETH_BIN
--output MANIFEST RUN...` rederives artifact, domain and pin digests and indexes
the public evidence. It records test measurements. Fundable fee and peak-window
envelopes need measured bounds for the combined qualification workloads.

## Private ERC20 qualification

Start the same launcher under nohup with `NB2_LANE_SLOT=2`,
`NB2_LANE_OWNER=nb2-1038-qual` and `NB2_QUALIFY_ERC20=1`. The launcher
claims the private slot before starting the lane. Use the
existing UCT build inputs above. Also set:

- `NB2_ERC20_CONTRACTS` to the clean #107 merge checkout `de62921f1`
  with its recursive submodules initialized and solc 0.8.37 cached for Forge.
- `NB2_ERC20_PLUGIN` to the clean #99 merge checkout `43c4535de` for the
  qualification workload, or the #101 merge below for the admission workload.
- `NB2_ERC20_ORACLE_SOURCE` to a clean bft-core checkout at the `erc20Oracle`
  of the selected pins and `NB2_ERC20_ORACLE_REV` to that commit. For the
  historical lane it is the #1338 merge. Run the Go oracle from that checkout
  before starting the lane: `go test -count=1 -run '^TestERC20FlatReturnVectors$'`
  in `./reference/nativebridge`, or in `./nb2ref` for the historical one.

For the paced campaign select `NB2_PINS=scripts/nb2-t7/pins.json`. Set
`NB2_ERC20_CONTRACTS` to the same pinned contracts checkout as
`NB2_CONTRACTS` and use the plug-ins revision selected by those pins.
The historical launcher selects its original factory and vault ABI and
records zero spacing for both assets.

To use slot 3, enter a separate network namespace with only loopback up
and set its ephemeral port range to 40000–60999. Run the launcher as the
lane user with `NB2_LANE_SLOT=3` and `NB2_HOST_NETNS` set to the original
namespace identity from `readlink /proc/self/ns/net`. Stage the pinned
MongoDB image's `mongod` and `mongosh` binaries and its image reference
in `NB2_MONGO_BIN_DIR`. Populate the npm cache before entering the
namespace and set `npm_config_offline=true` inside it. The normal slot
lock is shared with the host and the listener checks run in the namespace.

The launcher builds the ERC20 contracts and SDK from fresh exports of their
pinned Git trees before taking the slot. For slot 3, MongoDB uses a private
data directory for each invocation, which the launcher removes after teardown.
On slot 2 the Docker container and volume use the invocation's random
claim token in their names.

After the certified 40/60 UCT control the runner deploys two disposable tokens with separate
vaults. Both use authenticated activation evidence and the TypeScript wallet.
With ERC20 qualification enabled, a configured scenario hook runs after both
ERC20s finish and receives the generation that has already run the UCT control.
The wallet input keeps funding qualification false. The private scenario
authorizes test locks and burns after recording the wallet's admission refusal.
The fee token charges one unit on a delegated deposit and exercises expensive
work below the vault's token call caps. Each asset runs two nested splits,
ordinary and recovered payouts, a recipient block and an independent retry.
The holder exits before the signed backup is certified. The recovered payout
restores a Progress receipt after the preferred archive stops.

The fee scenario defaults to 72 real seals, including a checkpoint at 64
folded gaps. Set `NB2_ERC20_FEE_SEGMENTS=12` for a shorter rehearsal.
Counters, raw signed transactions, receipts, authenticated log locators,
costs and backlog observations are written inside the run directory.
The summary verifies the advance chain from the completed Run through the
paid receipt and reports separate reserve totals for the 64-gap prefix and
the complete path to payout. Both totals apply to the measured workload.

Rebuild the pinned verifier and summarize a finished run offline with
`python3 scripts/nb2-t7/summarize-erc20.py RUN OUTPUT --plugin PLUGIN_CHECKOUT`.
Use the #99 merge checkout above. With the npm cache populated, set
`npm_config_offline=true` to replay without network access. The verifier
authenticates the receipts from the run's trust pin, decodes the signed
relayer transactions, and recomputes the reserve from their bids and receipts.

For #1345, set `NB2_QUALIFY_ERC20=1 NB2_ERC20_ADMISSION=1` and point
`NB2_ERC20_PLUGIN` at a clean checkout of the plug-ins #101 two-parent merge
`f38ef9b2f7e4042ba742198f989764d7cc0c69b0`. Leave `NB2_ERC20_PLUGIN_REV`
unset to use the tracked admission pin, or set it to that full commit ID.
The launcher refuses any other revision, including the #101 PR tip `33f6d7f26`.
The fee-token run records `recovered/admission-run-plan.json` before sending
Start. It checks the planned cuts against their actual receipts and signed
envelopes, including at least one maximum-operation Resume. The live runner
uses trial calibration for its disposable workload.

The offline width regression can run against the saved #1038 workspace and
its `native-width` evidence without acquiring a lane slot.

```sh
bash scripts/nb2-t7/replay-erc20-max-resume.sh \
  "$HOME/nb2/1038-qual" "$HOME/evidence/1038-qual/native-width" "$new_evidence_dir"
```

### ERC20 release calibration

Set `NB2_QUALIFY_ERC20=1 NB2_ERC20_ADMISSION=1 NB2_ERC20_CALIBRATE=1` and
`NB2_ERC20_FEE_SEGMENTS=72`. Use the clean plug-ins #101 merge checkout and
the admission pin described above. The fee-token lane
offers up to 16 operations in Start and restores from the matching certified
checkpoint. Its sealer starts before Start and continues through alternate
archive restoration, Resume and three-gap catch-up. The driver records the
actual packet shapes, the observed segment interval around each phase and
the payer's finalized and pending state at each signing attempt.

The calibration waits for 64 published seal proofs before starting Advance.
It then measures consecutive usable proofs over this queued prefix. Each
Advance window starts when its last required seal is observed available,
before reading proofs, authenticating them and assembling calldata. It ends
when the relayer verifies the returned proof. Observed segment snapshots
from the reader's `latest` block tag bracket each call. The opening read
follows the start timestamp and the closing read follows verification.
The consecutive measurement includes overhead between calls and reports
the segment-64 checkpoint separately. The audit also counts seals between
consecutive end snapshots, including any wait for load.

After teardown, authenticate the measured calls and seal chain with the
built release SDK. Replay the candidate batch and terminal suffixes separately
against the native execution and contract pins from the #1038 fixtures.

```sh
node scripts/nb2-t7/audit-erc20-calibration.mjs "$run" "$sdk_lib" "$audit_json"
bash scripts/nb2-t7/replay-erc20-gap-calibration.sh \
  "$HOME/nb2/1038-qual" "$HOME/evidence/1038-qual/native-settlement" "$new_evidence_dir" "$sdk_lib"
bash scripts/nb2-t7/replay-erc20-start-calibration.sh \
  "$HOME/nb2/1038-qual" "$HOME/evidence/1038-qual/native-width" "$new_start_evidence_dir"
```

The native Start uses 16 operations and 32 pages, with the archived wide
deposit, allocation, and certification witnesses. Pass `narrow` as the fourth
argument to replay the same lineage in one-operation cuts with direct receipt
shapes and verify each cut against the candidate wire caps. The terminal replay
covers a full three-gap advance and both payout routes
at suffixes zero through two, with a concentrated 127-position scan,
seal and expensive token calls. The recovered cases use full gap witnesses
and a certified predecessor at the 49,152-byte trie-leaf limit, alongside
a separately certified one-byte-larger leaf that the verifier refuses. The live audit
reports observed proof timing, arrivals, funding and nonce usage, and
recomputes a candidate reserve using the sampled inclusion windows.
The audit authenticates successful receipt logs and certified header
timestamps. It matches signed bytes to archive locators and uses the
recorded transaction gas, signing balances, and timing observations.
The live driver verifies failed receipts at capture, and the audit checks
the archived failure status and verification flag.
The native replay uses synthetic authority and seeded custody. Both sets
of measurements leave real-value qualification closed pending release-wide
shape, timing and funding bounds.

## Focused regressions

Run these from bft-core on the dev server. They do not acquire a slot or start
MongoDB. The TypeScript test uses the pinned SDK build and exercises its
receipt-trie check after a primary HTTP 413.

```sh
python3 scripts/nb2-t7/lane_test.py -v
review=$(mktemp -d)
trap 'rm -rf -- "$review"' EXIT
bash scripts/nb2-t7/build-plugin.sh "$NB2_PLUGIN" "$(jq -r .plugin scripts/nb2-t7/qualification-pins.json)" "$review/plugin"
printf '%s\n' '{"type":"module"}' >"$review/package.json"
ln -s "$review/plugin/packages/native-bridge-plugin/lib" "$review/sdk"
cp scripts/nb2-t7/{offer,offer.test,receipt,receipt.test,reconcile-offer}.ts "$review/"
"$review/plugin/node_modules/.bin/tsx" --test "$review/"*.test.ts
```

The payment driver saves each signed offer under its transaction hash before
sending it. The adjacent JSONL file records exact hash acknowledgements, lookup
outcomes, and timings. After an ambiguous reply the driver checks the same
hash and retries only the saved bytes on a confirmed miss. An already-known
or low-nonce refusal requires independent evidence of that hash. Exhausting
the attempts leaves the signed packet and its trace in the evidence directory.

To reconcile a single saved offer from a stopped process, use the staged SDK
and pass the original `.offer` path and the RPC for its network. The command
verifies the file against the hash in its name, then looks for that transaction
before it can resend the saved bytes.

```sh
"$review/plugin/node_modules/.bin/tsx" "$review/reconcile-offer.ts" "$offer" "$rpc"
```

Run `python3 scripts/nb2-t7/summary_test.py ARCHIVED_ROUND_2_RUN --plugin PLUGIN_CHECKOUT -v`
to test a tampered receipt proof and an empty signed transaction against
disposable copies of the archived evidence.
