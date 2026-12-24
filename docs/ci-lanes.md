# CI lanes: the combined UTB / P85 / any-age lane on GitHub-hosted runners

`ristik/bft-core` is public, so every job runs on a **standard** GitHub-hosted runner (ubuntu-24.04: 4 CPU, 16 GB RAM, a disk of which about 14 GB is
free before pruning). Nothing larger is assumed. This page is the operator's guide to `.github/workflows/ci-lane.yml`.

## What it runs

`scripts/utb-lane.sh`, the same script and the same assertions as on the Mac: one fresh genesis, the P85 recovery machinery, the signed trust-base
(UTB) profile from the first voting epoch, the aggregator of its pin, the reference client and the JS SDK client, the any-age registry checks (the
acknowledgement block installing both entries), and the evidence-pack checker. The protocol 6/7 bridge steps (the any-age L1 token and its vault release,
the consolidated and the long-history redemptions) and the native-bridge-plugins input were removed with that bridge (bft-core#1106); the UTB steps'
original token is now a certificate of the aggregator's. Nothing is relaxed for CI. The differences are the inputs (pins, below), Linux portability, and where the
evidence goes.

The lane exercises protocol revision 3 only: no `--successor-derivation`, no protocol pin and no standing VR build. Exact-K recovery on the amended
revision-4 (standing, `D3-checkpoint-quality-v1`) profile is the testnet-package stage `vr-exactk-recover`, below.

## Exact-K recovery on revision 4 (manual package stage)

`deploy/testnet/rehearse.py --stages up,vr-exactk-recover` (`deploy/testnet/vr_exactk.py`) runs on a fresh generation made with `--vr-pos --utb --governed-genesis --quality-profile 1 --vr-recovery-after 0`
from a vrdev `ubft` (its `vr-freeze.hold` marker holds the election's Freeze; no other hook is used) and the helper
`go build -o BIN ./deploy/testnet/checkpoint-evidence` (`--checkpoint-evidence BIN`). It is **manual, not in CI**: it needs the vrdev build, which no hosted workflow
builds, and one whole generation of its own. The first election commits J; the stage stops the shard nodes of enough members that J's EVM quorum cannot form (no product
hook stalls the acknowledgement), releases the Freeze, observes a 3 minute stall window (`exactk/stall-window.json`: root rounds, EVM, anything waiting for an operator),
then asks the roots for the exact recovery (the plan request `ubft root handoff propose --vr-recovery` sends) and asserts: exactly K is restored (recovery kind, K's
identities, superseding J, no proofs, no readiness), the recovery epoch activates and acknowledges, custody's positions are unchanged, the election and VR show J's result
as Recovered, and the recovery's UTB entry opens with `ubft trust-base checkpoint-export` / `checkpoint-open`. Run time after `up`: see the PR that added it. Evidence:
`<evidence>/exactk/`. The generation must run the automatic exact recovery off (`--vr-recovery-after 0`, written to every root and to the release manifest; the
stage refuses otherwise): at the observed 2 rounds/s the packaged 240-unit deadline would fire inside the stall window and spend the one recovery before the stage asks.

`--stages up,vr-exactk-member` (`deploy/testnet/vr_exactk_member.py`) is the same stall on a primary whose members differ from K's -- the case `vr-exactk-recover`
cannot have, since there J and K share their members, so the stops that deny J also take K's own quorum away. On its own fresh generation it binds a joiner into
the registry and lets the next election seat it (the committee becomes K, five seats); a second joiner then binds while an election is already reserved, and the
seated one requests retirement, so the next election's roster is K without the retiring member and with the new one. That election's Freeze is held with the vrdev
marker, which is set only once a boundary has settled -- the election held is the first reserved after the retirement, never one already in flight. The stops are
chosen from the weights of K's installed shard configuration (both installed committees are asserted to carry unit weights), and every sample of the stall window
re-reads the shard services that run and states both sides -- J below its request threshold, K at or above its own -- so an EVM that stays flat because K lost its
quorum cannot pass for the Freeze. The recovery must then restore exactly K -- the retiring member still seated (retention) -- and the same assertions as above follow. Manual for the
same reasons, and it needs a fresh generation of its own, made with `--vr-recovery-after 0` as the stage above: its stall window is longer than the packaged
automatic-recovery deadline (240 units, about 120 s at the observed rate), so an automatic recovery would fire inside it; the stage refuses a generation whose
manifest does not say `vr_recovery_after: 0`. Evidence: `<evidence>/exactk-member/`.

`--stages up,vr-exactk-auto` (`deploy/testnet/vr_exactk_auto.py`) is the same stall with **no operator command**: it requires a generation that leaves the automatic
exact recovery on (`--vr-recovery-after N`, N > 0; it refuses `0`, the mirror of the two stages above) and never asks for anything. It first throws the same stall
away (Freeze held, J's shard quorum denied, K's own kept up), then asserts from the roots' own evidence that the recovery came from the policy: `vr.recovery.due`
on every incumbent with the generation's deadline (`afterProgress` = `vr_recovery_after`, `age` >= it), the recovery's Prepare and its H committed no earlier than
H + that deadline, `vr.recovery.endorsed` from the incumbents, and then the same exact-K facts as `vr-exactk-recover` (kind, K's identities, superseding J, no
proofs, no changes, the acknowledgement as the Freeze parent's direct child, custody unchanged, the UTB entry, J's result Recovered). Progress is recorded at H, at
the deadline, at the Prepare, at the Freeze, at the recovery's H and at K's acknowledgement. `p_H` is the pending primary's `Offset - 1` and H's round its
`First - 1`, both from the RecoveryAck the acknowledgement projects, so the round-to-progress conversion is the product's; the Freeze has no log line, so a watcher
samples the observer's staged candidate through the window and brackets it (the candidate leaves staging at the Freeze). The automatic recovery's plan is held by no
operator, so the readiness-receipt and plan-candidate checks of the manual stage are not applied -- the record and the candidate bundle are still checked against
each other, and both `pops` and `changes` must be zero. Evidence: `<evidence>/exactk-auto/`.

`--stages up,vr-ack-progress` (`deploy/testnet/vr_ack_progress.py`) measures what `T_ack` is settled against (design v2.1 §6): the healthy root progress from an
election's H to J's acknowledgement, on three ordinary elections in one generation -- a baseline, one with a J root restarted right after H commits, and one with a
J shard node restarted right after H commits so that it has to catch up. Each measurement comes from the acknowledgement's own record (p_H = `Offset - 1`, the
healthy age = `record.progress - p_H`), cross-checked with the `rootRound` the roots log for H (the record's `HRound` word must equal it) and timed from that log
line to the record's arrival. The comparison with `T_ack` is reported, not asserted: a healthy acknowledgement slower than the trial value is the finding the stage
exists for. It needs no vrdev marker and no helper. Evidence: `<evidence>/ack-progress/`.

## Dispatching it

Actions -> `ci-lane` -> Run workflow (`workflow_dispatch`), inputs:

| input | values | meaning |
|---|---|---|
| `lane` | `combined` / `overbound` / `abort` / `t6` / `ureth-targeted` / `all-live` / `x4-shadow` / `x4-rewards` / `x4-exit` / `build-only` | one kind, or `all-live` = combined + overbound + abort + t6 (each on its own VM), or the builds and their provenance checks only (see Step 2 below) |
| `inject_failure` | `none` / `after-builds` / `in-lane` | a harness failure to test the failure path: fail after the builds are verified (no lane started) / fail the lane deliberately after step `utb_step_u1`. Honoured only by this workflow (`CI_INJECT_FAILURE`, and `CI_INJECT_FAIL_AFTER` which `p85-recovery-steps.sh` honours only when `GITHUB_ACTIONS=true`); it adds a failing step and weakens no check. |

A `workflow_dispatch` workflow has to exist on the default branch to be dispatchable (dispatching a workflow that exists only on a branch answers HTTP 404;
checked 2026-10-20 with `gh workflow run --ref`). Until the file is on `main`, a lane run is started by pushing a branch named `ci-lane-run/<name>`:
the push event reads its inputs from `scripts/ci/run-inputs.json` of that branch. There is no `pull_request` trigger. The nightly `schedule` (below) is in the file but fires only from the default branch's copy of it.

## Jobs and artifacts

| job | does | publishes |
|---|---|---|
| `plan` | resolves the inputs | - |
| `build-ureth` | clean checkout of the pinned ureth commit, locked release build of `unicity-reth` (`scripts/ci/build-ureth.sh`) | `ureth-linux`: the binary, `commit.txt`, `sha256.txt`, toolchain, flags, `Cargo.lock` hash, workflow run identity |
| `build-tools` | `make build` (ubft), the Go lane tools (`utb-evidence`, `evmtx`, ...), the aggregator from its pin (VCS stamped, provenance directory), the lane's chain-free self-tests | `bft-tools` |
| `build-sources` | pinned contracts (with `forge build` output and solc), JS SDK (`npm ci`, build, production dependencies only) | `sources` (two `tar.zst` with digests) |
| `run-lane` | downloads **only those artifacts**, verifies each against `scripts/ci/lane-pins.json`, starts Mongo, runs `scripts/utb-lane.sh --prep` and the lane, finalizes | `lane-evidence`, `resources-*` |

The run job has no Rust target, no Go build cache and no Go or Rust toolchain; the Go tools it needs are prebuilt binaries (`LANE_TOOLS_DIR`, and
`lane_go_run` / `lane_buildinfo` in `scripts/lib/portable.sh` replace `go run` and `go version -m`). The lane's self-test compiles Go test binaries, so it runs
in `build-tools`; the run job's preflight checks its recorded result for this very commit (`LANE_SELFTEST_LOG`).

## Pins

`scripts/ci/lane-pins.json` is the reviewed input manifest: full commits of ureth, aggregator-go, contracts and the JS SDK (and of bft-core itself, below), the
Rust / Go / Node versions, the Foundry release and its archive digest, the Mongo image digest. It is **not** `deploy/testnet/pins.json`.

**Pinned product (campaign runs).** `components["bft-core"]` is the frozen PoS release product commit. A pull request, the nightly and a default dispatch build `ubft` and the Go tools from the commit under test and never read it. A dispatch with `product: pinned`, or `"product": "pinned"` in `scripts/ci/run-inputs.json` of a `ci-lane-run/**` branch, builds them instead from a separate clean checkout of exactly that commit (`build-tools.sh` with `PRODUCT_DIR`, verified by `check-pins.sh git bft-core`); the harness (workflow, scripts, self-tests) stays the commit under test. The tools artifact records `product-commit.txt`; the run job accepts a product that is not the commit under test only when it equals the pin, and exports it as `LANE_PRODUCT_COMMIT`, which the binaries' stamp checks in the lane preflights use in place of HEAD. The plan's job summary records `product: pinned`.
**Each product has its own dependency set** (bft-core#1139). The frozen product requires the protocol 6/7 bridge precompile 0x0105 and carries the pre-VT-15 SealRegistry, so it cannot run with the components' ureth (`unicity/main`, without 0x0105). `components["bft-core"].dependencies` holds its own ureth and contracts commits, the release manifest's (`10552af2`, `7b510f6b`). Every job reads its manifest through `scripts/ci/lane-product.sh manifest`, with `LANE_PRODUCT` set from the plan: `checkout` is `lane-pins.json` itself, and `pinned` is a copy with the dependency set applied. So `build-ureth`, `build-sources` and the run job build and check the frozen product's ureth and contracts. The run job refuses binaries whose product does not match the set it read. `product: pinned` runs the live lanes only; T6 and `ureth-targeted` always build the commit under test and are refused. The frozen product stays bound to the old generation (no execution revision, V1 profile-hash domain); the checkout's B1 profile commits execution revision 1 under `UNICITY_B1_PROFILE_V2` (bft-core#1199), so the two generations have different profile hashes and genesis identities, and each side refuses the other's profile. `lane-product.sh compat` reads the checkout's native set from `evm/registry/projection/execrev.go`. Moving the product pin is a release-process step, not a pin batch.
**Compatibility check.** Each ureth record declares the Unicity native precompiles it registers (`nativePrecompiles`, name to address). The plan runs `lane-product.sh compat all` on every run, PRs included: the checkout's `engineapi/profile.go` `unicityNativePrecompiles` must equal the components' ureth set, and the pinned product's file (from history) must equal its dependency set's. `build-tools.sh` repeats the check for the product it builds (`compat-dir`), and `build-ureth.sh` requires each declared name to be a precompile id of the ureth source it builds. `lane-product.sh selftest` is the negative test.
`scripts/ci/check-pins.sh` verifies each downloaded or built component against it and refuses a wrong pin (`check-pins.sh selftest` is the negative test);
`LANE_PINNED=1` makes `utb-lane.sh`'s preflight use these checks instead of live `gh pr view` queries and branch-tip ancestry
(`HEAD` is the recorded commit under test; an unpinned checkout is refused). The ureth binary is re-verified on download: its sha256 against
`sha256.txt`, and the commit it reports against the pin.

## Resources and the free-disk gate

Every job samples `df`, `free` and the largest resident process every 5 s (`scripts/ci/sample-resources.sh`) and publishes the series as
`resources-<job>` with a summary. Measured on ubuntu-24.04 standard runners (4 CPU / 16 GB / `/dev/root` 145 GB, 85 GiB free before and 115 GiB after `prune-runner.sh`; image 20261018.339.1):

| job | wall time | peak disk growth | lowest free | peak memory used |
|---|---|---|---|---|
| `build-ureth` (cold, rustc 1.97.1, locked release) | 18 min 38 s (acceptance run: 12 min 38 s) | 3.79 GiB | 110.6 GiB | 4.62 GiB (4.99 GiB), no swap |
| `build-tools` (ubft, Go tools, aggregator, self-tests) | 3 min 32 s | 3.72 GiB | 81.9 GiB | 1.86 GiB |
| `build-sources` (contracts + forge, NBP, JS SDK; measured before NBP was removed) | 4 min 27 s | 0.97 GiB | 84.0 GiB | 3.74 GiB |
| `run-lane` (prep + the lane) | 10 min 8 s (acceptance run: 10 min 29 s) | 3.88 GiB (3.90 GiB) | 109.9 GiB (110.4 GiB) | 2.36 GiB (5.31 GiB) |

**The free-disk gate** (`runner.minFreeDiskGiB` in `lane-pins.json`, passed as `UTB_MIN_FREE_GIB`, checked by the lane's preflight after the inputs are unpacked) is
**8 GiB**: 2.06 times the lane's measured peak growth, so a run twice as chatty as the measured one still fits; the Mac default of 25 GiB also covers building ureth
and contracts there and does not apply to a prebuilt run. A runner with less free after unpacking is refused. The runner's disk is far larger than the 14 GB the
plan assumed, and nothing here depends on that margin: the largest single consumer, the cold ureth build, grows the disk by 3.8 GiB.

## Evidence and what a failed run leaves

`scripts/ci/publish-evidence.sh` builds the publishable copy of the run directory (keys, JWTs, credentials, execution-client data and sockets are left out by
name and listed in `removed.txt`), scans it with the repository's existing `reth-pin.sh select-upload` pattern (by name, by `privateKey` field and by value
against every secret under `test-nodes`), recomputes `SHA256SUMS` over the final published directory, and uploads a tar plus its outer digest. A secret
found by value makes the archive unpublishable: it is quarantined and only a `REJECTED.txt` naming the file (never the value) is published.
A run that did not complete (non-zero status, missing completion sentinel, or `utb-lane.sh --check-evidence` refusing the pack) carries `INCOMPLETE.txt` and is
**not** acceptance evidence. A failed run still uploads: `run-lane.log`, the lane's stdout, the evidence directory as far as it got, the Mongo log, the host and
OOM records (`host-before/after.log.gz`, `oom-lines.txt`, cgroup counters), and the resource series. Retention 30 days. If the runner is lost the upload may
not happen; such a run is never evidence-complete.

There is no Mac power log on a runner and none is claimed: `host-*.log.gz` is runner metadata, UTC and monotonic times, and the kernel's OOM lines where readable.

## Local use

All scripts keep working on the Mac: `AGRE_ROOT` (default: the parent of the checkout) names the root of `builds/`, `briefs/devnet-runs` and `.devnet-lock`; the
lock script is `$AGRE_ROOT/briefs/devnet-lock.sh` when present, else the repository copy `scripts/ci/devnet-lock.sh`.

## Step 2: T6 on Linux, the focused controls, targeted ureth, nightly

The same workflow, the same pins file and publisher; each kind is its own VM and its own verdict (`fail-fast: false`).

| kind | what it runs | evidence |
|---|---|---|
| `combined` | `scripts/utb-lane.sh` (above) | `lane-evidence-combined` |
| `overbound` | `P85_MODE=overbound scripts/p85-lane.sh`: the election's refusal of an over-bound candidate, from a fresh genesis with the prerequisite steps (`election_refused` is a completion sentinel) | `lane-evidence-overbound` |
| `abort` | `scripts/h6/abort-rehearsal-lane.sh`: an Abort before H committed and one after (`abort.status` files are sentinels) | `lane-evidence-abort` |
| `x4shadow` (`lane: x4-shadow`, manual; not in `all-live` or the nightly) | `P85_SHADOW=1 scripts/p85-lane.sh` with the declared campaign `scripts/shadow/campaign.json` ([X4 #58](https://github.com/ristik/bft-core/issues/58)): the PoA-authoritative chain carries the staking modules and the records hook but no election hook; from the moment the election is due the shadow adapter samples certified state every 60 s for 90 minutes (setup excluded), runs the real election on a disposable anvil fork of each sample and compares it with an independent reference; the seed's schedule changes two spare identities (registered/bonded, admitted, retired) so the answer changes. The lane passes only when the adapter's report is PASS (zero divergence, 90 of 90 samples, >= 24 due comparisons, >= 2 each of changed, unchanged and refusal, an over-bound refusal, the incumbent assignment and the registry epochs fixed). It is a comparison on a fork, not consensus evidence. Run deadline 140 min, job timeout 170 min; one devnet | `lane-evidence-x4shadow` (the adapter pack `p85/run/shadow/adapter` with its own `SHA256SUMS`, `REPORT.md`, `report.json`, `observations.jsonl`, `raw/` for every non-idle sample) |
| `x4rewards` (`lane: x4-rewards`, manual; not in `all-live` or the nightly) | `X4_REWARDS=1 P85_SHADOW=1 scripts/p85-lane.sh` (X4 #58 step B3): the shadow chain (records hook, no election) with a 2 UCT reward allocation; waits for progress 3,600, then `scripts/x4pos/steps/reward-interval.sh` and `reward-exhaust-refill.sh`: settle, replay the pool's whole life against the chain (`rewards_check.py replay`), observe the zero-budget interval, refill 1.5 UCT through the relayer, see a later interval paid. Completeness (publisher): sentinel `X4 rewards lane: all steps PASSED` and the final replay shows `refilledAfterExhaustion`, `zeroBudget >= 1`, `fundings >= 1`, `paid >= 3`. Run deadline 70 min, job timeout 90 min | `lane-evidence-x4rewards` (`p85/run/x4pos/steps/*`) |
| `x4exit` (`lane: x4-exit`, manual; not in `all-live` or the nightly) | `X4_EXIT_LANE=1 scripts/p85-lane.sh` (X4 #58 step B3b): the recovery lane's chain (election, roots with `--pos-deployment` and `--pos-evm-rpc`), then the joiner's identity (custody id 5, holding its owner and withdrawal keys) calls `requestRetirement`; the roots build and order the Retirement (`retirement proof ready`: latencyMs, parentRoot, parentBlock), `mature` is refused for a lawful early reason, then succeeds after the gates, and the credit is claimed with exact balance deltas. Roots restart while the request is pending or imported. About 2.5 h (the exit maturity floor is 3,900 s). Complete = lane sentinel + `exit-request/request.json` imported (pRet, tRet) + a proof line with `latencyMs` (one root's line is enough: a restarted or observer root may not log it, so a pack can show fewer lines than roots; the S4 variant also needs the keyed `exit-request/hold-probe.json`, selected by the run's `s4` flag, not by a directory name) + `exit-claim/{refusal,matured,claimed}.json`. |
| `t6` | `scripts/t6-rehearsal.sh` (`scripts/ci/run-t6.sh`): independent genesis/artifact checks, authority-backed rotation, over-bound control, acknowledgement, paid execution under the new set, offline F7 verification | `t6-evidence` |
| `ureth-targeted` | `scripts/ci/test-ureth.sh`: `cargo test -p` the four Unicity crates of the ureth pin (`components.ureth.targetedPackages`: `reth-unicity-b1`, `-execution`, `-payload`, `-store`), not `--workspace` and no generic Ethereum suites; an empty selection fails | `ureth-targeted` (cargo log, per-binary results, summary) |

`overbound`, `abort` and `combined` share the builds and the run job (`run-lane.sh`, `CI_LANE_KIND`); the non-combined kinds skip Mongo, the aggregator and the SDK and check ureth, contracts and Foundry (`check-pins.sh env-core`). T6 builds its own helper tools and the four allocation contracts in an isolated checkout, so its job has Go (setup-go) and the ureth artifact, nothing else from the build jobs. `inject_failure` is honoured by every kind (`after-builds`; `in-lane` fails after a named step: `utb_step_u1` / `p85_joiner_nodes` / T6's build step; the Abort lane has no step hook, so there it adds a failing harness step after the lane ran).

**T6 pins.** Local T6 rebuilds the BFT merge pinned in `deploy/testnet/pins.json`. CI uses the workflow's explicitly selected merge when available. The allocation contracts rebuild uses contracts #80 (`79d8d1e5`) and Foundry **1.8.3**. The build checks the four published artifacts against the original allocation manifest, which records their historical source `e7eb3216`. The T6 rebuild and Foundry defaults are recorded under `t6` in `lane-pins.json` and checked by `check-pins.sh t6`. T6 uses the attested ureth at the lane's `fadfe3a14` (#117) pin.

**Linux portability added for T6.** The offline F7 verification needs a real network denial: `lane_net_deny_run` (`scripts/lib/portable.sh`) uses macOS `sandbox-exec` or, on Linux, a fresh network namespace (`sudo -n unshare -n`, back to the calling user: the runner image restricts unprivileged user namespaces). Where neither exists `h3_verify_mint` refuses instead of claiming an offline verification, and the T6 script keeps its labelled stripped-environment fallback. `m2_advance_authorities` keeps a validator's planned-restart marker until its RPC listener accepts connections (on a fast runner stop, advance and start completed between two samples of the T6 finality monitor, which then read an unmarked refusal as a finality failure; reproduced twice before the change). A failing T6 puts the nodes' logs (flattened, because the publisher leaves whole `evm*/reth*/auth*` directories out by name) into the evidence as `failed-node-logs/`.

### Measured (run 39452732284, ubuntu-24.04 standard runners, 4 CPU / 16 GB, 115 GiB free after `prune-runner.sh`, no swap)

| job | wall time (job) | peak disk growth | lowest free | peak memory |
|---|---|---|---|---|
| `run-lane (combined)` | 15.3 min | 4.21 GiB | 110.0 GiB | 5.48 GiB |
| `run-lane (overbound)` | 6.7 min | 2.75 GiB | 111.5 GiB | 2.92 GiB |
| `run-lane (abort)` | 6.1 min | 2.67 GiB | 111.6 GiB | 3.00 GiB |
| `run-t6` (attested ureth supplied; its own Go build, forge, four contracts) | 9.6 min | 3.38 GiB | 111.3 GiB | 4.28 GiB |
| `ureth-targeted` (304 tests, cold compile) | 11.9 min sampled | 10.75 GiB (11.15 GiB in the first run) | 103.6 GiB | 7.77 GiB (8.21 GiB) |
| `build-ureth` (cold) | 15.7 min | 3.90 GiB | 110.5 GiB | 4.52 GiB |

**Gates from these numbers.** `runner.minFreeDiskGiB` 8 (the P85-family kinds, growth at most 4.21 GiB: 1.9 times the combined lane, 2.9 times over-bound/Abort); `minFreeDiskGiBUrethTargeted` **24** (2.15 times 11.15 GiB, checked by `test-ureth.sh` before it builds); T6's own gate before its clean build is now **7 GiB** (2.07 times its 3.38 GiB growth; it was 5.5 GiB, below twice the measurement). Every gate refuses a runner with less free space; none is a reason to skip a check.

### Nightly

`schedule` (01:17 UTC) runs `nightly` = all-live + `ureth-targeted` at the tip of `integration/enshrined-evm`, and so does a `workflow_dispatch` (the file GitHub runs for both is the default branch's copy, and `main` is not the code under test): `plan` checks the integration branch out once, records the SHA in the job summary (every job checks that SHA out). A push of a `ci-lane-run/**` branch tests that very commit. GitHub fires a schedule only from the **default branch's** copy of the workflow file (this repository's default branch is `main`), exactly as `workflow_dispatch` is only dispatchable from it; until the file is on `main` the schedule is inert, and runs are started by pushing a `ci-lane-run/<name>` branch whose `scripts/ci/run-inputs.json` names the lane. Putting the file on `main` is the owner's decision (nothing is pushed to `main` from here).

### Failures that were not the check

A run once failed only at `actions/upload-artifact` (five `CreateArtifact` request timeouts, after all 304 tests passed): GitHub infrastructure. It is recorded, not hidden, and the kind is rerun on the final head; no result is accepted from a rerun of a failing check.

## Transaction gossip in the lane (ureth with ristik/ureth#34)

ureth connects the validators' execution clients as **trusted peers only** and gossips pending transactions among them. The lane scripts therefore peer the clients with `admin_addTrustedPeer` in both
directions (`scripts/lib/reth-peers.sh`: `reth_trust`, `reth_trust_mesh`, `reth_untrust`; `admin_addPeer` adds a static peer and is not enough), and a retired member is removed from the retained
validators (`reth_untrust`, used by T6's coupled rotation). An older ureth has the same admin methods and ignores them.

- `LANE_TX_FANOUT=all` (default) keeps the old behaviour: every paid transaction goes to every online validator (`m2_send_paid`, `rw_eth_all`, #711). `LANE_TX_FANOUT=one` sends it to the first validator only;
  the others must receive it by gossip.
- `GOSSIP_LANE=1` adds the step `gossip_step_proof` after `p85_baseline` (`scripts/lib/gossip-lib.sh`): it sends one transaction to the validator that just sealed a block, to that validator ONLY, and requires
  that a block sealed by a DIFFERENT validator includes it (the sealer of a block is the validator whose log holds `sealed execution payload` for its hash). An attempt in which the submitter seals the
  including block itself is inconclusive and is repeated (up to four times); a transaction that was only ever included by the validator it was sent to fails the step.
- `lane.txGossip` in `scripts/ci/lane-pins.json` makes the CI run set both (`scripts/ci/run-lane.sh`). It belongs with a ureth pin that has gossip.

Evidence (run 39505397682, ureth `3de4dfff` (ureth#75 head at the time; merged as `53c9330d`)): attempt 1 inconclusive (validator 2 sealed the including block 10 itself); attempt 2: the transaction sent to validator 2 only was included in block 12, sealed by
validator 4. In both attempts the block sealed in between by validator 1 (blocks 9 and 11) did NOT include it: the gossip takes a moment, a block built right after the submission can miss it.

## Step 3: pull requests, and the stock-reth controls

### Pull requests

`ci-lane` also runs on `pull_request` (opened, synchronize, reopened, ready for review) to `integration/enshrined-evm` and `main`. Nothing here is path-filtered at the workflow level:
a filtered-out workflow leaves its checks absent, and a required check that is absent stays pending forever. Instead `plan` classifies the change itself:

- `scripts/ci/classify.py` reads the changed paths (`git diff BASE HEAD`) against `scripts/ci/pr-paths.json` and selects lane jobs. Docs, briefs, markdown and the trees the lanes do not exercise select nothing; `go.mod`, `go.sum`, `Makefile`, this workflow, `scripts/ci/**` (the rules and the pins included) and the shared lane libraries select **every** lane; the other paths select the lanes that depend on them (over-bound, Abort, T6, targeted ureth); any other code selects the umbrella `combined` lane. It errs toward running, never toward skipping. The classifier, its rules and the gate logic are the **base branch's copies** on a pull request (`git show BASE:scripts/ci/...`), never the PR's own, so a PR cannot narrow what it is judged by; a base without them (the PR that introduces them) fails closed and selects every lane. Its cases are tested (`classify.py selftest`), and the `ignore` list is held to what no lane reaches *mechanically*: the self-test finds every script reachable from the lane entry points (and every repository file whose path those scripts mention, docs and briefs aside) and fails if an `ignore` glob would swallow one (`scripts/anyage/**` and `scripts/d1-*` were such inputs). **Residual:** the workflow file `ci-lane.yml` itself runs from the PR's merge commit (GitHub runs a PR's own workflow file), so a PR can still edit the workflow to drop a job; that edit is in the diff, is reviewed, and is the only part of the judging machinery a PR controls.
- `lane-gate` **always reports** and is the check to require. It passes when everything the plan selected succeeded; a not-selected job is skipped and never blocks, and a selected job that failed, was cancelled or never ran (a build it needs failed) fails it (`gate.sh selftest`). A docs-only PR therefore gets a green gate in about a minute with no lane run; a draft PR is reported with a note and runs no live lane until it is ready for review.
- `selftests` (chain-free, minutes): the classifier, the gate, `check-pins` and the publisher's self-tests, selected when `scripts/ci/**`, a workflow or `scripts/lib/reth-pin.sh` changes.
- A newer push to a PR cancels its older run (one concurrency group per PR); nothing else cancels.
- The token is read-only, no job uses a secret, the Actions are pinned by commit, and every job runs on a standard runner. A pull request from a fork runs the same jobs under the same read-only token (GitHub asks for approval before the first run of a new contributor).

Making `lane-gate` a required check of `integration/enshrined-evm` is a branch-protection setting and is the owner's decision; this change does not touch protection.

### The stock-reth controls

`real-reth-smoke` and `real-reth-fault` ran the Go adapter against the **upstream stock reth** release the scripts pin, and their names read like evidence about our execution client. They are renamed `stock-reth-control` and `stock-reth-fault-control` and are manual-dispatch only (no PR trigger); their job names and the evidence artifact names say STOCK and not the Unicity profile. The useful parts are kept: their refusal and collection paths (`scripts/reth-smoke-selftest.sh`, now the first step of the control, **a step added here**; `scripts/lib/reth-pin.sh select-upload`, which the lane publisher uses) and the scripts for local runs. What the Unicity profile needs is tested by `ci-lane`: the attested Linux ureth, the combined, over-bound, Abort and T6 lanes, and the targeted `reth-unicity-*` crate tests.
