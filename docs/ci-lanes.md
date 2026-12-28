# CI lanes on GitHub-hosted runners

The governed package rehearsals run in `testnet-rehearsal.yml`. The bridge handovers and signed history checks run in `testnet-bridge-pos.yml`. The targeted Ureth tests run in `ci-lane.yml`.

## Governed recovery

Choose `recovery_only` on a manual dispatch to run recovery alone with the package pins. A full dispatch or either rehearsal label runs recovery alongside the other governed profiles. An unlabelled PR changing the recovery, handover or root consensus paths runs just recovery against its head. The workflow schedules recovery at 02:17 UTC and resolves the integration tip once for all jobs. GitHub reads schedules from the default branch, so the workflow must be present there for the timer to fire.

The job builds a separate root binary with `vrdev,h6hooks` from the exact selected BFT revision. Only the four roots in the fresh disposable generation mount it. The operator holds the recovery Commit, commits Abort, submits a payment, retries and checks that every root refuses a late Abort. The payment certifies when the recovered committee resumes. The stage also checks peer import, both signed entries, the liability anchors, a decisive vote and signing refusal after store loss. See `testnet-rehearsal-recovery-evidence`.

## Governed lost members

Choose `lost_members_only` to run six elections on one private generation. The nightly schedule and full dispatch include this profile. An unlabelled PR selects it when the election, status, genesis or rehearsal inputs change.

The six voters start with 200, 100, 100, 100, 100 and 100 UCT. One returns after a recorded refusal. Two raise their stake by 50 UCT each. A second outage lasts through removal, then a retirement takes two elections. The test checks the reason and queue at each election, the marks in both status formats and the weights on the root and shard. Each election requires 150 rounds and 300 UC seconds. The job allows 45 minutes and records elapsed time for each measurement, handover and service transition. The governance delay alone takes 3,600 UC seconds. The registry tests cover a silent member with a scheduled removal.

## Governed penalties

Choose `penalties_only` on a manual dispatch to run the penalty for conflicting votes alone. It also runs nightly, with a full dispatch or either rehearsal label, and on an unlabelled PR changing the evidence, custody, retirement or election paths.

The job makes a private generation of six validators with 200, 100, 100, 200, 200 and 100 UCT. Every root keeps an evidence journal. The roots run a separate build with the `vrdev` tag, used only for the marker that holds a handover. `scripts/s4-equivocate` signs two statements for one round with a validator's own key and delivers them to two roots. The stage (`deploy/testnet/governed_penalties.py`) covers two offenders in successive epochs. It kills the submitter once its transaction is out and starts another, checks the refused variants, compares each amount with a calculation from the policy parameters and the genesis stake, and claims the reward. The first offender had already requested its exit, which stays held until its case is settled. The second case makes an open election result lost, and a new election replaces it. `testnet-rehearsal-penalties-evidence` holds the state at each step and the longest time without a new certified block.

## Exact-K recovery (manual package stage)

`deploy/testnet/rehearse.py --stages up,vr-exactk-recover` (`deploy/testnet/vr_exactk.py`) runs on a fresh generation made with `--vr-pos --utb --governed-genesis --quality-profile 1 --vr-recovery-after 0`
from a vrdev `ubft` (its `vr-handoff.hold` marker holds the election's handoff; no other hook is used) and the helper
`go build -o BIN ./deploy/testnet/checkpoint-evidence` (`--checkpoint-evidence BIN`). It is **manual, not in CI**: it needs the vrdev build, which no hosted workflow
builds, and one whole generation of its own. The first election commits J; the stage stops the shard nodes of enough members that J's EVM quorum cannot form (no product
hook stalls the acknowledgement), releases the handoff, observes a 3 minute stall window (`exactk/stall-window.json`: root rounds, EVM, anything waiting for an operator),
then asks the roots for the exact recovery (the plan request `ubft root handoff propose --vr-recovery` sends) and asserts: exactly K is restored (recovery kind, K's
identities, superseding J, no proofs, no readiness), the recovery epoch activates and acknowledges, custody's positions are unchanged, the election and VR show J's result
as Recovered, and the recovery's UTB entry opens with `ubft trust-base checkpoint-export` / `checkpoint-open`. Run time after `up`: see the PR that added it. Evidence:
`<evidence>/exactk/`. The generation must run the automatic exact recovery off (`--vr-recovery-after 0`, written to every root and to the release manifest; the
stage refuses otherwise): with root rounds of 500 to 800 ms the packaged 240-unit deadline (2 to 3.2 minutes) can fire inside the stall window and spend the one recovery before the stage asks.

`--stages up,vr-exactk-member` (`deploy/testnet/vr_exactk_member.py`) is the same stall on a primary whose members differ from K's -- the case `vr-exactk-recover`
cannot have, since there J and K share their members, so the stops that deny J also take K's own quorum away. On its own fresh generation it binds a joiner into
the registry and lets the next election seat it (the committee becomes K, five seats); a second joiner then binds while an election is already reserved, and the
seated one requests retirement, so the next election's roster is K without the retiring member and with the new one. That election's handoff is held with the vrdev
marker, which is set only once a boundary has settled -- the election held is the first reserved after the retirement, never one already in flight. The stops are
chosen from the weights of K's installed shard configuration (both installed committees are asserted to carry unit weights), and every sample of the stall window
re-reads the shard services that run and states both sides -- J below its request threshold, K at or above its own -- so an EVM that stays flat because K lost its
quorum cannot pass for the handoff. The recovery must then restore exactly K -- the retiring member still seated (retention) -- and the same assertions as above follow. Manual for the
same reasons, and it needs a fresh generation of its own, made with `--vr-recovery-after 0` as the stage above: its stall window is longer than the packaged
automatic-recovery deadline (240 units, 2 to 3.2 minutes), so an automatic recovery would fire inside it; the stage refuses a generation whose
manifest does not say `vr_recovery_after: 0`. Evidence: `<evidence>/exactk-member/`.

`--stages up,vr-exactk-auto` (`deploy/testnet/vr_exactk_auto.py`) is the same stall with **no operator command**: it requires a generation that leaves the automatic
exact recovery on (`--vr-recovery-after N`, N > 0; it refuses `0`, the mirror of the two stages above) and never asks for anything. It first throws the same stall
away (handoff held, J's shard quorum denied, K's own kept up), then asserts from the roots' own evidence that the recovery came from the policy: `vr.recovery.due`
on every incumbent with one deadline (`afterProgress`: `vr_recovery_after`, or more if the timeout of the EVM shard needs it; `age` >= it), the recovery's Prepare and its H committed no earlier than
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

## Governed outages

Use `outages_only` to run the five-validator profile. It checks a transfer sent to one execution client and sealed by another. It compares finalized blocks before, during and after the stops. Each writer must report zero uncovered blocks and acknowledgements through its certified tip.

## Ureth CI

The `ci-lane` workflow uses the Ureth revision, Rust toolchain and crate list in `scripts/ci/lane-pins.json`. The package uses its own revisions in `deploy/testnet/pins.json`. The plan checks native precompile compatibility and resolves the integration commit once for scheduled and manual runs.

Choose `ureth-targeted` for the four Unicity crates or `build-only` for the pinned binary. A push to `ci-lane-run/<name>` reads `scripts/ci/run-inputs.json`. The nightly runs targeted tests and selftests. Changes to the Ureth pin, build, tests or cache scripts on integration warm the binary and test caches.

Pull requests use the base branch classifier. Drafts run workflow validation. Ready pull requests also run selected tests. An exact cache match requires the same pin, toolchain, test selection, script and runner image. The gate checks the plan and all selected jobs. The targeted job requires 24 GiB free disk.

### The stock-reth controls

`real-reth-smoke` and `real-reth-fault` ran the Go adapter against the **upstream stock reth** release the scripts pin, and their names read like evidence about our execution client. They are renamed `stock-reth-control` and `stock-reth-fault-control` and are manual-dispatch only (no PR trigger); their job names and the evidence artifact names say STOCK and not the Unicity profile. The useful parts are kept: their refusal and collection paths (`scripts/reth-smoke-selftest.sh`, now the first step of the control, **a step added here**; `scripts/lib/reth-pin.sh select-upload`, which the stock controls use) and the scripts for local runs. What the Unicity profile needs is tested by `ci-lane`: the pinned Linux Ureth and the targeted `reth-unicity-*` crate tests.
