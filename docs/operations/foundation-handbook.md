# Foundation handbook

## Governed network settings

| Setting | Who can change it |
|---|---|
| Committee minimum, target and maximum | Foundation via `committee-limits`, at a boundary within the deployment caps |
| Minimum bond and voting limit | Foundation via `stake-values`. An election binds the change, and the values apply from the election after it. The bond unit is fixed |
| Base fee floor, change denominator, collector | Foundation via `fee-params`, effective at the reported EVM block |
| Root round, early end, EVM block interval, T2 of the EVM | Foundation via `parameters`, at an epoch boundary of its own, in steps that the running network can follow |
| Rule schedule and forced removal | Foundation via `schedule-activation` and `force-remove`, subject to release support and continuity |
| Foundation signers | Foundation via `signers`, with three approvals and both delays. The threshold is fixed at three of five. |
| Election module, governor, partitions, aggregator validators | Registry supports these changes. Prepare the payload separately for `propose raw`. |
| Reward rate and economic protection policy | Foundation via GovernanceParams. The reward-rate builder copies every protection field. The new snapshot takes effect at an eligible election. |
| Reward pool | Genesis allocation, then anyone may fund the pool. Funding cannot reopen a settled interval. |
| Bond unit, election cadence, quality profile and service thresholds | Fixed for this deployment |
| Bridge calibration, emitter table, execution and gas profile, governance delays | Fixed at genesis or by the deployed contracts |

With four members holding 4,096 votes each and twelve holding 1,000 each, the group safety rule blocks cutting all four to 2,000 votes at once, so they keep their votes and the Foundation must lower the limit in steps.

The same rule applies to `force-remove`. A healthy member of a committee of 7, 10, 13 or 16 equal members stays until a replacement has applied, because the smaller committee would tolerate fewer faulty votes. The change remains scheduled and can be cancelled. A silent member, or one proven to have signed conflicting votes, does not need a replacement for this rule.

## One-person testnet rehearsal

Run `python3 deploy/testnet/foundation.py init "$HOME/foundation-testnet"` with the matching `ubft` on PATH. Give the generator only `signers.txt`. Back up the entire private directory to encrypted offline storage and keep the backup separate from the machine.

Use the authenticated release manifest and its accompanying deployment file. Alternatively supply all three pins with `--chain-id`, `--registry` and `--multisig`. The testnet script needs Python 3 and ubft.

```bash
foundation() { python3 deploy/testnet/foundation.py --dir "$HOME/foundation-testnet" --rpc "$RPC_URL" --manifest "$RELEASE/manifest.json" "$@"; }
foundation show
foundation change committee-limits --n-min 4 --n-target 5 --n-max 6 --dry-run
foundation change committee-limits --n-min 4 --n-target 5 --n-max 6
foundation finish 1
foundation change reward-rate --rate 2.5
foundation finish reward-1
```

Use the returned ID. Each change directory holds the proposal, approval files, bundle and reviewed digest. Repeat the same command after an interruption. `finish` without an ID walks the saved changes. Use `--once` to check a single step and return. `cancel ID` requires its own approval. For replacement, initialize another directory and fund its signers before running `replace-signers NEWDIR` from the old directory. Repeat it to resume the staged set. Use the new directory for later changes.

For a disposable five-validator rehearsal, use `rehearse.py --stages up,governed-foundation` with the usual generation, evidence and ubft arguments. Pass `--foundation-dir` and `--foundation-replacement` for two fresh test sets and `--foundation-rpc` for the private loopback adapter. Use the first set's addresses at generation. This opt-in stage approves and sends real test transactions and funds the replacement set. Allow at least two hours for the two successive contract delays.

The Foundation owns the Validator Registry governance workflow. The default governor is a three-of-five multisig. Signers independently check the chain ID, multisig, nonce, decoded call and intended effect. Keep signer keys offline. Any funded account can submit a complete approval bundle or execute a matured queue item.

For reward changes use the release manifest or add `--deployment RELEASE/network/deployment.json` to the explicit pins. The rate is in UCT per 1,000 certified seconds, from 0 to 10. One UCT per 1,000 seconds is 86.4 UCT a day. Use the returned `reward-N` for finish or cancel. Signing requires an online check against the deployment. Finish waits for both clocks, executes and verifies the rate after the next eligible election. Show estimates pool lifetime at the current rate assuming full distribution and no top-ups.

## Changing network timings

Three of five Foundation signers approve one record for the whole network. The registry must already have a timing record at genesis. Use `foundation show` to see the values in milliseconds and the block they apply from. The [operator guide](testnet/OPERATOR.md#5-verify-before-opening-to-the-public) shows how to check them independently.

After the change enters the queue, wait for **both** 2,000 units of root progress and 3,600 certified seconds. The waits run together. Once someone executes the mature change, the registry gives it an epoch boundary of its own. It need not wait for an ordinary election. The roots switch together at the first certified successor block, which acknowledges the handoff. The shard uses the new values from the next EVM block. The registry reports that block as `firstBlock`. Operators keep their nodes running.

### Rules for a change

- The early end is the shortest round when a shard request is waiting. It must be at least 100 ms and at most the root round length. The root round must be shorter than 1,500 ms. The early end starts at five eighths of the round at genesis. The two can change independently.
- The EVM interval sets both the build target and the certified minimum. Use positive whole seconds. Three intervals must fit in 120 root rounds. The Prepare window lasts three intervals of certified time and at least 24 rounds, rounding the three intervals up to whole rounds.
- The shard timeout (T2) must cover both waits below. A proposal can set at most 120 s, except for an exact return to the preceding record.
  - Signing needs the interval, a 100 ppm clock margin, four times the early end and one second for delivery, execution and collection.
  - A follower needs the interval, half of T2 (at least 200 ms and at most 5 s) and twice the early end. Round a fractional millisecond up when choosing T2. At launch this adds up to 8 + 5 + 1 = 14 s. The generator allows 18 s.
- A step can change the interval by at most a factor of three in either direction. Both waits must also fit while the roots and shard use different records. Check each direction using the shard's interval and follower wait with the roots' early end and T2. Other installed shards with an interval must still fit their own T2 with the new early end. Repeat `--shard-conf` for their configurations when checking the proposal.

### Rehearse a change

Use the `foundation` function above on a disposable network starting at the public launch values. The dry run previews a shorter interval. Omitted values stay as they are. The script takes whole milliseconds. With `ubft governance propose parameters` directly, include units such as `6000ms`. A dry run shows the current values, the proposal and the range each value can move on its own. For a larger change the builder can print intermediate steps.

```bash
foundation show
foundation change parameters --block-interval 6000 --t2 14000 --dry-run
foundation change parameters --block-interval 6000 --t2 14000
foundation change parameters --block-interval 8000 --t2 18000 --after 1
foundation finish 1
foundation show
foundation finish 2
foundation show
```

Substitute the returned IDs for 1 and 2. Here the second change restores the launch values. With `--after` it can wait alongside the first, so the two delays overlap. Finish them in order. Executing a later change first supersedes the earlier one. Check the values and first block with `foundation show` after each step.

## Governing a generation

In a private working directory, set `RPC_URL`, `CHAIN_ID` and the paths for your signer and sender keys. Exchange the proposal and approval files through the Foundation's approval process. For a single committee-limit proposal, the flow is:

```bash
ubft governance propose committee-limits --rpc "$RPC_URL" --n-min 4 --n-target 5 --n-max 5 --out proposal.json
read -rp 'Signer slot assigned by the coordinator (1, 2 or 3): ' SIGNER_SLOT
ubft governance sign --proposal proposal.json --signer-key "$SIGNER_KEY" --chain-id "$CHAIN_ID" \
  --out "approval-$SIGNER_SLOT.json"
ubft governance aggregate --rpc "$RPC_URL" --proposal proposal.json \
  --approval approval-1.json --approval approval-2.json --approval approval-3.json --out bundle.json
ubft governance execute --rpc "$RPC_URL" --bundle bundle.json --sender-key "$SENDER_KEY"
ubft governance list --rpc "$RPC_URL"
read -rp 'Queued change ID from its receipt: ' CHANGE_ID
ubft governance execute --rpc "$RPC_URL" --change "$CHANGE_ID" --sender-key "$SENDER_KEY"
ubft governance list --rpc "$RPC_URL" --change "$CHANGE_ID"
```

The coordinator gives the three signers distinct slots and collects their approval files under the same filenames. Wait for both certified-time and progress delays before executing the queue item. Check for Scheduled, then Bound, then the applied state and its effect. Queued or Scheduled items can be cancelled through the same multisig proposal flow. A bound change is committed to its boundary. Approvals remain executable until the nonce is consumed. Coordinate a nonce burn through the multisig if approvals at that nonce must be withdrawn.

For fees, propose `fee-params` with the floor in wei, the change denominator and the collector address. Confirm the effective EVM block and the old and new settings with validator status. For limits, check the measured module caps and a viable committee and quorum before proposing a change. In **PoA only**, use `propose admit` and `propose confirm-exit` for the ordinary operator lifecycle. PoS delegation admission and retirement use P85 custody and elections.

### Replace Foundation signers

List the current signers and confirm the chain ID and multisig address against the generation's release. Create a signer-set proposal with all five successor addresses. To add a new signer, replace the outgoing address in that list. The contract fixes the threshold at three of five and checks both its progress and certified-time delays before applying a staged set.

```bash
ubft governance signers propose --rpc "$RPC_URL" \
  --signer "$NEXT_1" --signer "$NEXT_2" --signer "$NEXT_3" \
  --signer "$NEXT_4" --signer "$NEXT_5" --out signers.json
ubft governance signers approve --proposal signers.json --signer-key "$SIGNER_KEY" \
  --chain-id "$CHAIN_ID" --multisig "$MULTISIG" --out "signers-approval-$SIGNER_SLOT.json"
ubft governance aggregate --rpc "$RPC_URL" --proposal signers.json \
  --approval signers-approval-1.json --approval signers-approval-2.json \
  --approval signers-approval-3.json --out signers-bundle.json
ubft governance signers stage --rpc "$RPC_URL" --bundle signers-bundle.json \
  --sender-key "$SENDER_KEY" --data-dir "$GOVERNANCE_DATA_DIR"
ubft governance list --rpc "$RPC_URL"
ubft governance signers apply --rpc "$RPC_URL" --proposal signers.json \
  --sender-key "$SENDER_KEY" --data-dir "$GOVERNANCE_DATA_DIR"
ubft governance list --rpc "$RPC_URL"
```

Each of three current signers reviews the exact next set, chain, multisig and approval nonce before signing. Keep their keys offline. The public `--rpc` option on `signers approve` checks current membership and nonce if an online check is appropriate. Add `--dry-run` to preview a proposal, approval, stage or apply. Stage and apply use a funded sender and an existing private journal directory. For a delayed receipt, rerun the original command with the same inputs, sender and directory. This checks the saved transaction hash without resending it.

Inspect the saved operation with `governance tx status`. Use `governance tx resolve` with the same RPC, registry, sender key and data directory to check receipts and the finalized account nonce. If the nonce is still available, resolve can rebroadcast the exact saved bytes. Pass the original `--proposal signers.json` for a saved apply. Only governance resolve can retry a saved apply, and it checks the expected staged set and both delays before broadcast.

If the staged set has changed, governance resolve can archive the superseded apply and free the payer for new work when the journal proves no broadcast started, there is no tracked receipt, and the finalized account nonce has not consumed the saved nonce. If a broadcast may have occurred, keep the journal for receipt or finalized nonce recovery. If a different finalized transaction used the nonce and the same signer set is still staged at finality, governance resolve with the original proposal can clear that proposal for a fresh apply. When a successful receipt lacks the expected event, the journal stays fenced until finality. Resolve then archives the discrepancy. Check the actual active or staged addresses before proceeding.

```bash
ubft governance tx status --rpc "$RPC_URL" --sender-key "$SENDER_KEY" --data-dir "$GOVERNANCE_DATA_DIR"
ubft governance tx resolve --rpc "$RPC_URL" --sender-key "$SENDER_KEY" --data-dir "$GOVERNANCE_DATA_DIR"
# Add --proposal signers.json to resolve a saved apply.
```

Wait for both delays shown by `governance list`. Apply checks the exact staged addresses and both delays immediately before signing and again before broadcast. The contract applies whatever set is staged and mature at inclusion. Anyone can apply the original set once mature, or the Foundation can authorize a withdrawal. Either action clears the pending slot. A different set requires its own three-signer staging authorization and must satisfy both delays. These steps can race the apply checks. Confirm the active addresses in the final listing. To withdraw a staged set, create a `governance signers cancel --rpc "$RPC_URL" --out cancel.json` proposal and use the same approval, aggregation and stage commands. The staged addresses shown during cancellation are context for signers. Staging and withdrawal consume an approval nonce. Applying a set changes which addresses can sign a call. Other valid approvals at the current nonce may remain usable, so use the nonce burn when all approvals at that nonce must be revoked.

## Choose the PoS committee profile

Select the profile when building the generation. Publish the registry runtime hash, measured hook manifest, custody and election addresses, committee limits and UTB genesis EntryID in the release announcement. The existing PoS build retains its existing limits. The sixteen-seat build permits up to 16 seats in primary and recovered assignments and up to 20 live identities, including candidates outside the committee. It uses one lifetime lot per identity generation. Each lot can hold up to four simultaneous assignment references. Closing an obligation frees capacity after its lock is released, and a new reservation must leave room for recovery. Set these limits in the verified genesis allocation for the generation.

For the sixteen-seat build, check that the execution shard recognizes the published PoS runtime and its callback caps of 7,000,000 gas for election, 1,500,000 for output and 2,500,000 for record application. Use archive state proofs and signed UTB history. Verify a primary handoff with all 16 member proofs and a recovery referencing its incumbent slate. Check activation, the successor certificate and continued paid transaction certification in both assignments. Publish the verified profile and measurements with the release. [Execution proof profiles](validator-handbook.md#choose-the-releases-execution-proof-profile)

## Confirm admission windows

For a PoS application, confirm the successor shard epoch and the cutoff for the next election from the current certified state. Check that there is time to complete registration, bond and delegation before the election takes its snapshot. If an existing result excludes the applicant, let that result resolve and give the operator a new window. If the already registered authority missed the planned assignment, check active and frozen membership before coordinating its replacement binding.

## Schedule activations

Set `RULE` to the release's rule name, `RELEASE_DIGEST` to its 32-byte 0x-prefixed digest, and `ROOT_EPOCH` to the proposed activation epoch. The VT-07 release provides this governance builder.

```bash
ubft governance propose schedule-activation --rpc "$RPC_URL" --rule "$RULE" \
  --release-digest "$RELEASE_DIGEST" --root-epoch "$ROOT_EPOCH" --not-before-in 2h \
  --out activation-proposal.json
```

Review the rule, release identifier, earliest certified time and target root epoch against the current schedule and cutoff. Publish the matching signed release and its component checksums before the epoch. Verify the queue, the latched schedule and operator readiness with `validator upgrade` on that release. Coordinate a supported activation before the cutoff. Follow [upgrade alert runbooks](monitoring/runbooks.md#unicityupgraderequired) for a missing or unsupported rule.

## Roll out a compatible hotfix

Build from the generation's deployed source pin with only the approved fix. Verify that the patch applies cleanly, run the affected tests, and publish a separate versioned artifact with a SHA-256 manifest. Announce the source pin, hotfix commit, manifest digest, affected services and rollback binary through the authenticated release channel. Use the activation procedure above for changes to consensus rules.

Before restarting a root, check the current committee, quorum weight, recent committed rounds and shard certification. Pick a quiet window between handoffs. Confirm that the roots staying online have enough voting weight to make quorum. Stage the verified binary first. Restart one affected root with its existing arguments, home and keys. Keep its paired shard, execution client and authority running.

Check that the restarted root rejoins the current epoch, submits votes and appears in a new quorum certificate. Confirm that certification has advanced on a peer and that the public execution head is healthy before moving to the next root. Record the before and after process IDs, binary digest, epochs and quorum certificates. If any check fails, pause the rollout. For rollback, use only a release that enforces the current signing state and keep the same database. Announce completion and the affected operator steps. [Stage an operator hotfix](validator-handbook.md#upgrade-to-a-hotfix-release)

### First adoption of durable root proposal signing

Preserve the root database and trust history for each existing key. When the new executable opens a database from the previous release, it durably fences proposals through the last epoch the previous executable could have used. The root can still vote and time out. Advancing the network's round within that epoch does not clear the proposal fence.

Upgrade one legacy root at a time. Keep enough weight online for quorum and leave roots that can still propose. Before proceeding, check that the upgraded root has installed a verified successor epoch above its fence, appears in a fresh QC and can propose in that epoch. A deployment without a supported successor epoch needs a coordinated migration to a fresh signing identity. If a key's root database or trust history is missing or stale, keep that key offline and use the authorized identity recovery process. Once a root has made a durable proposal reservation, keep its current database and a release that enforces the record with that key.

## Release and publish seeds

Publish independently authenticated release checksums and the UTB genesis EntryID. Publish the genesis trust base, execution genesis, shard configuration, VR and B1 pins, activation bundles and peer addresses alongside each release. Export a seed from a synced validator's archive and its isolated UTB bundle listener. Serve the verified seed directory through a read-only endpoint, and check it by fetching from an operator network with the published pin. Keep enough archive data and handoff history available for a new node to catch up. See [Sync from a seed](sync-seed.md) and [root RPC exposure](root-rpc-exposure.md).
