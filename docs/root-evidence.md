# Root vote evidence service (S3, #55)

The root observes signed votes in a best-effort local journal. Operators can scan copies and report a conflict manually.

## What a root records

`--evidence-journal <file>` on `root-node run` enables an observer. It is a tap in `onVoteMsg` that sees every decoded vote **before** the
stale-round, epoch, leader and duplicate filters (`rootchain/consensus/consensus_manager.go`). It never admits, changes or answers the vote, and
its failures cannot reach consensus.

A queued vote is processed by one worker: `abdrc.VoteMsg.VerifyStatement` verifies the signed statement alone (the vote signature over
sha256(PV) and, for a committing vote, the seal signature, both with the voter's key of the voting epoch). The high QC, the anchor, the envelope
play no part in statement verification. The worker accepts rounds from the retained window through two rounds ahead of the local pacemaker. Only scheme 2
votes are kept; timeouts, scheme 1 votes and UTB-endorsement-only conflicts are not (the contract does not slash them).

Each statement is stored as normalized fields the Evidence contract takes (`parent, exec, timestamp, committing, commitHash, commitRound,
commitEpoch, commitTimestamp`), with the **original signatures** and the **exact PV bytes**: nothing is re-signed. A slot is
`(author, voting epoch, voting round)`. The first authenticated statement is kept, then the first *different* one (different sha256(PV));
the same preimage with another signature encoding is a duplicate and a third variant adds nothing. Both statements, the event index and the
size account are written in one transaction.

## Bounds and explicit gaps

The single-vote budget defaults to 1 GiB encoded per root in the packages and 32 GiB for direct root runs. The worker keeps at most one slot per author and round. It removes the oldest whole rounds of single votes as it needs space. The round index supports bounded removal, and the worker rejects votes below the retained range. Pairs move to a separate 16 MiB reserve and survive rotation. A full reserve causes an explicit refusal and alert.

The worker batches ordinary observations about once a second in unsynced transactions. It commits and syncs a new pair immediately, including when its first vote is still in memory. A crash can lose recent observations. An orderly close syncs a clean marker. The evidence worker checks an unclean file before use in an isolated subprocess, with a ten-minute timeout. When it detects a damaged journal on opening, it preserves the file with a `.corrupt-<timestamp>` suffix and starts a fresh one. A failed check or store panic disables recording, increments the store failure counter and raises the short-span alert while consensus continues. A saved file can still contain readable pairs.

One statement is at most 4 KiB. A full queue (1,024 votes) or a failed write counts as a gap. `Journal.Export(afterSeq, limit)` returns at most 64 records and 256 KiB. The highest removed event sequence marks gaps for earlier cursors. The export also reports budget refusals. Sequence numbers continue across ordinary restarts. The observer reports the oldest single-vote round, inclusive span and count of dropped rounds separately from historical gaps.

## Retention (`rootevidence.Retention`)

The contract's admission deadlines are independent of local rotation. `Retention` uses certified values to determine when the contract can no longer admit a statement. It mirrors `Evidence.sol _requireTimely`.

| Case | Dropped when |
|---|---|
| assignment not activated | never (kept) |
| H not yet imported | never: the contract provisionally treats the vote as ordinary, but an old suffix vote has no expiry before closure |
| round above H | closure authenticated **and** progress > pClose + suffix window |
| ordinary round | progress > offset + (round − firstRound) + evidence window (the cutoff is inclusive) |
| round before the assignment's first round | at once (never admissible) |

`Journal.Prune` applies a caller's decision per slot and keeps the slot on error. The running root uses its local byte budget instead of attempting to infer contract expiry. Keep consistent copies for longer retention and pending cases. See [disk sizing and reporting](operations/validator-handbook.md#disk-space-for-long-epochs).

## Submitter (`ubft evidence`, package `rootevidence`)

Permissionless and key-free: it holds a funded EVM account, never a root or owner key.

- `evidence scan --journal a.db --journal b.db`: merges the journals (copies: a running root holds its file) by slot. One half of an offence in
  each observer is a pair neither alone could show. Prints the offences and the number of declared export gaps.
- `evidence submit --journal … --eth-rpc URL --evidence ADDR --assignment ID… --sender-key FILE [--settle]`: for each pair, `Submitter.Submit`.
  1. `offenceSeen` (the contract's own answer): known offences are never resubmitted, whoever reported them (`AlreadyAdmitted`).
  2. The exposure is resolved among the given candidate assignments (root epoch = voting epoch, exposure holding the voter's key hash) and read
     with the assignment's cutoff values and captured policy windows; none found is `Unresolved` (transient).
  3. `Retention` against the contract's `progress()`: a proven-late pair is `TooLate` and not sent; the inclusive cutoff is still sent.
  4. `SubmitCalldata` builds `submitEvidence(header, a, b, exposureID)` with the **original** vote and seal signatures, statements ordered by
     digest. Before it does, it rebuilds from the typed fields exactly what the contract rebuilds (PV through `votesig`, the native seal bytes
     through `UnicitySeal.SigBytes`) and refuses unless they equal the bytes the signatures were verified under.
  5. Sent through `posrelayer.Sender` (estimateGas simulates, the receipt must succeed); the case must exist afterwards. A revert is classified
     by the contract's own error selector: `EvidenceLate`/`RoundBeforeEpoch` permanent, `DuplicateOffence` already admitted,
     `AssignmentNotActivated`/`ExposureUnknown` transient, the rest rejected. An unclassified failure is returned for the caller to retry.
- `Submitter.Settle` (`--settle`): `settleEvidence` in ascending batches of the contract's `maxBatch`, from the on-chain cursor; resumable.

ABI selectors are pinned against `forge inspect` output of unicity-pos-contracts 07891a6 (`TestABIMatchesTheContracts`).

## Not in these slices

The peer `GetRootEvidence` service (collectors read journal files), backfill from the anti-equivocation decision store, a durable submit outbox
(restart safety rests on `offenceSeen`; a submission whose receipt timed out may still land, and a second send then reverts with
`DuplicateOffence`), automatic backoff scheduling, resolving candidate assignments from chain, and the live S4 exercise.

## S4: the focused live slashing exercise (#57)

One lane run proves the service path with real effects (`S4_LANE=1`; in CI a `ci-lane-run/**` push with `"lane": "x4-exit"` and `"s4": true` in `scripts/ci/run-inputs.json`;
locally `S4_LANE=1 scripts/p85-lane.sh`). Code: `scripts/lib/s4-lib.sh` (steps), `scripts/s4-equivocate`
(harness signer and vote sender), `scripts/s4/s4_assert.py` (the named PASS lines and the independent policy arithmetic; `python3 -m unittest test_s4_assert`).

1. Every root runs `--evidence-journal test-nodes/rootN/evidence.db`.
2. `s4_equivocate` (epoch 2 live): a harness-only signer holding the joiner root's key (`test-nodes/root5/keys.json`; the root5 process is untouched) makes two scheme 2
   votes for one past epoch-2 round, different statements, one committing (vote and seal signatures), and delivers them over `/ab/root-vote/0.0.1` from a host with the
   joiner's libp2p identity, to two different roots among 1-4, never the root the genuine vote of that round went to (read from the offender's own log), so no journal
   holds a genuine third statement. Both halves arrive stale (the first some rounds after its slot, the second later).
3. The recovery evicts the joiner (epoch 3). `s4_collect_after_rotation` pauses each observer root (SIGSTOP) for the copy of its journal (a consistent crash-point snapshot of the copy-on-write bbolt file, tested under continuous writes) and continues it; `S4_RESTART_ROOTS=1` stops and restarts the root instead, as the first runs did - in the milestone runs the execution chain stopped certifying after those restarts (the control without S4 did not); `ubft evidence scan` runs
   over each copy alone (no offence) and over both (exactly one; no gap; the observers' `evidence observer stats` lines show no dropped/failed).
4. `s4_submit_settle`: a fresh funded reporter (neither a root key nor an owner key) runs `ubft evidence submit --eth-rpc <every validator> --evidence ... --assignment ...`.
   Controls first (eth_call of the real pair altered: identical statements, altered payload, seal stripped: `IdenticalStatements`, `BadSignature`, `SealSignatureMissing`);
   the first submitter run has no `--settle` and is stopped after it printed the admitted case; the second run resumes and settles from the on-chain cursor.
5. `s4_check`: inclusion, calldata carries the original signatures, `EvidenceAccepted`/`offenceSeen`, holds on exactly the attributable lots, the exact historical lot
   debit once, bounty (capped) and treasury equal to the arithmetic from `policyTerms`, honest lots unchanged (reference counts excluded: the next election references
   them), duplicate resubmission and the reordered pair refused (`DuplicateOffence`) with the state identical, `SHA256SUMS`. `s4_claim` (a later step, before the lane's reward step) has the reporter claim exactly the bounty and re-archives; it is separate because the claim, the last transaction of the check, repeatedly got no block in the 3-validator window right after the observer roots' restarts (the other S4 assertions never failed), and the credit stays on chain.

Differences from the design (§5), complete list:

- The joiner holds one election weight, so its exposure has one lot and settlement is one batch (interrupting between batches is covered in process by `TestSettle`); the live run stops the submitter after admission (the first run has no `--settle`) and reruns it.
- Every vote half is stale on arrival (the genuine vote of the round went to the next leader and the harness chooses the two observers elsewhere).
- "Unchanged honest/new deposits": the honest lots 1-3 are unchanged across the case (reference counts excluded); **no new deposit made after the offence is checked** in the live run (the rotation-evidence fixture of #697 covers "a deposit after G is not penalised" in the contracts' tests).
- "An unrelated withdrawal" is reduced to the reporter's claim of exactly the bounty plus the honest lots staying unchanged. **Imported Retirement and maturity are not exercised**: the assertion is only that a missing Retirement is not an evidence hold and that the hold is removed by settlement.
- **A delayed EVM/root-extension period is not induced**: the submission waits for the recovery, but no extension period is made in the scenario.
- "Rotation" in the steps means the **eviction** of the offender's root from the committee (epoch 3, checked from the first epoch-3 certificate), not a key replacement of the offender; the offender key is never replaced. The collector is a fresh process that holds no runtime state (each `ubft evidence scan`/`submit` is a new process over the journal copies); the observer roots are not restarted by default (paused for the copy, see above); no UTB caches are cleared because the exercise does not use a relayer.
- The late-refusal control is **in process only**: `rootevidence` `TestSubmit` "a certified view that proves the cutoff passed is not sent" (outcome `TooLate`, nothing sent) and "a revert is classified by the contract's own error" (`EvidenceLate` -> `TooLate`); the live run has none, and the contract's own `EvidenceLate` revert is tested in the contracts repository.
- Evidence and hold parameters of the lane (its pinned genesis policy, read back in `snapshot-before.json`): `penaltyBps` 100, `lifetimeCapBps` 500, `bountyBps` 1000, `bountyCap` 1 ether, `evidenceWindow` 1000 and `suffixEvidenceWindow` 1000 rounds, `holdNormal`/`holdSuffix`/`holdRetirement` 2000, `timeFloor` 3600 s. The offence is at root round ~600-690 of epoch 2 and is submitted within about 100 rounds of it, inside the 1,000-round window: the submitter checks the certified progress before sending and the contract's `_requireTimely` accepted the transaction.
- The live run found two defects of the S3 command (a reader pinned before its own transactions; no peer yet in a fresh host's table, in the S4 sender) and the lane's chain needs the signed transaction at every validator (no gossip: `--eth-rpc a,b,c`) and no `eth_estimateGas`-based `cast send`.
