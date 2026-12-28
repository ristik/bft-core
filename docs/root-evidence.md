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

## Governed penalties

The `penalties_only` dispatch in `testnet-rehearsal.yml` runs `deploy/testnet/governed_penalties.py`. It checks two offences, merged journals, single submission after interruption, settlement, eviction, the held exit and reporter claims.
