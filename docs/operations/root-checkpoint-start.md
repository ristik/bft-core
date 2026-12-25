# Start a root from a checkpoint

A revision 4 root can start at a verified handoff boundary and follow the chain. Its consensus signer is disabled for the lifetime of that store. It sends no proposals, votes, timeouts, or endorsements. If its transport identity occupies an elected seat, count that seat as absent when checking quorum. Duty reconstruction starts from the boundary's committed state and, where the follower is carried over committed blocks by a peer's QC, from a certified replay of the rounds it passed over.

## Prepare the archive

Obtain the deployment's genesis trust base, signed trust-base genesis entry, protocol configuration ID, network ID and genesis shard configurations from your approved release. Confirm a recent successor EntryID independently of the archive provider. Keep that confirmation for retries.

Arrange the archive files in one directory. The manifest uses paths relative to that directory. Its sizes and SHA-256 digests check transport integrity.

| Role | Contents |
| --- | --- |
| `sidecar` | The UTB evidence from `ubft trust-base checkpoint-export`. |
| `activation` | The canonical Q3 activation bundle for the boundary, including the full root checkpoint. The root operator's `POST /api/v1/q3/bundle` endpoint returns its bytes as a hex string for the requested `epoch`. |
| `activation-page` | Instead of `activation`: a CBOR array of at most 256 activation bundles, one per epoch from 2 to the boundary. Use pages when the inventory outgrows one file per epoch. |
| `history` | A CBOR array of byte strings containing the canonical signed UTB entry files in the lineage from genesis. |
| `history-page` | Instead of `history`: a CBOR array of at most 4,096 entry byte strings. Successive pages are concatenated in manifest order and the whole history is verified end to end. |
| `historical-evidence` | Q3 activation bundles for earlier epochs. The importer installs these in epoch order to recover earlier trust bases, shard configurations and candidates. |
| `record-page` | CBOR arrays of root records, each with at most 256 records. Supply the entire prefix through the boundary. |
| `duty-input` | Optional files reserved for later duty reconstruction. |

The import verifies every file again against the boundary the archive names, so a copy that cannot be checked is a copy that brings nothing. The
activation bundle is what the root being followed serves (`ubft q3 proof-envelope --root-rpc URL --epoch N --out activation.cbor`), and the
signed history is the producer's own entry store (`ubft trust-base utb-export --utb-entries-db <home>/root-utb-entries.db --utb-genesis ...
--utb-genesis-id ... --out bundle.cbor`, split into one file per epoch with `checkpoint-evidence split --bundle bundle.cbor --out entries`).
The sidecar's parts derive from the activation bundle, the frozen shard's configuration and the frozen block's header:
`deploy/testnet/checkpoint-evidence build` cross-checks the rebuilt handoff root against the commit certificate, the descriptor against the
successor entry's state hash, and the header against the frozen block, and writes the parts `ubft trust-base checkpoint-export` frames.

`deploy/testnet/checkpoint-archive` writes the two files the manifest names that no other command exports: the record pages of the boundary's
prefix, from a copy of a root's `rootchain.db`, and the history file from the per-epoch entry files. `pos --bundle activation.cbor` prints the
boundary's record position: `count` is the exact prefix the archive must carry, `tip` the identifier its last record must have, and
`firstRound` the first round of the boundary's epoch (a progress value, not a record index). `records --bundle activation.cbor` derives both
from the boundary and refuses a copy that retains fewer records or whose prefix ends at another tip; a boundary with an empty prefix writes
no page.

For example, write the manifest for a first handoff archive with one record page.

```sh
ubft root-node checkpoint-export --dir "$ARCHIVE" --network "$NETWORK" \
  --utb-genesis-id "$GENESIS_ID" --config-id "$CONFIG_ID" --entry-id "$ENTRY_ID" \
  --file sidecar=sidecar.cbor --file activation=activation.cbor \
  --file history=history.cbor --file record-page=records-000.cbor
```

Repeat `--file` for each additional evidence file or record page. An archive with an empty record prefix can omit record pages.

A boundary must carry one activation per epoch from 2 to its own epoch, and one signed entry per epoch from genesis. Far enough from genesis that
no longer fits in one file per epoch within the manifest's 1,024-file bound, so both inventories have a paged form; an archive uses either the
single file or the pages of an inventory, never both. `checkpoint-archive` writes the pages: `records --db rootchain.db --bundle activation.cbor --out pages/` writes
`records-000.cbor` onwards, `history --entries DIR --per-page 4096 --out history` writes `history-000.cbor` onwards, and
`activations --dir DIR --pattern proof-envelope-%d.cbor --from 2 --to N --out activations` packs the per-epoch bundles that
`ubft q3 proof-envelope` produced.

## Import into a new home

Use a new `--target-home` under an existing directory. Supply the independently provisioned genesis and configuration files. `--history` accepts a directory of signed UTB entry files, a comma-separated file list starting at genesis, or pages of entries (a CBOR array of entry byte strings, as `checkpoint-archive history --per-page` writes them), which is the form a lineage deeper than one file per epoch needs. On registry deployments, also supply `--genesis-identities` and `--vr-deployment` from the release.

A chain that runs the signed trust-base (UTB) profile imports into a home that carries the boundary's entry store; start it with the profile
flags it was generated with (`--utb-genesis`, `--utb-genesis-id`, `--utb-protocol-config-id`) and its entry store named as the importer writes
it, `--utb-entries-db /state/root-utb-entries.db`. On a validator-registry (revision 4) chain the root also needs `--pos-evm-rpc` and
`--utb-bundle-address`: the first must reach an execution client the follower process can talk to, which usually means running it inside a
validator pod's network namespace rather than beside the network.

```sh
ubft root-node checkpoint-import --target-home "$FOLLOWER_HOME" \
  --network "$NETWORK" --utb-genesis-id "$GENESIS_ID" --config-id "$CONFIG_ID" \
  --confirmed-entry-id "$CONFIRMED_ENTRY_ID" \
  --genesis "$ROOT_GENESIS" --genesis-entry "$UTB_GENESIS" --history "$SIGNED_ENTRY_FILES" \
  --shard-conf "$GENESIS_SHARD_CONFIGS" --archive "$ARCHIVE"
```

Repeat `--archive` to supply other local copies. The importer ranks authenticated boundaries by successor epoch. A missing copy or a resource limit can make it try an earlier eligible copy. A deployment pin mismatch or conflicting evidence stops the import. This offline import requires the chosen boundary to reach the confirmed position. A boundary below it requires a verified suffix, which the offline command does not currently take.

The published home is a link to the completed directory beside it. Preserve both when moving or backing up the store. Read `checkpoint-provenance.json` for the boundary and activation IDs, the confirmation and any skipped archives. An import interrupted before publication leaves the target absent. Retry with the same pins and target. Keep the hidden checkpoint watermark database beside the target so retries preserve the highest trusted EntryID. An existing target is refused, so a retry cannot overwrite a completed import.

## Follow the peers

Start `ubft root-node run` with that home, the usual revision 4 deployment flags and the original genesis configurations. Enable profile 3, Q3, and in-process epoch switching. Give `--key-conf` a transport-only file containing its `authKey`. Provide reachable incumbent bootstrap peers. For a follower outside the committee, configure the serving roots with `--checkpoint-witness-peer` and the follower's transport PeerID so it can fetch control witnesses. Keep the peers' bounded record reads available for record-prefix catch-up.

The follower reconstructs the commitments it is carried over from the other roots, over the same peer connections. For every attempt it asks the installed committee, the newest committee it has verified and the bootstrap peers, the connected ones first, for exactly the range its jump left unexecuted. It keeps the first set that proves round by round and stages nothing it cannot verify. No list of addresses is needed, and none can go out of date when the committee changes. A root serves every member of its committee, one request at a time. A follower outside the committee gets the same if the serving root names it with `--checkpoint-witness-peer`; all other nodes share two slow places, so they can be refused. `ab_rootchain_observations_refused_requests_total` counts what was not served. `--checkpoint-suffix-source` (repeatable) adds operator RPC URLs that are asked before these roots. They answer at `POST /api/v1/checkpoint/observations` with the same bounded object an archive's `duty-input` carries. The status shows what there is to ask:

```json
"backfillSources": {"roots": 4, "connected": 3, "configured": 0}
```

A bootstrap peer counts as a root only after it has been seen to serve the missed rounds. `problem` is added when no root is connected and no address is configured.

The follower requests authenticated consensus state and successor activations from peers. With the local operator listener enabled, `POST /api/v1/checkpoint/status` returns the starting EntryID, verified epoch and round, highest verified peer QC, `signing` and `duties`. The peer QC can be absent while the follower holds an epoch anchor and has yet to verify a QC in that epoch.

`round` is the committed position; `contiguousRound` is the last round this root reached by executing every block in order. A peer's commit QC
alone can carry a follower over blocks it never executed: the round then runs ahead, `contiguousRound` stops at the gap and `recoveryJumps` counts
how often that has happened. `backfill` reports the gap and what has been done about it — the first round the jump left unexecuted, the last
round a jump installed, how many of those rounds a certified replay covered, how many the observer has since consumed, and whether that accounts
for the whole range:

```json
"backfill": {"fromRound": 4337, "toRound": 4654, "replayedThrough": 4654, "consumedThrough": 4654, "state": "complete"}
```

A `replayedThrough` below `toRound` means no source proved the rest, and `backfillAttempt` says which source was asked and why it was refused. A
refused attempt records nothing and is not given up on: the range it owed is owed again on the next head this root installs — a jump or a head
one round above the last installed one — from the first round of the gap rather than from the round it stands at, so a source that was
unreachable, or had not committed the range yet, cannot leave the observer's history with a hole in it for good. Attempts back off from 1 s
and double to at most 30 s apart, so an unavailable source costs an attempt per interval rather than one per commit; a restart clears the
backoff.

None of that runs on the commit path. The install names the range from positions this root holds and returns; the fetch, the certificate checks
and the staging happen in one background worker, under a context and a per-request timeout, with the sources asked in order. A source that is
slow, black-holed or answering with a backlog cannot slow the consensus loop, and a reconstruction that fails cannot abort a recovery. The
source serves a bounded set: a gap deeper than one replay is reconstructed in chunks, each staged in order with the record advanced to its end,
so a gap of hours is paged through instead of being requested as one set no root can answer. None of this blocks the install: the head is committed whether or not its rounds are reconstructed, and the duty
that needs them stays `backfilling` until the whole range is covered. The
range is bounded twice: below by the round the follower last executed, and above by the head the jump installed, so a source can name no more than
the blocks between them. `state` is `pending` while nothing is reconstructed, `replayed` while the staged rounds are still being consumed, and
`complete` once every round of the range has been consumed in order - consumed meaning the observer acknowledged it from its queue, in commit
order, not that a round number has been passed. A store started from a checkpoint holds the observations above an unreconstructed gap back
(`PendingObservations` stops at the round the reconstruction covers), so its observer cannot step over the rounds of a gap: its own state is
never built on a hole, and `consumedThrough` cannot run ahead of what it actually saw. Nothing past that point is queued either - the
reconstruction stages those rounds from the certificates, so a follower whose sources never answer does not grow its queue by one observation
per committed round - and once the range is reconstructed the store observes exactly as any other. A root that was not started from a
checkpoint is never held back: it has no reconstruction to wait for, and it has always observed past the rounds a recovery install jumped
over. It is a reconstruction of the observer's history, not an execution of those
blocks: `contiguousRound` stays where it was. The gap is written to the store, so it survives a restart and no later progress, adjacent or not, moves
`contiguousRound` past it: a value below `round` should be read as "this root installed a peer's head; it did not replay what led there". The
record is committed together with the head it describes, in one transaction, so a crash cannot leave a head durable without it: either both
are there or the recovery failed.

Restart from the same home to reopen the store and recover its install journal. Voting from this store needs signer custody: see
[Root signer custody](root-signer-custody.md). Production builds permit it in no generation.

## Read the duty report

A root that starts at a boundary inherits no observer memory, so the report says for each observer whether its obligations are accounted for:

```json
"duties": {"Epoch": 5, "Round": 2432, "Duties": [
  {"Kind": "records", "State": "reconstructed", "Detail": "12 records, tip 44912c2a…",
   "Work": {"records": 12, "resolvedElections": 4, "pendingAcks": 0, "closures": 0, "retirements": 0, "holderRetirements": 0}},
  {"Kind": "vr", "State": "reconstructed", "Detail": "acknowledged result 2715018a…", "Work": {"schedule": 2, "stagedSchedule": 0}},
  {"Kind": "custody", "State": "reconstructed", "Detail": "nothing outstanding at the boundary; no custody proof is needed"}]}
```

`records` is the root's P85 source state: the handoffs awaiting their EVM acknowledgement, the closed epochs awaiting liability closure, the retirement markers, the resolved elections and the record log cursor. They are derivable because the boundary's control state commits them; the report replays the retained prefix against that state and refuses a prefix that does not verify. A prefix longer than the replay budget (4096 records) is reported `backfilling` with the exact range still to account for, and deriving again completes it.

`vr` is the root's validator-registry state: the acknowledged result, the staged primary and the open intent, all committed by the control digest. On a chain without a validator registry there is no such source; the duty then only reports rounds a jump passed over and nothing replayed, and stays `backfilling` while there are any.

`custody` reconciles the work that goes to the custody contract against what the contract proves. The boundary's committed source state is the enumeration: it names every retired generation and every resolved Election result, so those are exactly the keys a proof must cover (custody's tables are mappings and an inclusion proof says nothing about the keys it omits). The follower proves them over `--pos-evm-rpc` at the EVM state root and block its committed head certifies: on a P85 deployment the contract's record cursor, the exposure chain and live-exposure count of each retired generation and the session state of each resolved result; on a validator-registry deployment the SealRegistry's sealed record count and the v2 dedup key of each retirement. A cursor below the committed record count is unapplied records and names the range, a cursor above it is a substitution, a proof at another state root than the head's is stale, a live exposure under a retired generation or an open session of a resolved result is a failure, and a retirement with no proof is `missing` by name. Without an execution client, a generation that names custody work stays `missing`; a peer's or an operator's assertion is never a proof. `root-node run` gives every checkpoint-started root of a VR-mode deployment the reader over `--pos-evm-rpc` when its VR services are installed; a P85 deployment gets it with `--pos-deployment`. The proof is read at the block the store has committed, not at the round the status reports: a follower reports the highest QC it verified, which can be ahead of the last block it committed, and that round is not in its tree.

A duty that needs history the boundary's state does not carry is backfilled from the archive's `duty-input` object: a bounded, ordered set of the parent chain's certified EVM observations, staged in the observer's own durable queue ahead of the live ones, which the observer consumes in commit order with repeats included. A set with a gap, an out-of-order round, two state roots for one block, or a position past the verified boundary is refused; `replay` in the status endpoint reports the backlog the observer has not acknowledged yet:

```json
"replay": {"staged": true, "fromRound": 2100, "toRound": 2432, "remaining": 12}
```

The set is exported from a root that observed the range: `POST /api/v1/checkpoint/observations` on any root's operator RPC answers with the
archive's own object (base64 CBOR) for an inclusive `{fromEpoch, fromRound, toEpoch, toRound}`, bounded by one replay and by what that root
committed. Nothing has to be stopped and no store has to be copied, and the root's store keeps a bounded window of acknowledged
observations for exactly this (`ObservationHistoryLimit`, twice the depth one replay may stage, oldest evicted first):

```sh
checkpoint-archive observations --rpc http://127.0.0.1:8002 --from 1:1 --to 2:449 --out duty-input.cbor
```

`checkpoint-archive duty-input --in observations.cbor --out duty-input.cbor` re-validates a hand-assembled set; the export already writes the
object the archive carries, and the importer validates it again against the boundary.

Each observation carries the shard's certificate for it: the input record the shard's state held and the unicity certificate that certified it,
with its technical record. The import verifies every one of them under the authenticated entry of the epoch the certificate names (its own seal
epoch, which for a quiet shard is older than the boundary), checks that the certificate was issued at or before the observation's position and
over the shard the boundary names, and stages only what it proved. The certificates must arrive in commit order, and repeats of one EVM block
must carry the same certificate; a repeat's root commit time is not compared with the certificate's, because a quiet shard repeats an unchanged
block at a later round. `checkpoint-archive observations` prints how many observations carry no certificate, and so does the endpoint.

An observation without a certificate is not refused and not staged: the observer must not see a round no authenticated evidence shows the chain
committed. The range is recorded and reported, and a duty that needs that history stays `backfilling` on it:

```json
"replay": {"staged": true, "fromRound": 2100, "toRound": 2432, "remaining": 12},
"replayProofGap": {"fromEpoch": 1, "fromRound": 1800, "toEpoch": 1, "toRound": 1803}
```

What the certificates prove, stated plainly: each staged observation was certified by the root committee of the epoch it names. They do not
prove that no observation was left out between the replay's start and the boundary — no bounded set can — which is why the boundary anchor
terminates the replay at the state the boundary's own input record follows, and why the live gate compares a checkpoint-started root with a
full-replay reference.

`missing` and `backfilling` are the states that keep voting closed. A root started with signer custody asks for the report at its exact committed head, derives it again at every new head, and opens its `duties` prerequisite only when `records`, `vr` and `custody` are all `reconstructed`; its `voting` object names the first prerequisite still missing. `install` means the root is installing a recovered state; it normally passes within seconds. The same endpoint on an incumbent root reports the same duties from the same committed state, which is how a follower's report is compared with the incumbents'.

## Limitations of this release

- **A boundary below the trusted watermark is refused.** Import can choose an earlier eligible archive, but a boundary that does not reach the
  highest EntryID the target already trusts is refused: proving that an older archive's suffix runs to that position needs the pruned proposals
  of the intervening epochs, which ordinary peer-state recovery does not supply. Until that proof exists the refusal stays, so a follower's
  first import must name the same confirmed boundary (or a later one) on every retry.
- **Historical verifier backfill needs full activation bundles.** Earlier epochs' trust bases, shard configurations and candidates are recovered
  from their archived Q3 activation bundles, which carry the full checkpoint snapshot. A compact-only route would have to reconstruct the
  historical assignment configurations and the finalized candidates from the activation proof and body evidence alone; that is not in this
  release.
- **The archive's record pages and history are exported by a deployment helper.** `root-node checkpoint-export` writes the manifest of the
  files the operator supplies; `deploy/testnet/checkpoint-archive` writes them from a copy of a root's stores. An archive that is malformed or
  damaged in transport is skipped and reported, and so is one whose inventory cannot be read (two activations for one epoch, a page that is not
  an array of bounded items, a record prefix that is not a chain): those are failures of that copy, and another copy of the same confirmed
  boundary can still install. An archive the trusted pins or authenticated evidence contradict still stops the import.
- **A follower does not replay the blocks a peer's commit QC carries it over.** The recovery state message names a committed head and its
  pending descendants, not the committed blocks between the follower's position and that head; a root prunes each committed block at the next
  commit and no request serves a round range, so those blocks are neither fetched nor executed and the store records the gap durably, reporting
  `contiguousRound` below `round`. What is reconstructed is the observer's input for them: the observed shard's certified block at each root
  round, replayed from a source that committed them, bounded below by the follower's last executed round and above by the installed head, and
  verified per round against its shard certificate. So the duty can be accounted for while the execution gap
  stays open; closing the gap itself still needs a source of committed ancestry the protocol does not have today. The gap record carries the
  epoch it starts in, which is what lets a later install name the first round it owes; a store written before that field existed has it only in
  the observer's cursor, and a gap whose start cannot be named that way is reported rather than guessed (restore such a home from an import or
  from a peer's state to reconstruct it).
