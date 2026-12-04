# Replace a shard validator with empty BFT and execution disks

This command restores the paired Engine API shard across any number of missed
root epochs when `--trust-history-profile-2` is enabled. The archive must
contain every EVM block from the configured genesis through the pinned tip,
including each handoff acknowledgement block. A tip at genesis needs no archive
replay; start a fresh node through the ordinary genesis procedure instead.

1. Stop the old shard and keep its **external signing authority running**,
   outside the BFT and EL disk-loss domain. Keep its signing record and client
   credential. If the key was lost, enroll a new key through a certified
   handoff before restoring that validator. The command probes the authority's healthy
   high-water state before replay; after replay, every restored voting attempt
   is gated by that state. The authority itself atomically refuses a lower
   assigned round or different bytes at its high-water round. Local-key mode
   is refused. The authority must accept the pinned current epoch and key.
2. Supply empty BFT paths (`--execution-journal`, its `.trust` sibling, and
   `--luc-store`) and an empty local `--archive-store`. Start the pinned ureth
   client on a new execution datadir with the finalized genesis. Disable
   discovery and configure static EL peers only for the paired client's normal
   operation; the recovery data itself comes from the two archive replicas.
3. Independently obtain the current trust-base BodyID and the latest certified
   UC and technical record. Write the UC and TR as canonical CBOR files. Supply
   the genesis trust base to `--trust-base`. With profile 2 enabled, the node
   verifies each missed handoff and requires the final verified BodyID to match
   `--trust-body-id`.

   > **STOP.** `--trust-base` must be the trust base at the genesis root epoch.
   > A current (later-epoch) trust base cannot replace it: restore replays from
   > block 1 and needs the genesis-era trust and every missed handoff verified
   > forward from it. A restore with any other epoch is refused before anything
   > is built or written, with `restore trust anchor is not the genesis root
   > epoch`, naming both epochs. The current BodyID is still mandatory, in
   > `--trust-body-id`; it is a different input.
4. Run `ubft shard-node restore` with the same network, shard, genesis,
   `--full-shard-conf`, Engine API, and identity flags used by `shard-node run`,
   plus:

   ```text
   --executor engine-api --execution-journal NEW_JOURNAL \
   --archive-store NEW_ARCHIVE --archive-prune \
   --archive-replica PEER_1 --archive-replica PEER_2 \
   --signing-authority-socket SURVIVING_SOCKET --signing-authority-credential CREDENTIAL \
   --tip-uc TIP_UC_CBOR --tip-tr TIP_TR_CBOR --trust-body-id 0xBODY_ID
   ```

   Add `--trust-history-profile-2` for cross-epoch restore. Configure current
   root peers through `--bootstrap-address` and retain the two static archive
   replicas. The root peers and replicas are availability sources; their bundle
   bytes never become trust anchors.

The restorer fetches each e→e+1 bundle from current roots, previous roots,
then archive replicas. It verifies each proof and full snapshot under epoch e
from its local trust history, installs the successor, and compares the final
BodyID with the operator pin. Archive replicas store bundles by deployment
context and successor epoch; the publisher pushes each installed bundle to
both replicas and reads it back.

The restorer checks the pinned certificate and trust base before replay. For
a quiet tip it asks each replica for the latest certified record at or below
the tip's shard round, then requires that record's resulting state hash equal
the tip's state hash. For a block tip it fetches the exact certified block.
Every record is checked against the configured subject and its own UC epoch,
then replayed through paired seal import from genesis. The first EVM block at
each handoff carries the installed acknowledgement transition, even if it has
no user transactions. The final Engine head, state root,
certified journal candidate, and restore anchor must agree before the normal
readiness gate can release signing. A failed or hostile replica is bypassed per
record. The frontier resumes only after two replicas acknowledge later blocks. If a configured replica was replaced, follow the one-replica-at-a-time rule in `docs/operations/m2-runbook.md` §4 ("Replacing a configured archive replica"); replacing both or reordering the pair is refused with `frontier.ErrContext`.

For an initial restore, the command requires fresh BFT and archive paths and
the checked genesis as both the execution head and finality. For a tip in the
genesis root epoch, it records the operator pin and selected block in the
journal before retaining records or starting execution replay. If the command
is interrupted after that checkpoint, repeat `shard-node restore` with the
same journal, archive, execution datadir, UC/TR and BodyID. A retry
reauthenticates the retained archive. Each block's exact archive representation
is checkpointed after paired verification and before forkchoice advances.
A retry can skip a verified prefix if the execution head matches its height,
block hash and state root. After the restore records intent to finalize its
target, the EL can reopen at an earlier verified height, with finality at or
below that head. The restore preserves that finality during replay and
re-establishes the pinned head and finality, even if the BFT anchor already
committed. A completed restore rechecks the local archive when retried and
fetches missing records before returning success. Ordinary `shard-node run` refuses a checkpoint whose restore
anchor is still missing.

Interruptions before the checkpoint, restores started by binaries without a
checkpoint, and cross-epoch restores still require fresh paths if an attempt
has left state on disk. The command refuses unrelated journals and altered
pins, wrong genesis or execution identity, missing handoffs, incompatible or
forged records, and an absent or unhealthy signing authority. Restore history
comes from the paired seal and certificate checks. Generic EL P2P, snap and
pipeline sync cannot serve as restore sources.

## Start from a certified block

`ubft shard-node restore --certified-base` starts a node at the pinned certified block N, next to an execution client that already holds the
imported state of N. Nothing is replayed, so the start takes no longer for an older chain. What the node gives up:

- **It only follows. It never votes**, builds or signs, also after a restart with `shard-node run`, and also when an activation names it as
  a validator. The journal decides this, and no flag changes it. To get the vote, restore the node by a replay into fresh paths.
- It has no history below N: not in its archive, not in its journal. `ubft seed export` refuses on such a node.
- It trusts the quorum that certified N for everything before N. A replayed node has executed those blocks itself.

Do not admit a node that started this way to the committee yet, and do not bring a member back this way. The shard would count its stake
and never get its vote, and every round it should lead waits for the leader timeout. The log says so at the activation (`the shard is
one vote short until the node is restored by a replay`).

### Steps

1. Take the pin from `ubft seed restore-pin`, which prints `epoch=… blockHash=… bodyID=…`, or obtain UC, TR and BodyID as described above.
2. Import the state of exactly that block into a fresh execution datadir. The client must check it against `blockHash`. Start the client:
   its head and its finality are both N.
3. Run the restore command of the section above with `--certified-base`, `--q3-lane` and `--trust-history-profile-2`, with empty BFT and
   archive paths. A signing authority must still be configured and answer; it is never asked to sign.

The same command can be repeated at any time: after an interruption it finishes the base, and after that it starts the node. The status
endpoint shows `startedFrom: "certified-base"`, `historyFrom: N` and `followOnly: true`, health shows `followOnly` with the reason, and
`ubft shard-node status` prints `STARTED FROM A CERTIFIED BASE`.

### What is checked, and when

**Before anything is written to the journal** (`checkCertifiedBasePin`, `cli/ubft/cmd/shard_node_base.go`), in memory: every activation from the
pinned genesis to the pin's root epoch, the BodyID against that history, the certificate's signatures, weight, network, shard and shard
configuration, the technical record, that a block after block 1 is certified, and that the client's head and finality are that block. A
refusal says `restore pin refused, nothing was written`, and the right pin works next with the same paths. (With `--utb-genesis`, the store
of verified trust-base entries is opened earlier. It does not depend on the pin and stays.)

**Again before the base is written** (`installBase`, `evm/archive/wiring/restore_base.go`): the history is installed through the ordinary catch-up,
the pin is authenticated as in a replay, the full record of N is fetched and verified, the client is compared with it (head, finality,
header, parent, root input) and admitted, and head and finality are read once more. Then one transaction writes the base and completes
the request.

A refusal in this second pass leaves the request in place. If the pin was right and the cause is gone, repeat the command. To start over with
another pin, remove the journal and its siblings and the local archive, and give the client a new datadir; the message names the paths.

### Safety argument

N is the pinned block. The table lists each place that assumed genesis or an empty client, what holds instead, and what shows it.

| Place | What holds at a certified base | Still refused | Code | Tests |
|---|---|---|---|---|
| Pin | Complete check before the request is durable | A pin of another shard, network, configuration, epoch, block or BodyID; too few signatures | `archivewiring.PinHistory`, `CheckBasePin` | `TestBasePinOfARealGeneration`, `TestBasePinRefusals`, `TestPinHistoryActivation`, `TestARefusedBasePinLeavesNothingBehind` |
| Client start | Head **and** finality are exactly N, read before the request, before the checks and before the write | N+1, N-1, another block or state, a client at genesis; a replay beside an imported client | `CheckBaseClient`, `clientAt` | `TestBaseClientMustBeExactlyAtThePin`, `TestCertifiedBaseRefusals` |
| Record of N | The same record checks as in a replay; hash and state root are the pin's | A base without its full record; another block's record | `installBase` (`fetchChecked`) | `TestCertifiedBaseRefusals` |
| Request | Durable first, with the kind "base"; it completes in the base's own transaction | Resuming a replay as a base or the reverse; another pin; any in-between progress | `restore_checkpoint.go`, `shard-node-base-scope/v1` | `TestCertifiedBaseKindIsDurableAndExplicit`, `TestCertifiedBaseFlagAndResume` |
| Install | One transaction, into an empty journal only | A second base; a base over any entry or anchor | `InstallCertifiedBase` | `TestCertifiedBaseInstallsTheVerifiedBlock`, `TestCertifiedBaseSurvivesSIGKILLAroundTheCommit` |
| Kind of the journal | Request and anchor have their own record kinds (14, 15) and must agree. Replay records keep their bytes | An older binary on a base journal (`ErrVersion`), a lost or mixed kind (`ErrUntrusted`) | `checkBaseKinds` | `TestCertifiedBaseRecordsMustAgree`, `TestReplayRecordsKeepTheirBytes` |
| Restart admission | For an unfinished base only, the client's head is admitted after the history through N's epoch is verified, and before the base is written | Skipping the admission. Every other start keeps its order | `pendingBase` in `shard_node_run.go`, `CertifiedBase.Admit` | `TestCertifiedBaseRefusals` |
| Recovery conflict | Unchanged. The anchor is N, so N is inside the chain | A client ahead of a journal without a base, also after the journal was removed | `evm/admission/configured/recovery.go` | `TestCertifiedBaseInstallsTheVerifiedBlock` |
| Coverage, pruning, audits | Start at N+1, as after a replay; a base without its coverage record is refused | Availability claims for blocks below N | `readCoverageBase` | `TestCertifiedBaseInstallsTheVerifiedBlock`, `TestCertifiedBaseKindIsDurableAndExplicit` |
| Local archive | Holds N and what follows. An earlier round gets "unavailable" | Serving as a source of full history; a seed from it | `archive.Store.GetLatest`, `readNodeStatus` | `TestCertifiedBaseInstallsTheVerifiedBlock`, `TestExportRefusesANodeThatStartedFromACertifiedBase` |
| Vote | The published role, the role lease of round and client, and the one signer are closed, each on its own, from the journal's kind and before the node runs. No joiner key is bound | A vote after a restart, after an activation that names the node, with the authority or the local key | `followCertifiedBase`, `core/shardnode/followonly.go` | `TestANodeThatStartedFromABaseFollowsOnlyAfterEveryRestart`, `TestRound_FollowOnlyNeverSigns` |
| History, shard configuration, root records | Unchanged: verified from the genesis trust base, not from the client or the pin | Taking the pin's epoch as the trust root | `Q3Follower.CatchUp` | `TestABasePinsHistoryComesFromFollowSources` |

No finality or conflict check is weaker than in a replay. One check moves (the restart admission of an unfinished base), and two conditions
are replaced: "the client is at genesis" by "the client is exactly at the verified N", and "every ancestor was executed here" by "N is
certified by its epoch's quorum". The second is the trust decision of every checkpoint start. N's hash fixes all its ancestors.

Not covered: the root node (it cannot start at a base) and a vote from a base, which needs its own decision and its own argument.

## Sources lost or lying during a restore

The restore has two phases. The **fetch walk** goes from the pinned tip to genesis, authenticates each record against the configured
subject and its own epoch, and retains it in the new local archive. The **replay** then imports the local copies into the execution
client. Sources (the two replicas, and the roots for handoff bundles) are used only in the walk and, for a body that is still missing
afterwards, in the observation backfill. What the tests establish
(`archivewiring/restore_source_experiments_test.go`, in process, with the real server, framing and retry policy; no process lane):

| Source behaviour | Result | Test |
|---|---|---|
| One replica gone partway through the walk | the other replica serves the rest; the restore completes | `TestArchiveRestoreSurvivesLosingOneReplicaDuringTheFetchWalk` |
| Both replicas gone partway through the walk | after the bounded wait (`FetchRetry.Total`, 150 s by default) the restore ends with `ErrRestore` and `archive.ErrUnavailable`. The journal holds the retry checkpoint. It has no anchor or observation, and EL remains at genesis. With the sources back, the same restore completes | `TestArchiveRestoreLosingBothReplicasDuringTheFetchWalkEndsCleanlyAndResumes` |
| Both replicas gone once the replay has begun | the replay needs no source; the restore completes and opens no further stream | `TestArchiveRestoreReplayDoesNotNeedTheSources` |
| Execution replay or tip installation is interrupted | the retry checks the actual EL head and finality, continues from the verified prefix, and installs the anchor and tip in one journal transaction | `TestSingleEpochArchiveRestoreResumesInterruptedTip` |
| A replica that accepts the stream and never answers | each exchange ends at `Limits.Deadline`; the other replica serves; with both silent the restore ends after the bounded wait | `TestArchiveRestoreBypassesAReplicaThatAcceptsAndNeverAnswers`, `TestArchiveRestoreEndsWhenBothReplicasAcceptAndNeverAnswer` |
| A replica asked for one block that answers with another block's genuine, correctly certified record | the answer does not echo the request (`ErrReplica`) and is bypassed; with every replica doing it the restore ends with `ErrRestore`, `ErrReplica` and keeps nothing | `TestArchiveRestoreBypassesAReplicaThatAnswersWithAnotherBlocksRecord`, `TestArchiveRestoreRefusesWhenEveryReplicaAnswersWithAnotherBlocksRecord` |

A record that is delivered and fails authentication is never retried (`TestArchiveRestoreVerificationFailureIsNotRetried`), and the pin
checks of the next section apply to whatever a source serves. These tests do not show a source process killed or lying during a live
restore on a devnet. The execution client in these tests is a fixture.

## Incompatible stores: the refusal boundary

Fresh genesis removes migration development; it does not remove the silent-load refusal. The restore and the run commands read only
stores written by this version for this deployment, and refuse everything else by name. Nothing is migrated, imported or rewritten.

| Store | Incompatible when | Refusal | Evidence |
|---|---|---|---|
| BFT journal (`--execution-journal`, `.trust`, `.handoffs`) and the LUC checkpoint | paths already exist without a matching same-epoch restore checkpoint; a legacy LUC checkpoint always conflicts | `restore requires a fresh BFT data directory` or a checkpoint mismatch | `cli/ubft/cmd/shard_node_restore_test.go` `TestRestoreCommandAcceptsProfile2AndRequiresFreshState` |
| Journal database, legacy or unknown bucket | the file was written by an older layout (legacy bucket) or holds an unknown bucket | `configuredprogress.ErrVersion`, at open | `configuredprogress/codec_test.go` `TestOpenIsolationAndMalformedState` |
| Journal database, origin | the journal is for another configured origin, or its version, origin or limits changed | `configuredprogress.ErrContext` | `configuredprogress/journal_test.go` `TestJournalRejectsCorruptForeignAndVersionedRecords` |
| Journal database, record | a record is damaged | `configuredprogress.ErrUntrusted` (envelope digest) | same test |
| Journal database, record version | a record carries another version | `configuredprogress.ErrContext` | same test |
| Journal database, descriptor | a legacy or other-version identity descriptor | `configuredprogress.ErrVersion` | `configuredprogress/m2_identity_test.go` `TestM2IdentityRefusesLegacyDescriptor`, `TestM2DescriptorVersionRefused` |
| Archive store, manifest | the manifest magic is not the one for the record's version | `archive.ErrCorrupt`; the file is not rewritten | `archive/archive_test.go` `TestManifestOfAnotherVersionIsRefusedNotMigrated` |
| Archive store, record | a nonempty slot that version 1 requires empty; a missing slot | `archive.ErrInvalid` when written, `archive.ErrUnavailable` when read | `archive/archive_test.go` `TestVersionOneAccountingSlotIsEmptyAndRequired` |
| Local archive directory | holds files on an initial restore | `restore archive directory <dir> is not empty; supply a fresh directory` | `TestRestoreCommandAcceptsProfile2AndRequiresFreshState` |
| Legacy LUC checkpoint beside an execution journal (run) | the checkpoint file exists | `execution journal requires fresh D2 lane state: legacy LUC checkpoint exists at <path>; no automatic migration` | code only; no test reaches it |
| Execution client | head or finality differs from checked genesis on a fresh restore, or disagrees with the verified chain during a retry | `EL head and finality must be at the checked genesis` or an authenticated-chain mismatch | `TestSingleEpochArchiveRestoreRefusesMismatchedResume` |
| Archive replica pair | a configured replica was replaced and both or the order changed | `frontier.ErrContext` (the one-replica-at-a-time rule above) | `configuredprogress/journal_frontier_rotation_test.go` `TestMalformedReplicaPairChangeIsRefusedAtStartup` |

Use fresh paths for an incompatible store. A same-epoch retry requires a
checkpoint recorded by the restore command for the current deployment.

## Freshness assumption

The replicas and root peers are availability sources, never trust anchors. A restoring node accepts
a history only if (1) every record's certificate verifies under the trust base of **its own epoch**,
derived forward from the genesis-epoch `--trust-base` through the verified handoffs, and (2) the
replayed head, state root and certified tip equal the pin the operator obtained independently:
the latest certified UC and technical record and the current `--trust-body-id`. A continuation that
is signed only by keys retired at a handoff, or that does not lead to the pinned tip, is refused
(`archivewiring/restore_retired_key_test.go`); the restore ends with `ErrRestore` after bypassing
the record, leaves no restore pin, and leaves the EL at its genesis head. The guarantee is only as
fresh as the pin: a pin taken from a stale replica or a stale tip restores a stale but genuine
history. The operator must therefore obtain the tip and BodyID from the current deployment (a quorum
of current roots or an independent operator record), not from the replica being restored from.

## H3 note

A deployment whose EVM assignment changes is no longer single-epoch for the shard configuration. The archive
namespace stays anchored to the immutable deployment identity (the genesis full configuration hash); a
record's own configuration travels with it (`certifiedstore` record v2, mint bundle v2) and the committed
handoff bundles carry the assignment candidates a restoring node needs to re-derive its configuration
history. Restore across a missed supersession history needs every consecutive bundle; an incomplete span is
a typed unavailable result. See [design/h3-evm-assignment.md](design/h3-evm-assignment.md).
