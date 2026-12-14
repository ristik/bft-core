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
imported state of N. Nothing is replayed, so the start takes no longer for an older chain. **N can be any recent certified block after block
1.** An epoch may last weeks, so N is normally somewhere in the middle of the running one, and the node follows from there. It needs no epoch
change, before or after it starts. What the node gives up:

- **It follows by default.** The validator supervisor opens duties once the imported state, local certified tip and live head agree within its readiness bound, the verified activation and UTB are current, and the authority is ready. Restart checks those conditions again. The installed assignment and signing authority still decide which certification requests can be signed.
- It has no history below N: not in its archive, not in its journal. The archive directory carries a mark (`partial-history`) from before its
  first record. `ubft seed export` refuses a marked archive, and also any archive whose records don't reach from its newest certified block
  down to block 1 (`history unknown`). So a copy without the mark, or an archive from before the mark, exports nothing either.
- It trusts the quorum that certified N for everything before N. A replayed node has executed those blocks itself.

**A node in follower mode cannot enroll.** The operator tools use the shard node's own `followOnly` answer in `/api/v1/health`. These checks also apply before the root counts the node's readiness:

| Step | What happens while the node follows only |
|---|---|
| `ubft validator apply`, `rejoin` | Refused before anything is sent. With `shardRpc` in the config (`ubft validator init --shard-rpc`), a shard node that does not answer is refused too |
| `ubft validator rotate` with a new EVM key, `recover` | Refused if the new shard node answers and only follows. It may not run yet at that point, and then the command prints a note |
| Staging of a candidate with a shard configuration, `q3-readiness` | The shard node refuses the candidate, and readiness needs it staged |
| Possession proof and readiness of the root node's registry member, new or offered again | The root asks the shard node at `--vr-shard-rpc` each time. If it doesn't answer, the root looks for the validator's note (below). It declares nothing if the shard node only follows, or if there is neither an answer nor a note |
| `ubft validator doctor` | `FAIL` |

**A full shard node that is down costs no seat.** At a handoff's cutoff, a member without a possession proof is certified as missing and loses
its next two terms. So a full shard node leaves a note, `shard-replayed.json`, for its root node:

- **Every start withdraws the note**, durably, before it opens a journal. If the note can't be withdrawn, the node doesn't start.
- **Only a full node writes it again**, once its start and a requested replay have succeeded: the journal holds no unfinished restore, journal
  and execution client agree (`executionRecovery: "ready"` in health), and no certified block is waiting. A failed or interrupted start leaves
  no note. `restore --certified-base` never writes one, and checks once more that it is gone before it writes its request.
- **It lies beside the signing authority's sockets**, or in the `pop` directory there if one exists, because that is the part a root in a
  container sees. The root reads it beside `--vr-evm-authority-socket`. Every shard node of a validator signs through the same authority, so there
  is only one note. It names the EVM node, the shard configuration of the chain, and the journal that was started last.
- **Without access there is no note.** With a local key instead of an authority, or with the sockets in separate directories for separate
  accounts, only the shard node's own answer counts.

Nothing ties the note to the authority's active session, because the authority knows no journal. An authority directory that is restored from a
backup or copied can therefore bring an old note back. **After restoring a backup, start the shard node once before the root.** A wrong note can't
make a node from a base sign. The authoritative signing session and installed assignment decide that.

For duty from a checkpoint, use the [validator container quick start](operations/validator-handbook.md). Full replay remains available with a new execution journal, archive store and execution client data directory.

These are checks on the operator's own machines. The other validators cannot see from a receipt how a node started, so whoever changes the
software or shows the root another shard node gets around them.

**A member that is already in the committee** should not be brought back this way either. Nothing can take its weight away at that moment: it
follows, the shard is one vote short, and the log says so (`the shard is one vote short until the node is restored by a replay`). Its root
node gives no handoff possession proof for it either. On a PoS network the next election that names it therefore expires, and with a certified miss the
member is parked and the one after does without it. Its P85 election proof is not withheld: it carries no shard weight, and without
it an incumbent would only block elections.

### Steps

1. Take the pin from `ubft seed restore-pin`, which prints `epoch=… blockHash=… bodyID=…`, or obtain UC, TR and BodyID as described above.
   The newest one that has a state export is best: the node then has the least to follow. With `--base-evidence FILE --genesis genesis.json`
   (and `--b1-profile`, as for the shard node) it also writes `PREFIX.admission.json`, which the import needs. Whoever exports the seed writes
   the evidence with `ubft seed export --base-evidence FILE`.
2. Import the state of exactly that block into a fresh execution datadir, with `--trusted-hash` set to `blockHash` and `--admission` to
   `PREFIX.admission.json`. Start the client: its head and its finality are both N.
3. Run the restore command of the section above with `--certified-base`, `--q3-lane` and `--trust-history-profile-2`, with empty BFT and
   archive paths. A signing authority must still be configured and answer; it is never asked to sign.

The same command can be repeated at any time: after an interruption it finishes the base, and after that it starts the node. The status
endpoint shows `startedFrom: "certified-base"`, `historyFrom: N` and `followOnly: true`, health shows `followOnly` with the reason, and
`ubft shard-node status` prints `STARTED FROM A CERTIFIED BASE`.

### The admission file

The client stores two things with block N that the block's hash does not cover: the binding to the root (one of its fields, the activation, is
not in the block) and the witnesses, which are the certificate and technical record that authorized N. Whoever supplies the state files could
change them, and the node would refuse its own client later. So they never come from the state files. `ubft seed restore-pin` takes the untrusted evidence
of N (its header, root input, certificate and technical record) and accepts it only if the header has the pinned hash, the header commits to
the root input, the certificate verifies under its own root epoch in an ordinary round, and the root input is the one of exactly this
certificate and record. It derives the binding itself, from the verified activations and the node's own genesis. The result is the same for
every node: a later epoch's activation is named by its committed record, and the genesis epoch has a fixed value.

### What is checked, and when

**Before anything is written to the journal** (`checkCertifiedBasePin`, `cli/ubft/cmd/shard_node_base.go`), in memory: every activation from the
pinned genesis to the pin's root epoch, the BodyID against that history, the certificate's signatures, weight, network, shard and shard
configuration, the technical record, that a block after block 1 is certified, and that the client's head and finality are that block by the
client's own header. Then the client's head is admitted (`AdmitBaseClient`, `evm/archive/wiring/base_admission.go`): the root input and the
witnesses that the client holds for N must pass the checks of the admission file, and the client must accept the binding that this node
derives. Otherwise the refusal says to import N again into a new data directory, and from another source if it repeats. The activations are also held to what the node's runtime would refuse later, the committee ceiling and upgrades this binary does not have. The
pin's root round must be an ordinary one of its epoch (below). A
refusal says `restore pin refused, nothing was written`, and the right pin works next with the same paths. (With `--utb-genesis`, the store
of verified trust-base entries is opened earlier. It does not depend on the pin and stays.)

**Again before the base is written** (`installBase`, `evm/archive/wiring/restore_base.go`): the history is installed through the ordinary catch-up,
the pin is authenticated as in a replay, the full record of N is fetched and verified, the client is compared with it (head, finality,
header, parent, root input) and admitted, and head and finality are read once more. The record is put durably even if an earlier run left a
readable copy. Then one transaction writes the base and completes the request. The root rounds of both certificates of N and of the pin are
checked before the record is retained and again in that transaction. A record that fails this check is not retained, and the next source is
asked, also when an earlier run had left such a record in the local archive.

**Ordinary root rounds.** An old committee can go on sealing empty rounds after the next activation. Such a certificate has a genuine quorum,
but it is evidence for the handoff and nothing else. So each of the three certificates must be from a root round between its epoch's
activation and the next one. Take a pin from before the boundary, or one of the next epoch. While an epoch runs nothing ends it, and any
round from its activation on is good. Both passes ask the sources once for the activation that would end the pin's epoch, use it only as
a boundary and install nothing. If no source has it, the epoch counts as running. Sources that hide a finished epoch could therefore get a
suffix certificate accepted. It still certifies the same frozen block and state, so the node follows from the right place.

**The base is provisional until that is settled** (`BaseServing`). Until then the record stays on this node: its archive answers
"unavailable" for N, and the publisher doesn't offer N to the archive replicas. Two things settle it:

- A later state of the same epoch is certified, usually the next block. The old committee certifies no new state after its handoff, so N came before it.
- The node has verified the next activation, which says where the epoch ended. If N's certificate is from after that, the record stays
  withheld for good. It is handoff evidence and no ordinary history.

The answer is worked out from the journal and the verified activations, also after a restart. Nothing waits for the end of a running epoch.

A refusal in this second pass leaves the request in place. If the pin was right and the cause is gone, repeat the command. To start over with
another pin, remove the journal and its siblings and the local archive, and give the client a new datadir; the message names the paths.

### Safety argument

N is the pinned block. The table lists each place that assumed genesis or an empty client, what holds instead, and what shows it.

| Place | What holds at a certified base | Still refused | Code | Tests |
|---|---|---|---|---|
| Pin | Complete check before the request is durable | A pin of another shard, network, configuration, epoch, block or BodyID; too few signatures | `archivewiring.PinHistory`, `CheckBasePin` | `TestBasePinOfARealGeneration`, `TestBasePinRefusals`, `TestPinHistoryActivation`, `TestARefusedBasePinLeavesNothingBehind` |
| Limits of this binary and deployment | The runtime's own checks of committee ceiling and upgrades, shared, before the request | A pin whose history the node could not follow | `PinLimits`, `q3active.CheckMemberCeiling`, `CheckSchedule` | `TestPinHistoryKeepsTheRuntimesLimits`, `TestAPinTheRuntimeWouldRefuseLeavesNothingBehind` |
| Root rounds | Pin, authorizing and resulting certificate are each inside their epoch's verified interval | A certificate of the old committee's suffix, or from before the activation | `RootIntervals`, `rootIntervals`, `CheckBaseRounds` | `TestRootIntervalsOfARealGeneration`, `TestBasePinMustBeOfAnOrdinaryRound`, `TestRootIntervalsLearnTheEndOfThePinsEpoch`, `TestCertifiedBaseNeedsCertificatesOfOrdinaryRounds`, `TestCertifiedBasePassesOverARecordWithALaterCertificate` |
| Unknown end of the pin's epoch | N is neither served nor given to a replica until a later state or the verified handoff shows that it is ordinary history. A record completed with receipts is checked before any replica gets it | A suffix certificate as ordinary history for other nodes | `BaseServing`, `Server.SetServes`, `Publisher.Serves`, `fetchCheckedOnce` | `TestTheBasesRecordIsServedOnceItIsKnownToBeOrdinary`, `TestARefusedRecordReachesNoReplica` |
| Client start | Head **and** finality are exactly N, read before the request, before the checks and before the write; before the request also by the header of N and its parent | N+1, N-1, another block, height or state, a client at genesis; a replay beside an imported client | `CheckBaseClient`, `clientAt` | `TestBaseClientMustBeExactlyAtThePin`, `TestCertifiedBaseRefusals` |
| What the client holds beside N | The retained root input and certificate pair are verified and the client's head is admitted before the request. For the import, the binding and the pair come from this node's own verification | Another activation in the binding, missing, garbage or another genuine pair, a client of another network | `AdmitBaseClient`, `BaseAdmission`, `rootinput.CertifiedInput` | `TestAnImportWithAnotherCompanionLeavesNothingBehind`, `TestTheImportsAdmissionIsTheExportersOwn` |
| Record of N | The same record checks as in a replay; hash and state root are the pin's. Durable before the base, also when found locally | A base without its full record; another block's record; a record whose directory could not be synced | `installBase` (`fetchChecked`, `putExact`) | `TestCertifiedBaseRefusals`, `TestCertifiedBaseWaitsForADurableRecord` |
| Request | Durable first, with the kind "base"; it completes in the base's own transaction | Resuming a replay as a base or the reverse; another pin; any in-between progress | `restore_checkpoint.go`, `shard-node-base-scope/v1` | `TestCertifiedBaseKindIsDurableAndExplicit`, `TestCertifiedBaseFlagAndResume` |
| Install | One transaction, into an empty journal only | A second base; a base over any entry or anchor | `InstallCertifiedBase` | `TestCertifiedBaseInstallsTheVerifiedBlock`, `TestCertifiedBaseSurvivesSIGKILLAroundTheCommit` |
| Kind of the journal | Request and anchor have their own record kinds (14, 15) and must agree. Replay records keep their bytes | An older binary on a base journal (`ErrVersion`), a lost or mixed kind (`ErrUntrusted`) | `checkBaseKinds` | `TestCertifiedBaseRecordsMustAgree`, `TestReplayRecordsKeepTheirBytes` |
| Restart admission | For an unfinished base only, the client's head is admitted after the history through N's epoch is verified, and before the base is written | Skipping the admission. Every other start keeps its order | `pendingBase` in `shard_node_run.go`, `CertifiedBase.Admit` | `TestCertifiedBaseRefusals` |
| Recovery conflict | Unchanged. The anchor is N, so N is inside the chain | A client ahead of a journal without a base, also after the journal was removed | `evm/admission/configured/recovery.go` | `TestCertifiedBaseInstallsTheVerifiedBlock` |
| Coverage, pruning, audits | Start at N+1, as after a replay; a base without its coverage record is refused | Availability claims for blocks below N | `readCoverageBase` | `TestCertifiedBaseInstallsTheVerifiedBlock`, `TestCertifiedBaseKindIsDurableAndExplicit` |
| Local archive | Holds N and what follows. An earlier round gets "unavailable". Marked in its own directory before its first record | Serving as a source of full history; a seed from it, with or without a status or a mark, or from a copy | `archive.Store.GetLatest`, `MarkPartialHistory`, `seed.Export` | `TestCertifiedBaseInstallsTheVerifiedBlock`, `TestACertifiedBasesArchiveIsMarkedBeforeItsRecord`, `TestShardNodeRunMarksAFollowOnlyNodesArchiveFirst`, `TestExportRefusesANodeThatStartedFromACertifiedBase`, `TestExportNeedsEveryBlockOfAnUnmarkedArchive` |
| Vote | The published role, the role lease of round and client, and the one signer are closed, each on its own, from the journal's kind and before the node runs. No joiner key is bound | A vote after a restart, after an activation that names the node, with the authority or the local key | `followCertifiedBase`, `core/shardnode/followonly.go` | `TestANodeThatStartedFromABaseFollowsOnlyAfterEveryRestart`, `TestRound_FollowOnlyNeverSigns` |
| Shard duty | Registration, staging, possession proof and readiness need a sign that the shard node can vote: its answer, or for the last two the note of the journal started last | A new or returning validator whose weight would count without a vote; the loss of a seat because a full shard node is down | `cli/ubft/cmd/shard_duty.go`, `shard_replayed.go`, `schedule.MemberConfig.ShardDuty`, `shardQ3Staging.followOnly` | `cli/ubft/cmd/shard_duty_test.go`, `TestAMemberWithAShardNodeThatCannotVoteDeclaresNothing`, `TestTheDutyAnswerDecidesWhetherAnIncumbentIsMissed` |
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
