# Signed trust-base entries in the committing vote (UTB PR3)

Behind the per-epoch configuration bit `votesig.Config.UTB`; nothing is enabled until a deployment's
genesis or Q3 tuple says so (fresh deployment, new genesis: owner §29).

**This page describes the committing-vote rule (vote codec 3), which the running networks use. The rule for new networks (vote codec 4) is the last section.**
Under codec 3, signatures from abandoned attempts at an epoch change can add up to a valid entry for a change that never committed (#1493).

## Wire

- **Envelope version 3** `[3, inner, utb|null]`, for votes (`abdrc.VoteMsg`) and certificates (`drctypes.QuorumCert`). `inner` is the unchanged scheme 1 or
  scheme 2 encoding, so the signing scheme and the envelope are independent. A message is version 3 exactly when its epoch's authenticated configuration has
  `UTB`; a version 1/2 message in a UTB epoch, a version 3 message outside one, an endorsement outside the envelope and a nested envelope are all refused
  (`votesig.ErrEnvelope`). The genesis certificate is fixed by the software and exempt.
- `UTBVote{unsigned, signature}`: the voter's signature over `types.RootTrustBaseV2.SigBytes()` of the successor entry. `UTBCertificate{unsigned, signatures}`:
  the aggregate. The entry's identity is SHA-256 of `unsigned`. Strict decoding (duplicate map keys refused).
- Q3: the tuple `q3format.Q3ConfigUTB` (revision 3, vote codec 3) is the only other valid protocol tuple; `History.Signing` reports `UTB` from it.

## Who signs what

- Only a **committing** vote whose committed round's executed state is the committed handoff of the vote's epoch carries an endorsement
  (`UTBSuccessor.Entry`: the record of the executed block, the retained successor body (V2 or Q3, one builder, the record's actual `ActivationRound`) and the
  finalized entry of the voting epoch). Every other vote of a UTB epoch is version 3 with a null endorsement. Nothing is signed at Prepare, Freeze or any
  non-committing vote, so an abandoned attempt pins nothing.
- Scheme 1: a second signature next to the one over the seal bytes. Scheme 2: a third, independent signature next to the vote and seal signatures, over the
  same entry bytes.
- If the entry cannot be derived (executed state or body unavailable, no finalized predecessor) the node does not vote (`ErrNotSafeToVote`); with no source
  at all, `ErrNoUTBSource`.
- **Durable decision** (both schemes in a UTB epoch): the statement recorded with the complete signed vote includes the entry (or its absence). A restart
  returns the recorded message; another entry, or none after one, for the same (epoch, round) is `ErrDecisionConflict`. Scheme 1 votes of other epochs keep
  their unchanged, non-durable path.

## Aggregation and verification

- The register groups by (commit identity, envelope, endorsed `EntryID`): votes endorsing different entries, or endorsing and not, or of different envelopes,
  are never counted together, and a voter that changes its endorsement is an equivocator.
- `VoteMsg.Verify` / `QuorumCert.VerifyScheme`: envelope rule, then the scheme's signatures, then the endorsement: committing only, entry strictly decoded
  (`utb.DecodeUnsigned`), epoch = voting epoch + 1, the configured network, and for a certificate the endorsers are exactly the voters, every signature strict
  (`VerifySignedStrict`) and the weight reaches the voting committee's threshold.
- **Contextual binding** (`storage.UTBBinding`, applied in `BlockStore.ProcessQc` before the certificate is inserted, committed, published or installed): in a
  UTB epoch a committing certificate carries exactly the entry the node's own executed state implies, and no certificate carries one the state does not
  imply. Applied to live proposals and to the replay of recovery blocks (both go through `ProcessQc`).

## What the endorsement is not covered by

The endorsement sits outside the inner vote (the vote's own signatures do not cover it), so a relay can strip it from a vote. That costs liveness only: the
vote then regroups as "no endorsement", and the binding refuses a handoff-committing certificate without one. It cannot be forged or swapped, because the
endorsement is the voter's own signature over the entry bytes, which the register groups by (EntryID). Protocol revision 3 (`Q3ConfigUTB`) is admissible from
the PR that wires the entry store (PR4): before it nothing produces the tuple and the manager fails closed without the store.

## Not in this PR (PR4)

Retaining the finalized entry and certificate with the commit unit and the entry store feed (`utbstore`), the installers' verification of the retained entry,
bundle and closure carriage, and the first checkpoint. The manager is wired through `consensus.WithUTBPrevious`, which PR4 backs with the store; until
then no deployment sets it. Historical handoff proof verification (`handoff.VerifyOldCommitProofSigning`) is unchanged here.

## The final-handoff rule (vote codec 4, #1493)

An outgoing root signs the **unchanged** successor entry only once the handoff is provably final. The entry, the history pages and `VerifySuccessor` are the
same, so wallets, SDKs and aggregators need no change. Only validators see a difference.

**Selection.** The protocol tuple has revision 3 and `VoteCodec` 4 (`q3format.Q3ConfigUTBFinal`), `votesig.Config.UTBFinal` carries it per epoch, and votes and
certificates use envelope version 4, of the same shape as version 3. A chain has one rule from its genesis: `History.WithV3` refuses an activation that changes
it, and an epoch refuses votes and certificates of the other version. Nodes learn the rule of the genesis epoch from the pinned tuple identity, see
`utb-activation.md`.

**Only with the V3 rules from the genesis epoch on.** A root, shard node or restore refuses codec 4 without `--q3-lane` (`handoff.ErrFinalNeedsV3`), and the verifiers of V2
bundles refuse an old epoch of this rule. There is no V2 installation path for it.

**Signing.** Let H be the ordered handoff record, in round h.

| Round (no timeouts) | What is certified | Endorsement |
|---|---|---|
| h | the block that orders H | none |
| h+1 | its certificate commits H: the commit proof C | none |
| h+2 | the first block whose own certificate is C | every vote signs the entry, and the certificate E carries the quorum |

- A vote carries the entry exactly when the voted block is empty, its own certificate commits H or a later block of the suffix that keeps H's state, and that
  certificate certifies the executed parent (`BlockStore.FinalHandoff`). A timeout certificate, the round number and the voter's own committed state play no part,
  so every voter and every verifier decides alike.
- E may follow a round gap and commit nothing itself. A block after a gap whose parent's certificate commits nothing carries no endorsement; the next one does.
- The vote is recorded before it is sent. After a crash the same proposal gets the same bytes.

**Two proofs.** `handoff.OldCommitProof` keeps C and E apart: C in `CommitQC`, E in the optional seventh item `Endorsement`. Other chains encode six items as before.
`VerifyOldCommitProofSigning` proves that H is final. Only `VerifyActivationProof`, which also needs E over the entry the record implies, permits an installation. A
proof without E fails with `handoff.ErrNotEndorsed`. Neither certificate is part of the signed entry.

**Retention and installation.** `ProcessQc` stores E durably before it applies it. Consensus is more tolerant than an installation: under scheme 1 it accepts a certificate
with a quorum and an invalid vote besides it. So a root stores E only when it passes the check of an installation, without such surplus votes, and keeps the first usable one. An
unusable stored copy counts as none and is replaced. The signed entry is published by the installation. Every path into the next epoch goes through the same check: the in-process
switch from own evidence, a package from a peer, start-up and offline installs, and the recovery of a staged journal.

A voter that holds H and no E stays in the old epoch, keeps voting and looks again after every event. After one second it also asks its peers for the complete package: the staged
successor's and the installed committee's roots alternately, at most sixteen per attempt, the next attempt behind the last one. A package from a peer is durable in the journal
before the switch ends the old epoch's signatures.

A voter of the installed epoch that is started with `--install-handoff-epoch` and finds no package asks its peers once, for at most ten seconds, goes on in the installed epoch
and keeps the target until it is installed. That holds for a voter without the certificate that commits H too: all voters may have been restarted with the same target, and only
their votes make E. The in-process switch must be on. A root without a vote in the installed epoch waits for `--install-handoff-wait` and then stops, and so does one whose own
stored evidence is damaged.

**The signing state.** A root marks its database with the identity of the chain's protocol tuple when it starts with a fresh one, before its first signature, and checks the mark at
every start (`storage.ErrSigningRule`). An older executable refuses a marked database. A finished installation is refused with a root database of an earlier epoch
(`ErrStaleRootDatabase`, on every chain with the V3 history): the key would sign with an outdated record. **A backup of the same epoch cannot be recognized. Never restore a root
database.** The database of the signed entries is different: nothing is signed by it, and a start rebuilds missing entries from the journal.

**What the vote's signatures do not cover.** The envelope version and the entry are outside the inner vote, so a vote does not itself name the rule. A network of codec 4 has its own
genesis and fresh keys, and the tuple identity covers the genesis, so one key meets both rules only if an operator starts it with an empty database and the wrong flags on purpose.
The mark prevents it on the same database. The signed bytes are therefore unchanged.

**The signing authority** of such a chain has no operator-trusted advance (`--recovery-unchecked-advance` is refused), and signs in an epoch only when its own lineage has verified the
activation of that epoch with both proofs. An authority without a lineage pin does not know the chain's rule and is not protected: pin it.

**When the last old root may leave.** When a successor serves the complete package **and** a certificate of the successor epoch exists. `ubft validator exit --check-stop` checks both
on the validator's own root: it finds the epoch that dropped this root, fetches the package of that epoch from a member of the successor committee, verifies it like an installation, and
looks for a verified certificate of that epoch or a later one. It sends nothing and fails with the reason while the nodes have to keep running. The container's `exit --claim` runs
it. Stopping a process without it stays possible.

**Where it can wait.** If the old quorum is lost after H commits and before E exists, the change can neither proceed nor be aborted until enough old weight returns. Rounds
without a certificate delay E and do not change the entry. No time limit applies, and nothing depends on how long an epoch lasts.
