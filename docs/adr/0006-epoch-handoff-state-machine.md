# ADR 0006: Reconfiguration-suffix epoch handoff

## Status

Proposed for independent model/proof review, amended 2026-09-29. The profile-2
root runtime includes an explicit operator-triggered abort path; automatic PoS
handoff and the H6 live acceptance remain gated on review and end-to-end
evidence. Depends on ADR 0003 (D1) and ADR 0005 (D3).

## Context

The prior D4 model let the first new block build on the committed handoff's
fixed old parent. Old consensus can commit further shard state before that
block, so this forks away valid old UCs. A tentative old-round fence proposed
to stop the tail deadlocks if the c+2 leader crashes before delivering
QC(c+1). Removing that fence requires a branch-local rule for old descendants.
Independent review also found that a later empty old suffix QC can mint a
valid same-IR old UC at an unbounded round. A per-node Changed flush cannot
prevent external minting. The original raw-round consumer rule would either
apply a terminal repeat as a timeout or reject a subsequent new UC.

## Decision

1. The root orders one terminal H per predecessor. H binds network, old epoch,
   predecessor and attempt, FrozenID, next BodyID, original order round `o`,
   `A*` and successor TR. The D3 body retains `A_min`, with pre-freeze and
   candidate-context hashes that do not include their own BodyID. Endorsement
   binds known frozen state only. Abort is old-quorum committed and pre-H. An
   operator may explicitly collect signatures in `prepared` or `endorsed`;
   each old validator checks the exact authenticated target and signs only on
   local operator instruction. The existing abort-only domain and
   authorization companion are reused. No candidate body or successor key is
   needed. Root leaders prioritize a quorum-ready Abort from branch control
   state before consulting the volatile handoff-plan cache. Handoff approval
   receipt is not cancellation: only a committed Abort is final. A racing H
   wins or loses under ordinary BFT locks; H cannot be rewound. Retry uses
   `attempt+1` and newly observed parent state. **Prepare comes first and
   freezes the EVM; the root, not the operator, binds the frozen parent.** The
   order is: (1) the operator plans (`root handoff propose`): the plan fixes the
   D3 body and candidate and names **no EVM parent**; every old validator holds
   it as its intent; (2) the leader orders a Prepare for the held intent, and
   when a block executes it the ROOT binds the frozen parent as the EVM IR
   certified in that branch (`ControlState.FrozenParent`, set at `prepared`)
   and freezes the designated EVM shard, selected by partition type, so it
   refuses every certification, timeouts included; (3) only after the Prepare
   is in a validator's committed state does that validator endorse, and each
   endorsement commits to the Prepare-bound parent and the Prepare's activation
   round (`ErrEndorseBeforePrepare`, `ErrEndorsedParentMismatch`,
   `ErrEndorsedPlanMismatch`); (4) the leader orders Freeze with the quorum of
   endorsements and block validation refuses a Freeze whose parent is not the
   bound one (`ErrFreezeParentUnbound`) or that has no Prepare
   (`ErrFreezeBeforePrepare`). Because the parent is fixed by the same record
   that freezes the EVM, nothing the operator or the endorsers do can race a
   busy EVM, and no plan goes stale for want of a parent (the earlier "plan
   goes stale, leader drops it" mechanism is gone). The body's state summary
   therefore no longer carries the pre-freeze round, root and parent (they are
   zero in `D4PreFreezeSummary`: those values are fixed by the Prepare, which is
   ordered after the body); `FrozenID` still commits to the bound parent. Possession proofs bind
   network, predecessor and attempt, not the parent, so they are collected
   before the Prepare. Abort returns the control state to `aborted`, which lifts the
   Prepare-time and the Freeze-time freeze by the same transition. The cost is
   an EVM certification pause that starts at the Prepare, before the endorsements
   are collected. Prepare carries no signatures, so a single
   faulty leader could order one for an unendorsed body: the Prepare-time
   freeze **lapses by itself** unless a Freeze for that attempt is ordered
   through round `p+L` inclusive, where `p` is the Prepare round. Before revision
   4, `L` is 24. Revision 4 and later fix `L` at Prepare as
   `max(24, ceil(3 × EVM interval / nominal root-round duration))`. Both inputs
   are the pace of the network at the Prepare's parent, today the values of the
   genesis shard configurations, which every handoff keeps.
   `min_certified_block_interval` absent or zero selects the 24-round minimum.
   `nominal_root_round_duration` must be positive when set. Any genesis shard
   configuration may set it, and the EVM shard follows it if it has none of its
   own. It counts as `1s` here when no shard sets it.
   In the genesis configuration it is also the pace of the roots and the unit
   in which T2 is counted (ADR 0013).
   The durations use Go duration syntax. A calculation above 120 rounds or one
   whose activation round overflows makes Prepare inadmissible. With one-second
   nominal root rounds, a one-second EVM interval gives `L=24` and a ten-second
   interval gives `L=30`. The window covers the two or three rounds for Prepare
   to commit, operator polling and endorsement delivery, and missed turns
   before an honest leader can order Freeze.

   Root rounds can be shorter than their nominal length, so on a chain with a
   validator registry the window also needs certified time. With `W` as three
   EVM intervals in whole seconds, rounded up, it ends in the first block whose
   round is above `p+L` and whose parent's block time is at least `t+W`, where
   `t` is the block time of the Prepare. The registry state in the control
   record already holds `t` (`PrepareUCTime`). Until then the EVM stays paused
   and a Freeze is admitted. The parent's time is used because a leader cannot
   choose it for its own block. The rounds remain the lower bound, which no
   single leader's clock can shorten. A chain without a registry does not
   record `t` and counts rounds only.

   Since revision 4 the rules set Prepare activation to `p+L+8`. Freeze repeats it and is
   refused if the body's `A_min` is later. Commit sets activation to
   `max(p+L+8, h+8)`, where `h` is the Commit round. Block validation enforces
   both activation rounds (`ErrActivationRound`), so a leader cannot choose an
   arbitrary activation (#1495). With the V3 rules a Freeze also requires the
   body to carry the chain's protocol tuple. If no Freeze is ordered in the
   window, EVM certification resumes, the attempt is dead, and the next
   Prepare uses `attempt+1` after a cooldown: its round must be above `p+2L`
   and, with a recorded `t`, its parent's block time at least `t+2W`. With short
   rounds a Freeze can come after `p+L+8`. It still repeats that number, and the
   Commit sets the activation behind itself. These bounds apply to numbered
   rounds and repeated lapsed attempts. A handoff left
   `prepared` with no endorsements therefore no
   longer needs an operator abort to unfreeze the EVM (root-handoff-abort.md
   still applies to `endorsed`). The plan a Prepare was ordered for is spent by
   that one Prepare: a lapse or an Abort leaves no plan for the leader to order
   again, so the operator plans afresh for the next attempt. `root handoff
   propose` does so on its own after a lapse (bounded by `--max-attempts`,
   typed outcome `ErrHandoffLapsed`); the next attempt's endorsements wait
   (`ErrEndorseBeforePrepare`) for its own Prepare, which the cooldown delays,
   while `ErrPrepareLapsed` is reserved for the plan's own dead attempt. The
   lapse is reported once per attempt in the root log
   (`root handoff outcome phase=lapsed`).
2. A voter reads authenticated parent-branch control state before every old
   proposal. Any descendant of H must have empty payload and execute as the
   identity on every shard/control field, including scheduled configuration,
   `nextEpoch`, fees and stats. `BlockStore.Add`, pre-vote validation and
   recovery enforce the same rule. Durable honest locks survive restart;
   Byzantine members may equivocate. A certified H's honest refusing weight
   exceeds `W-Q`, preventing a payload-suffix QC.
3. A versioned, reserved `P_CTL = 0xffffffff` control leaf, always the
   rightmost IMT leaf, commits canonical record and
   state under the existing unicity tree. Verification fixes both control
   path keys and requires old QC(c+1)'s signed VoteInfo and commit seal for
   `(c,e,R_H)` at consecutive rounds. `QC_c` is optional; endorsement and
   genesis exemptions are not finality proof. Later consecutive empty suffix
   blocks can prove the same H at `c>o`, including after `A*`.
4. New consensus installs a verified full checkpoint and a distinct typed
   epoch-genesis anchor G. GenesisID excludes proof `c` and signature subset.
   Its slot is `A*−1`; the initial round is fixed at **A***, even if an old
   proof arrives with `c>=A*`. New-epoch TCs can advance the pacemaker.
   Tagged anchor highQC, committed head and timeout bytes preserve durable
   locks. The anchor cannot be a commit subject or UC producer. A consecutive
   pair of ordinary new blocks commits only an ordinary new parent. Until
   new-epoch reputation ancestry is complete, root leadership uses canonical
   round-robin; successor TR selects EVM leadership only.
5. Shard, ureth and SealRegistry consumers persist an authenticated e→e+1
   transition and compare `(rootEpoch,rootRound)` lexicographically. A valid
   old same-IR/R_H UC at seal `>=o` is historical terminal evidence. Before
   proof it is quarantined without timeout/revert; after proof it never becomes
   current, even before readiness. A new `(e+1,A*)` UC can follow old
   `(e,c')` for any `c'`. Every inherited LastCR is verified with its own
   lineage-verified epoch body and shard identity. Historical verification
   grants no current authority.
6. The first ordinary new block applies deferred shard `nextEpoch` exactly
   once, preserving IR/TR/LastCR and not marking Changed solely for that
   transition. The EVM parent is FrozenID's last certified parent. The
   authenticated acknowledgement uses `SealRegistry.open` first, with
   frozen-parent/TR binding; ureth and contract changes are required before
   runtime admission.

`A*` is a scheduling bound, not a voting fence or finality proof. Old empty
consensus and new consensus may overlap while shard-state authority remains
single-valued. Old-quorum loss before handoff proof/state availability stalls
safely; after delivery new progress does not require old signatures.

## Model and evidence

The executable D4 model uses signed VoteInfo/seal QCs, full snapshot/control
path checks, honest durable locks with Byzantine equivocation, typed anchor
bootstrap, epoch-qualified consumers and cross-replica committed-history
checks. Independent standard-library vectors pin V2 record, proof and genesis
bytes and the D3 hash-cycle repair. Their Ed25519 signatures are model-crypto-only;
the runtime verifier needs separate secp256k1 vectors. The design's review table names every
required trace and negative. The model is inert and supplies no runtime
consensus wiring. Runtime integration still needs proposal/timeout/recovery
changes, checkpoint import, suffix execution, UC consumers, ureth and
SealRegistry.

## Rejected alternatives

- A fixed old parent would discard later committed old state.
- A tentative `A*` fence can permanently halt a live old quorum.
- A new quorum committing an old block needs a cross-epoch UC witness and
  changes the signer/seal epoch contract.
- A proof-dependent first-round floor splits new validators and lets later
  old suffix proofs chase the new pacemaker.
- Suppressing local duplicate UCs cannot prevent an external holder from
  minting a later same-state old UC.
- A bare round or epoch-only trust-base lookup cannot authorize a certificate;
  typed proof, lineage, interval and shard continuity are required.

## H3 amendment: the EVM assignment changes through the same handoff

Full design: [h3-evm-assignment.md](../design/h3-evm-assignment.md).

- The committed candidate may carry an EVM assignment (version-2 candidate, successor PDR, one proof of
  possession per successor key). Old **root** quorum remains the only authority for H; old EVM signatures
  never authorize the successor. Every handoff, including a configuration-only boundary with identical root keys,
  advances the root epoch.
- The EVM shard's configuration is **derived from committed history** (the committed record, successor
  body, retained candidate and activation boundary) and installed once at the first new-root block.
  Orchestration is a derived, idempotent index repaired on startup before the block tree loads; an
  external write of that shard's configuration after genesis is refused.
- The epoch switch is decided against the installed configuration hash, not `TR.Epoch != IR.Epoch`, which
  stays true during a delayed acknowledgement.
- An EVM assignment whose acknowledgement is not certified may be **superseded** on the same frozen
  parent; only the newest installed set can acknowledge, and one folded acknowledgement summarizes the
  committed span. Abort-before-H and attempt+1 are unchanged; there is no post-H rollback.
- Validator-set changes are always coupled (owner decision 2026-10-01): the candidate binds each successor root
  entity to one delegated EVM validator of the same weight and a different key. An EVM-only change is refused,
  and where the EVM configuration carries `validator_coupling=true` so is a root-only committee change, in every root
  validator's block validation (the legacy root-only freeze companion included), the endorsers and the CLI.

## Freeze/Commit expiry amendment (owner decision 2026-11-29, option 2)

An endorsed attempt no longer stays open indefinitely when its H cannot be
built or admitted. The rule is opt-in through the authenticated VR activation
schedule, and its Prepare selects it, so a pre-gate attempt keeps the rules
above until its terminal outcome. One attempt cannot straddle the gate,
because activation happens only at root-epoch boundaries and the executor
refuses a Freeze whose root epoch differs from its Prepare's. Fresh
generations latch the rule at genesis
(`genesis_freeze_commit_expiry_release_digest`).

- H may be ordered through `F+N` inclusive (`N=24` for qualification). Every
  extension of an `endorsed` parent at `F+N+1` or later must carry the
  Freeze-bound expiry Abort. That is the existing Abort record with a
  versioned companion `["UNICITY_HANDOFF_EXPIRY_ABORT", 1, FreezeRecordID]`.
  The old root QC that commits it is its authority. An ordinary block, a late
  H and an early expiry companion are all invalid. The signed Abort remains
  valid before expiry.
- Abort keeps the existing projection for VR and P85. An in-time H keeps its
  empty suffix and can finalize after the cutoff. Only a committed H yields a
  UTB entry or a successor.
- After any Abort out of an opted-in `endorsed` attempt, two ordinary blocks
  (each consumes one turn on its own branch; a TC consumes none) must
  precede the next Prepare. The count is in the control digest.
- The genesis opt-in commits one latched root schedule entry with change id 0.
  The registry has no copy, so the entry sits outside the 64-entry governance
  capacity. Roots and registry count the same governance schedules, and none
  that the registry records is dropped at H.
- Leaders reconstruct H from the authenticated Freeze and verified retained
  inputs, and report construction, trial and UTB-application failures
  separately. Past the cutoff a leader that cannot propose the Abort signs
  nothing.

Implemented in bft-core#1398 (design note revision 2, reviewed before the
owner decision). Operator view: [root-handoff-abort.md](../operations/root-handoff-abort.md#endorsed-expiry).


## Amendment: only a committee that every root can install (#1495)

Nothing can be aborted after H, so everything that the installation of the
next epoch requires of the successor body is checked before H: by each root
before it accepts or endorses a plan, and by block validation of the Freeze.

- On a chain with the V3 rules the body is version 3 and carries exactly the
  chain's protocol tuple. A chain that has already done a version 2 handoff
  therefore can't do another one after its roots enable the V3 rules
  (`--q3-lane`). Such a chain has to be regenerated.
- Every node ID, of a root member and of an EVM validator, is the canonical
  text of a peer ID.
- On a chain with the registry the committee has at most 16 members, which
  is what the registry can import. The rule applies where the installed EVM
  shard configuration has `validator_coupling=true`, as every chain with the
  registry does. The root state commits to that configuration and no epoch
  change alters the parameter, so all roots decide alike. The root flag
  `--b1-registry`, which set the ceiling before, has no effect.
- With a validator registry the same rules apply to the output that the roots
  derive. No intent exists for an output that fails them, so no honest root
  certifies or prepares it, and a Freeze of it is refused. The epoch doesn't
  change until the registry publishes an output that passes. The election
  would pick the same validator again, so the registry itself has to refuse
  such a node ID when a validator registers or rebinds. That is a change of
  the contract, and takes effect with the next generation.

## Amendment: one block orders the handoff of a registry result

Protocol revision 5. On a chain with a validator registry one root block orders
the whole handoff of an election result. The block holds H (kind `commit`) and
the Freeze v5 companion: the candidate, the proof of the result, the readiness
certificate and the rule support. Prepare and Freeze records for a registry
result no longer exist.

Why this is possible: the Prepare existed so that the committee in office could
sign over a fixed EVM block. The readiness certificate names no EVM block, and
the committee in office signs nothing for a registry result. Its votes for the
block are its consent.

**Rule.** Block B at round `o` is valid only if all of this holds on the state
of its parent, together with the certificate for the parent that B carries:

1. A Prepare could be ordered: control is `idle`, `aborted`, or a lapsed
   Prepare after its cooldown; no block is protected after an Abort; the EVM
   acknowledged the previous handoff.
2. The last certification of the EVM shard is committed, at the latest by the
   certificate in B. This is the condition for the EVM's next request: the
   shard's reference in B is known and not inherited (ADR 0013). The EVM block
   it names is the frozen parent P.
3. H names this network, epoch and round, the current body and the open attempt.
4. H names the body derived from the companion at P, the frozen commitment to
   that body, P, candidate, attempt and predecessor, and the activation round
   `max(o+8, A_min)`, where `A_min` is the body's earliest activation. The
   leader cannot choose it (#1495).
5. The registry admission passes, with the time of B as the time of the Prepare.
6. H names the successor record hash of the companion's candidate, and the
   first block of the new epoch executes on the resulting state.
7. B holds no request or timeout of the EVM shard and no handoff view.

B then commits the schedule, records the pending assignment and moves control
to `committed`. Every root stores the body, the receipts, the candidate and the
companion with a synced write before it votes. The suffix rule is unchanged:
after B its branch carries empty blocks only.

**Why it is safe.**

- *One record per epoch.* A second handoff on the same branch is not empty, so
  the suffix rule refuses it. Two branches cannot both commit: that is the
  safety of the consensus, whose voting, locking and commit rules are unchanged.
- *P is final and stays the last EVM block.* A root processes the certificate in
  B before it executes B. So every voter has committed the certification of P
  before it votes. Neither B nor a later block of the old epoch certifies the
  EVM shard. The activation proof therefore covers P.
- *A vote does not show that the shard has the certificate of P.* The voter has
  queued it for delivery, and delivery is asynchronous. A shard node that misses
  it asks a root again, which answers with the shard's last certificate.
- *A busy EVM cannot keep the handoff out.* The EVM can be certified in every
  second round at most. Wherever check 2 admits its next request, it admits the
  handoff instead. This says nothing about how soon a leader has the rest of
  what it needs (see the limits below).
- *An abandoned B changes nothing.* It has no effect outside its own branch, so
  there is nothing to abort. The next leader orders the handoff in a new block
  with its own round, activation round and frozen commitment.

**Leader policy**, not a block rule: a leader proposes an ordinary block in the
round after a timeout, so that a handoff block that failed to gather votes does
not follow itself in every round.

**Limit: the base round time.** The ordinary block resets the pacemaker's count
of timeouts, so a handoff block never gets the longer deadline that follows many
timeouts in a row. A quorum must receive, check and vote for it within the base
deadline, 3 s. With 16 members the leader sends 109 kB to 15 others, 13 Mbit in
all. About 1.5 s remains for that after the pacing of the round and the time for
checks and votes, so a leader needs about 9 Mbit/s of upload. With 7 members it
is 55 kB to 6 others, about 2 Mbit/s. Slower leaders cost one timeout each; the
next faster leader orders the handoff. If no leader can deliver the block in
time, the rounds go on and the result expires.

**Limit: the proof of the result.** The companion proves the result at P. A
leader asks its execution client for that proof when it executes the block that
certifies P, about two rounds before the handoff can take the turn of the EVM's
next request, and never waits for it in a proposal. If the proof comes later
than that turn, the leader proposes an ordinary block. If that block certifies
the next EVM block, the proof no longer fits and the race starts again. So there
is no bound on the number of rounds a busy EVM and slow proofs can cost; the
result then expires. A quiet EVM ends the race, because P stays the same.

**Unchanged.** Operator handoffs on a chain without a registry. The exact
recovery, which keeps Prepare, Freeze and Commit because the committee in office
signs it after it sees the Prepare; its lapse, cooldown, expiry and Abort rules
stay with it.

**Cost.** The block is as large as one of the two companions was before: about
109 kB with 16 members and 55 kB with 7. The limit stays 1 MiB.

Every root stores the companion of each handoff block it executes, before it
votes. A commit deletes the ones of all rounds up to the committed one, because
such a block can no longer become final. So a leader that proposes a valid
handoff block in each of its rounds and withholds its certificate occupies space
only until the next commit. Without that rule the bound would be the life of a
result: 16384 rounds, that is 1024 turns or 1 GiB for one of 16 equal members,
and more for a member with a larger share of the turns.

**Versions.** The encodings are the same and the block rules are not. Binaries of
revision 4 and 5 refuse each other's protocol pin at startup.
