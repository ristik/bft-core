# Operator-triggered root handoff abort

This procedure requests the existing old-quorum Abort for one exact ordered
handoff attempt. Approval submission is not finality; the CLI returns success
only after it observes committed Abort status. The feature applies while
authenticated control is `prepared` or `endorsed`. It cannot cancel an idle,
unordered plan or reverse committed H.

On a chain with a validator registry the handoff of an election result is one
root block. Before that block nothing is ordered, and after it H is committed
or the block is abandoned, so there is nothing to abort. There the procedure
applies to the exact recovery only.

## Before submitting

- Retain the exact target from the handoff operation: network ID, old root
  epoch, predecessor BodyID, attempt, and successor BodyID. Do not infer any
  field from the current round or a stale operator request.
- Verify the root validators are on the profile-2 branch and recovered to an
  authenticated control state. If state is unavailable, recover first.
- Reach each validator's loopback RPC through the deployment's controlled
  operator tunnel. The abort routes are not public RPC endpoints.
- Upgrade all old validators before use so each node understands the bounded
  abort-approval peer message.
- Confirm the requested target is still pre-H. If H has committed, stop: the
  ordered branch and ordinary BFT locks decide the result.

## Submit and wait

Replace every `REPLACE_...` value. IDs are 32-byte hex values with `0x` prefix.
List the loopback RPC URL for each reachable old validator. The CLI submits an
approval request to each endpoint; the consensus protocol uses the configured
old trust base's quorum threshold, not the count of URLs.

```sh
build/ubft root handoff abort \
  --network REPLACE_NETWORK_ID \
  --old-epoch REPLACE_OLD_EPOCH \
  --predecessor-body-id REPLACE_PREDECESSOR_BODY_ID \
  --attempt REPLACE_ATTEMPT \
  --next-body-id REPLACE_NEXT_BODY_ID \
  --root-rpc REPLACE_ROOT1_LOOPBACK_URL,REPLACE_ROOT2_LOOPBACK_URL,REPLACE_ROOT3_LOOPBACK_URL \
  --timeout 2m
```

On completion, retain the printed Abort record ID, ordered round, and committed
root block ID/round with the command transcript and validator logs. A timeout
means pending/unknown; query the same exact target again after confirming
validator recovery. Requests are idempotent. A response that says `too late`
means H is already committed; do not retry that attempt or claim it was
cancelled.

## After committed Abort

The Abort is a root-certified transition. The EVM shard resumes ordinary
certification through the root control path; no local pause switch or
SealRegistry transaction is issued. Resubmit any shard requests dropped while
the freeze was active. To retry the handoff, use exactly `attempt+1`, the same
network and predecessor, and a freshly observed certified EVM parent and
pre-freeze summary. Collect new approvals for the new attempt. Refuse retry if
the attempt would overflow.

## Evidence status

Automated unit and consensus tests cover target validation, signature
aggregation, plan-cache loss, Abort priority, and existing automatic abort
behavior. The H6 live acceptance is pending separately: it must demonstrate a
committed Abort, a paid transaction on real ureth after Abort, an attempt+1
handoff, and refusal of a request that races behind H. Do not treat this
document or a local approval response as that live evidence.

## The EVM is frozen from Prepare

A `prepared` handoff already refuses every EVM certification (the freeze starts at Prepare, not at Freeze), and the root has bound the
frozen parent there. Prepare comes before the endorsements. If no Freeze follows within the Prepare window (the operator went away, validators
could not endorse, or a faulty leader ordered a Prepare nobody endorsed), the freeze lapses by itself, the EVM certifies again and the attempt
is dead (`ErrPrepareLapsed`). No operator abort is needed to unfreeze it.

The window has a number of rounds *L* and a certified time *W*. *L* is 24 rounds, or more where the network derives it from three EVM block
intervals (30 for blocks of 8 s and rounds of 800 ms). *W* is three EVM block intervals in seconds. For a Prepare in round *p* whose block has
the time *t*:

- **On a chain with a validator registry** the window ends in the first block whose round is above *p + L* and whose parent has at least the time
  *t + W*. The next attempt opens in the first block whose round is above *p + 2L* and whose parent has at least the time *t + 2W*. A fresh
  Prepare may follow in the block after that one, because it needs the new attempt in its parent.
- **On a chain without a registry** only the rounds count. A fresh Prepare may follow above *p + 2L*.

`propose` plans the next attempt itself (the lapse is logged as `phase=lapsed`). If you drive it by hand, read `evm-context` again for the
attempt number and re-run `propose` once that attempt is open.

## Endorsed expiry

Prepare reads the authenticated activation schedule of its root epoch. For
`freeze-commit-expiry-v1-n24`, Commit may be ordered through Freeze round
`F+24`, inclusive. A proposal extending that endorsed branch from `F+25`
onwards must carry the expiry Abort. The old root QC commits the Abort without
separate operator approvals. An in-time Commit can still finalize through an
empty old-epoch suffix after the cutoff. Pre-gate attempts use the signed
Abort procedure above throughout their lifetime.

A governed genesis always has this rule. `deploy/testnet/generate.py
--governed-genesis` puts `genesis_freeze_commit_expiry_release_digest` into the
genesis EVM shard configuration, and genesis commits the rule as a latched
epoch-1 schedule entry. Use the same authenticated genesis configuration on all
roots. The digest is the SHA-256 of the `--ubft` binary, the release that
carries the rule; `--vr-freeze-commit-release-digest DIGEST` records another
one. A root does not check the digest: it decides by the rules its binary
supports. A network generated without the rule keeps the signed Abort procedure
above, and `validate-generation.py --generation` refuses such a governed
generation.

The generator refuses to generate until `deploy/testnet/pins.json` pins a ureth
that knows `freeze-commit-expiry-v1-n24` (ristik/ureth#127, listed in
`vr_genesis.URETH_FREEZE_COMMIT_EXPIRY`). On the opted-in chain itself the
genesis entry stays in the roots' schedule only. Governance cannot record the
rule again there: the root fold refuses a schedule of an already latched rule
(`VerdictLatched`), and the Boundary applies the refusal. The ureth requirement
is for a chain that activates the rule through governance instead of at
genesis. Once that entry is in force in the registry's `activations[]`, a ureth
without the id answers `UpgradeRequired` on every EVM block. The gate is a
conservative packaging rule, so a later pin bump allowlists the exact
qualified release.

The genesis entry (change id 0) does not use a governance activation slot.
The registry holds no genesis entry and admits 64 governance schedules, and the
roots hold the same 64 after their genesis entry
(`vrschema.MaxGenesisActivations`). Every schedule the registry records is
therefore in the roots' schedule too. A full root schedule has 65 entries. An
authenticated checkpoint may carry all 65, and signing authorities and shard
nodes install it. Only an endpoint read of the registry keeps the registry's
64. When every one of those rules is due, a successor's readiness carries 65
support commitments, and the durable support table holds 65 rules
(`vrschema.SupportRules`).

Block-validity bounds stay frozen on every chain, before and after
activation. A `RuleSupport` control carries at most 64 commitments, so a
member's support of 65 rules is ordered as two controls
(`vradmit.RuleSupportBatches`). A Freeze's rule-support evidence carries at
most 1,024 references and 1,024 fresh commitments. The latched genesis rule
needs no K evidence, so a full schedule fits within that.

Query the existing loopback `POST /api/v1/handoff/abort/status` route with the
exact target. `commitExpiryRound` is the first round that requires Abort on an
endorsed parent. The committed outcome is `commit`, `signed_abort`, or
`expiry_abort`. `protectedBlocks` shows the ordinary blocks still owed after
an opted-in endorsed Abort. Both of those blocks may carry shard requests and
ordinary controls. The next Prepare may build on the certified second block.

For a stalled handoff, check the phase in the root logs. `commit-build`
means the leader could not construct H from the authenticated Freeze and
verified retained evidence. `handoff-trial` records local execution refusal.
`utb-apply` records certificate binding or persistence failure at finality.
`expiry-abort` signals a mandatory proposal failure and needs investigation.
An expiry trial refusal ends that leader's proposal; the next leader must
still extend the endorsed branch with the same Freeze-bound Abort.

The same phases are counted in `unicity_root_handoff_stall_total{phase}`
(`commit_build`, `expiry_abort`, `utb_apply`). A `commit-build` line is
logged at warning level once per attempt and reason, then at debug level;
it names `expiryRound` and `roundsLeft`. Before the cutoff an ordinary
block follows, so the chain keeps certifying the other shards. Watch
`unicity_root_handoff_commit_expiry_round` against `unicity_root_round`:
it is the first round that must carry the Abort for the committed head's
endorsed attempt, and 0 when there is none. The q3 status carries the same
committed-head fields under `Handoff` (`phase`, `orderedRound`,
`commitDeadlineRounds`, `commitExpiryRound`, `protectedBlocks`,
`outcome`). `ubft root handoff abort` prints the outcome of a committed
Abort, so an operator who submitted approvals for an attempt that expired
in the meantime sees `outcome expiry_abort`.

A rising `commit_build` count with an approaching expiry needs no action
for liveness: the old roots end the attempt themselves at the cutoff. Use
the time to find the missing input, because an attempt that expires has to
be planned again as `attempt+1` after the two protected blocks. A rising
`expiry_abort` count is a fault. Every leader that cannot propose the Abort
leaves its round to time out, and no ordinary block can replace it.

Only a VR chain carries an activation schedule. A P85-only chain (the
`--pos` generation) therefore never selects the rule, and every attempt on
it keeps the signed-Abort procedure above.
