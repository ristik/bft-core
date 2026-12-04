# Signed checkpoint in the trust-base history

Status: specification, codec, verifier and vectors. **No node uses it yet.** The wiring into voting, certificate checks, installation and replay is listed in section 9 and needs its own review and a regenerated genesis. Tracked in [#1483](https://github.com/ristik/bft-core/issues/1483).

Every epoch handoff already makes the outgoing root committee sign the next entry of the trust-base history (UTB). The entry has a 32-byte field, `StateHash`, that today holds a hash of what was planned before the handoff started. Under the profile described here it holds the hash of a *checkpoint descriptor*: which state the handoff froze, down to one EVM block and its state root. A new validator that trusts a recent entry can then check a downloaded state against it and skip the blocks before it.

Related: [D3](d3-weighted-consensus-trust-base.md) (successor body), [D4](d4-epoch-handoff-state-machine.md) and [ADR 0006](../adr/0006-epoch-handoff-state-machine.md) (handoff), [ADR 0013](../adr/0013-strict-root-uc-time.md) (certified time). Code: [`core/trustbase/checkpoint`](../../core/trustbase/checkpoint). Vectors: [`testvectors/utb-checkpoint`](../../testvectors/utb-checkpoint).

Terms: **H** is the ordered commit record of the handoff. **N** is the EVM block the handoff froze. **IR** is the input record of the EVM shard that certified N. **A\*** is the first root round of the next epoch. The **empty suffix** is the run of root blocks after H that the outgoing epoch still makes and that change nothing.

## 1. The descriptor

`StateHash = SHA-256(descriptor)`, where the descriptor is this definite-length CBOR array of 17 elements:

```text
["UNICITY_UTB_CHECKPOINT", 1, networkID, previousEntryID, oldEpoch, nextEpoch,
 H.orderedRound, H.activationRound, H.recordID, handoffRoot,
 evmPartitionID, shardIDBytes, shardConfHash,
 IR.roundNumber, IR.blockHash, IR.hash, IR.timestamp]
```

| # | Field | Type | Range | Source |
| --- | --- | --- | --- | --- |
| 0 | domain | text | exactly `UNICITY_UTB_CHECKPOINT` | constant |
| 1 | version | uint | 1 | constant |
| 2 | networkID | uint | 1 to 65535 | H |
| 3 | previousEntryID | 32 bytes | not all zero | EntryID of the outgoing epoch's finalized entry |
| 4 | oldEpoch | uint | at least 1 | H |
| 5 | nextEpoch | uint | oldEpoch + 1 | H |
| 6 | H.orderedRound | uint | at least 1 | H |
| 7 | H.activationRound | uint | at least orderedRound + 3 | H |
| 8 | H.recordID | 32 bytes | | SHA-256 of H's bytes |
| 9 | handoffRoot | 32 bytes | | Unicity tree root of the executed state at H |
| 10 | evmPartitionID | uint | 1 to 0xfffffffd | the frozen shard in that state |
| 11 | shardIDBytes | 1 to 33 bytes, so at most 263 bits | last byte not zero | `ShardID.Bytes()`: the bits, then a one bit, then zeros to the byte |
| 12 | shardConfHash | 32 bytes | | the hash stored in the frozen shard's state, see section 2 |
| 13 | IR.roundNumber | uint | at least 1 | IR; a shard round, not the number of N |
| 14 | IR.blockHash | 32 bytes | | IR; the hash of N's header |
| 15 | IR.hash | 32 bytes | | IR; the state root of N |
| 16 | IR.timestamp | uint | at least 1 | IR; Unix seconds, see section 7 |

**Encoding.** RFC 8949 core deterministic encoding: definite lengths, every integer and length in its shortest form, no tags, nothing after the array. Integers are unsigned and up to 64 bits, so a JavaScript reader needs `BigInt`. The longest valid descriptor is 326 bytes. A decoder checks the size first and refuses a longer input unread, with the reason `encoding`.

**A decoder accepts exactly these bytes.** It refuses another number of elements, another major type, another domain, an unknown version, a wrong length and a value outside its range. An unknown version is never read as version 1. Partitions 0xfffffffe and 0xffffffff are the root's own leaves and never a shard. The sums in the table are of integers without a width: `oldEpoch` 2^64-1 has no next epoch, and a round that would pass 2^64-1 is out of range.

**Reasons.** Only the refusal is normative. The vectors name a reason so that a test notices a refusal for the wrong cause, and each vector breaks one rule. Where an input breaks several, the size comes first, then the domain, the version and the number of fields, and after these any of the remaining reasons is right.

**Entry and EntryID are unchanged.** The outgoing committee signs the tag 39000 entry with its signatures encoded as null, and EntryID is SHA-256 of those bytes. The bft-go-base codec, bounds and signature rules stay as they are.

## 2. When each field is fixed, and why every honest signer has the same

A root endorses the entry in its vote for block *c*+1, when that vote commits a block *c* whose executed state holds H. The vote signs nothing the voter did not execute or restore under an authenticated root.

| Fields | Fixed when | Same for every honest signer because |
| --- | --- | --- |
| networkID, epochs, orderedRound, activationRound, recordID | H is ordered | H's bytes are in the control state of *c*, which the tree root commits |
| previousEntryID | the outgoing epoch was installed | the entry store holds one EntryID per epoch; the signatures it was collected with are not part of the ID |
| handoffRoot | H is executed | it is the root the voter compares its own execution with |
| evmPartitionID, shardIDBytes, shardConfHash, IR.* | Prepare binds N, and the shard is frozen from that block on | they are in the tree leaf under handoffRoot |

- **Empty suffix.** *c* can be H's block or any later suffix block. Suffix blocks copy the control state, every shard's state and the tree root unchanged, and the descriptor uses H's round, not *c*. So every choice of *c* gives the same descriptor.
- **Signer subsets.** No signature, signer set, certificate or sealed round is in the descriptor or in the EntryID.
- **Aborted or lapsed Prepare.** There is no H, so there is no successor entry and no descriptor.
- **Retry.** Another attempt has another attempt number and so another record ID. Its Prepare binds the block that is certified then.
- **Handoff ordered again on another branch.** This gives another orderedRound and another descriptor. Only one of the two can commit. Section 6 says what that means for an entry's signatures.

**Availability on each path.** This was checked in the code, not in a run. No field needs an EVM client, a block body, an archive or another signing round.

| Path | Where the fields come from |
| --- | --- |
| Leader and follower | the executed block of the committed round (`BlockStore.HandoffCommittedAt` already finds it and compares its root) |
| Recovered root | recovery delivers the control state and every shard's IR, technical record and configuration hash, and checks them against the committed root |
| Replay and certificate check | the same executed blocks, through the same source as the vote |
| In-process epoch switch, installers | the verified handoff snapshot and the commit proof. The outgoing epoch signs nothing after the switch |

**`shardConfHash` is the value stored in the shard's state** (`ShardInfo.ShardConfHash`), the same value as in its tree leaf. It is never computed again from a configuration. Which shard is the frozen one is decided with the shard configurations of **H's round**, also when the vote commits a later suffix block. A configuration that is scheduled to start within the suffix changes neither.

It is not always the configuration under which N was certified: when an EVM assignment is not acknowledged yet, the state already has the new configuration and N's certificate still has the old one. An importer must not compare this hash with N's own certificate.

Two things besides the state are needed, and a signer needs both already today: the retained successor body and the finalized entry of the outgoing epoch. A root without them does not endorse.

**N is certified and final before H.** A root admits H only if its own *committed* state already holds N as the EVM shard's last block. From Prepare until the next epoch the root refuses every certification of that shard, so IR cannot change in between. This does not depend on whether H itself commits.

**Several shards.** handoffRoot commits every shard's IR, technical record and configuration, so the aggregator shards are covered without fields of their own. The handoff itself requires exactly one live shard of the EVM partition type, and Prepare fails otherwise. A network with two EVM partitions therefore needs another handoff design first, and then a new descriptor version.

**An epoch without a new EVM block is possible.** An assignment that was not acknowledged can be replaced on the same frozen block. Consecutive entries may then name the same N, IR and timestamp. A verifier must not require any of them to increase.

**A quiet shard round has no block hash.** Prepare is refused in that state, so a descriptor always has a 32-byte block hash.

## 3. What is left out, and why

| Left out | Reason |
| --- | --- |
| Sealed round, seal timestamp, QC bytes, signatures | honest roots can hold different valid ones for the same H; including them would give one handoff several identities |
| The successor's EntryID | it depends on this hash |
| Number of N | it is in the header, which is the preimage of `IR.blockHash` |
| Other fields of IR, technical records, configurations, leader state, record log | committed through handoffRoot |
| Hashes of snapshot files, chunk lists, manifests | they describe one publisher's export, not the state. Publishing a snapshot never touches voting |

The network, epoch, activation and predecessor fields repeat what the entry says. That is deliberate: the descriptor can be read on its own, and a verifier compares them.

## 4. How a chain gets this profile

The field is 32 opaque bytes under either meaning, so a reader can never tell from an entry which one applies. The profile is therefore part of the **validators' configuration**. The trust-base history doesn't name it and doesn't grow.

**The genesis entry is the one of today, byte for byte.** Its `StateHash` is absent. A successor entry has 32 bytes there today and 32 bytes here. The `sizes` vectors state the length of every entry with and without the checkpoint, and the difference is 0. A client that follows entries needs no change.

### 4.1 Where the profile is named

1. **The protocol tuple names it.** Every version 3 successor body already carries the tuple, and no epoch changes it. The profile gets its own tuple revision, 4. It means everything that revision 3 means, and that `StateHash` of every successor entry is the hash of a version 1 descriptor. Another descriptor version needs another revision.

   ```text
   tuple    = [revision, network, rootGenesisID, 2, 3, "D3", "root-reputation-v1", "mirrored-root-v1", "unit-v1"]
   configID = SHA-256(CBOR(["UNICITY_Q3_PROTOCOL_CONFIG", tuple]))
   ```

   `rootGenesisID` is SHA-256 of the encoded genesis trust base (the version 1 record, with its signatures). The root genesis identity is an input of the tuple and does not change: naming the profile in the genesis trust base would put a field into a file that clients load too.
2. **`configID` is the pin.** The deployment tooling computes it today: `ubft trust-base utb-manifest` writes `protocolConfigId` and `protocolRevision` into `utb-manifest.json`, and `--check` recomputes them. No new identity is needed.
3. **A validator gets it where it gets the pin of the genesis entry.** Every root and shard validator of the trust-base profile has `--utb-genesis-id`, and gets `--protocol-config-id` next to it. In the validator image both are in `release-lock.json`, next to the digest of the release that covers the genesis files. The trust in the image, or in whatever channel the operator used, is the trust in the profile.

One value commits to the whole deployment. `configID` contains the revision, the network and `rootGenesisID`. `rootGenesisID` is the hash of the genesis trust base. The genesis trust base gives exactly one genesis entry, and so its EntryID: network, epoch, start round, members sorted by node ID, weights and threshold are copied, and `previousEntryID` is zero.

### 4.2 What a validator checks at start

It has the two pins and gets the genesis trust base and the genesis entry from anywhere. `checkpoint.ProfileOf` is this check:

1. The genesis entry is the one that the trust base gives, its hash is the pinned EntryID, and its `StateHash` is absent.
2. The pinned `configID` is that of revision 3 or of revision 4, for this trust base's network and hash. The match gives the profile. There is no separate switch that could disagree with the pin.

**A start from a recent pin is the same.** Such a validator has no history, but it has the genesis files and the two pins, as it must have the genesis entry and its EntryID today. The recent pin (epoch and EntryID) authenticates one entry and says nothing about the meaning of its `StateHash`. When the validator imports the checkpoint, it also has the body of that epoch, whose identity H names. **The tuple in that body must be exactly the pinned one.** The outgoing committee endorsed that body, so a wrong configuration is found here and not at the next epoch change. An entry of epoch 1 has no body, and then the pin alone decides.

| Case | Refused |
| --- | --- |
| **Missing**: no `configID`, on a chain with signed entries | at start. Absence doesn't mean the old profile. A node of an existing chain is given the `configID` of its revision 3 when it gets a binary with this profile |
| **Unauthenticated**: a peer, an archive or a seed offers the profile, a tuple or a `configID` | never read as configuration. A tuple in a received body is compared with the pin |
| **Mixed**: pins and files of different deployments | at start, because no revision gives the pinned `configID` |
| **Unknown** revision, or the one without signed entries | at start |
| **Changed or downgraded**: another `configID` than at the first start | at start. The node records it in the entry store, next to the genesis EntryID |
| **Another tuple in a plan or a Freeze**, also in the genesis epoch | by every honest validator before it endorses the plan, and by every root when it executes the block. Section 4.3 |
| An entry with an intent summary under this profile, or with a descriptor under the old one | by `checkpoint.Open`. Nothing falls back |

**One genesis trust base, one profile.** Two deployments that differ only in the tuple would have the same genesis entry and the same EntryID, and a client couldn't tell them apart. So a genesis trust base must never be used for a second deployment, and each generation has new root keys. No node can check this.

### 4.3 What the roots check at an epoch change

- **The exact tuple is required before H.** A validator checks it before it endorses a plan, and every root checks it when it admits the Freeze: the revision, the network, the root genesis identity and all other members. "Is a UTB revision" is not enough, because revisions 3 and 4 both are.
- **A version 2 body is refused at the Freeze, from the first handoff on, with no exception for the genesis epoch.** It has no tuple. An old binary could read it and endorse an entry with the old meaning while new ones endorse the descriptor.

The successor body keeps its `StateSummary`, the hash of the plan. It is an input of H's frozen identity and of the handoff evidence. Only the entry stops copying it.

## 5. What a verifier checks

`checkpoint.Verify` does the following, from the entry down to N. The caller supplies what it has authenticated itself: the profile, the signing configuration of the outgoing epoch, and the two entries, one of which is its pin or is in its verified history.

1. The entry is a valid successor of its predecessor: network, epoch, start round, EntryID link, and a strict quorum of the predecessor's members.
2. The descriptor decodes, hashes to the entry's `StateHash`, and has the entry's network, epoch, start round and predecessor.
3. **H is committed**: the outgoing committee's commit certificate verifies under the outgoing epoch's signing rule, seals a round not before H, and endorses exactly this entry.
4. The committed record and root are the descriptor's: record ID, rounds, and the control leaf under handoffRoot. The control state froze `IR.blockHash`.
5. The shard configuration hashes to shardConfHash, and is of this network and shard and of the EVM partition type.
6. IR has the descriptor's four values and, with the technical record hash and the configuration hash, leads through both tree paths to handoffRoot.
7. The header's Keccak-256 hash is `IR.blockHash` and its state root is `IR.hash`. The header then gives the number N.

Two valid proofs of one handoff give the same descriptor and EntryID and may differ in the sealed round and the signers.

**Not proved by this, and needed before a node acts on it:**

- The endorsement of the entry as a proof of its own, see section 6.
- The state data. The importer recomputes the state root from the accounts, storage and code.
- The whole root state. A root that starts here rebuilds the tree from every shard, the control state and the leader state, as `handoffdelivery.VerifySnapshot` does, and verifies the last certificate of each shard.
- The successor body. The entry's members are authenticated by the quorum. A root installer also has the body and checks that it gives those members.
- Root record log, pending work and signing history (steps 6 and 7 of #1483).
- Which history is the right one. Only the independently obtained pin decides that.

## 6. Finality: an entry's signatures are not a commit proof

**The endorsement signs the entry and no voting round.** A certificate's endorsements all come from one round, but the entry alone does not show that. Signatures made in different rounds add up to a quorum of the entry even when no round had one.

`TestEndorsementsOfDifferentRoundsAreNotACommit` shows it with the real voting and timeout rules of four roots. One is faulty and messages are delayed. The handoff is ordered in round 10 and abandoned, ordered again in round 12 and committed. Both successor entries then verify against their predecessor, although consensus committed one handoff only and no honest root broke a rule. The test covers signing and certificates. It does not run the network layer, where votes go to the next leader only, so it does not say how easily a faulty root could collect the signatures.

This is so today as well, whenever the abandoned and the committed handoff give different entries, for instance for another attempt. The checkpoint makes it more likely to matter: the same handoff ordered again often has the same activation round, and so the same entry today, but it always has another descriptor.

**Rule of this profile:** nothing may treat an entry as a final checkpoint on its signatures alone. `checkpoint.Verify` always requires the commit proof.

**How endorsements get a meaning of their own is defined by [#1493](https://github.com/ristik/bft-core/issues/1493), not here. Status: owner decision pending.** The design proposed there keeps the format of today and changes when a root signs:

- A root signs the successor entry only in a vote whose justification already proves that H is committed, so one voting round later than today.
- A quorum of entry signatures then proves that the handoff was final, also to a client that checks nothing else. The entry, its signatures and the size of the history stay.
- **The evidence for a checkpoint is then the commit proof plus the raw signatures of the entry.** The certificate that first commits H carries no endorsement. Step 3 of section 5 no longer asks for one, and step 1 already checks the signatures of the entry.
- The rule needs its own authenticated version gate, with refusal of a downgrade. Neither the profile nor tuple revision 4 of section 4 stands for it.

Until that is decided, the evidence in section 10 and the verifier have the form of today, where the certificate carries the endorsement. The 17 fields, their bytes, the hash and the EntryID don't depend on it. The certificates in the vectors do.

## 7. Time and the age of a pin

`IR.timestamp` is the certified time of the certificate that N's round was built on. It is *not* the time N was certified, the time of H, or N's header time. It is at most a certificate interval behind when the chain runs normally, and can be far behind after a stall. N's header time is a separate clock that can run ahead of certified time and must not be used here.

A node may compute `age = own clock - IR.timestamp` of the entry it was **pinned** to:

- With an honest outgoing quorum, certified time is at most 30 seconds ahead of the voters' clocks ([ADR 0013](../adr/0013-strict-root-uc-time.md)) and can lag. The computed age is therefore right or too high, apart from that tolerance and the node's own clock error. A warning comes too early rather than too late.
- The age belongs to the pin. Verifying later entries from the pin does not make the pin younger, and neither does a later seal, a file date or the download time.
- A timestamp ahead of the node's clock by more than the tolerance means a wrong clock or a wrong pin. Say so; do not treat it as age zero.
- **It gives no protection against a forged history.** Members whose stake is unlocked can sign another history with any time in it. The time only helps an operator notice that an honest pin is old.

Policy (owner, 2026-12-04): the limit is the operator's decision. Without one, an old pin gives a clear warning and the node starts. With one, the node stops when the pin is older. The guidance explains the risk of a pin older than the stake lock-up. A conflicting fingerprint or an invalid signature always stops the start.

## 8. Vectors

[`testvectors/utb-checkpoint/vectors.json`](../../testvectors/utb-checkpoint/vectors.json) is one file for every language. It has valid descriptors and their hashes, entries with EntryIDs and two signature sets each, the refusals with a reason, both meanings of the field under both profiles, complete evidence of both signing schemes, and evidence that must be refused. `check.py` next to it is a second implementation that shares no code with the Go package and uses only what this document states or refers to. The [README](../../testvectors/utb-checkpoint/README.md) says how to use them.

## 9. Wiring plan

Nothing here is done. Order matters: each step is inert until a deployment pins the tuple of step 1.

| Step | Change | Where |
| --- | --- | --- |
| 0 | The endorsement rule of #1493, with its own version gate | separate design and owner decision |
| 0 | The exact handoff rules of [#1495](https://github.com/ristik/bft-core/issues/1495): activation round, tuple and body version. They are needed before step 2, because the descriptor repeats the activation round | separate design and owner decision |
| 1 | Profile: `utb-manifest` writes the `configID` of the requested revision, `--protocol-config-id` on root and shard validators, the check of section 4.2 at start, the recorded value in the entry store, the value in the release and its lock. Tuple revision 4, which is also a UTB revision, compared exactly in the plan check **and** at the Freeze. V2 bodies refused at the Freeze | `cli/ubft/cmd/utb_manifest.go`, `root_utb.go`, `root_q3.go`, `shard_node_run.go`, `vr_genesis_utb.go`; `core/trustbase/store`; `deploy/testnet/vr_release.py`, `validator-container`; `core/epoch/format/config.go` (`Validate`, `UTB`), `history.go` (`WithV3`); `core/epoch/runtime/freezerules.go`; the plan check `checkPlanBody`; the Freeze admission of `core/rootchain/consensus/storage`; `core/trustbase/profile` |
| 2 | **Refuse an undescribable handoff before H**, see below | `core/rootchain/consensus/storage/block_executor.go`, `block_store.go` |
| 3 | Return the state with the record: control state, root, frozen shard, IR and configuration hash | `storage/utb_binding.go` (`HandoffCommittedAt`) |
| 4 | Vote, certificate check, recovery, staged recovery: one derivation through `UTBSuccessor.Entry` | `consensus/utb_source.go`, `consensus_manager.go` |
| 5 | Installers pass the descriptor built from the verified snapshot and proof | `consensus/bootstrap.go`, `bootstrap_q3.go` (`retainInstalledUTB`) |
| 6 | Q3 history: `History.UTBUnsigned` derives entries from projections and has no shard state. Give it the verified descriptors or remove it; only tests and a fixture call it | `core/epoch/format/utb.go`, `internal/testutils/q3fixture`, `handoffbundle` |
| 7 | Keep and serve the descriptor and its evidence next to the entry | entry store, archive export, snapshot work of #1483 |

**Step 2 is a liveness condition.** Today Prepare checks that the block hash has 32 bytes. The length of `IR.hash` is not checked when a certification request is accepted or at Prepare, only at some kinds of Freeze (a registry-mode Freeze v5 and one with a primary proof). If H were ordered over a state that has no descriptor, no root could endorse it, and after H only empty blocks are allowed. The chain would stop. The checks are part of block validity:

- **At Prepare**, on the state after the block's certifications, where the block is bound: fields 10 to 16 of the frozen shard fit their types and ranges.
- **At the commit record**, on the executed state with that record: the whole descriptor can be built. `previousEntryID` is replaced by the fixed placeholder of 32 bytes 0x01.
- **Only the executed state, the record and the shard configurations of that round may be used.** The entry store may not. A recovered root can lack the finalized entry for a while. If that made a block invalid for it, validity would depend on what a root has stored. A missing entry keeps a root from endorsing, and nothing else.

The check at the commit record can fail only if the state changed after Prepare, which the freeze excludes. It is there so that an error in that reasoning refuses a block instead of stopping the chain.

**Keep the runtime projection as it is.** `History` and `installEpoch` copy the body's summary into the V1 trust base they use at run time, and `trustbase/verified_v2.go` compares it. It is not exported as an entry. Changing it is not needed, and every comparison would have to change with it. `utb.FromBodyV2`, `FromWeightSet` and `FromProjection` must then take the state hash as an argument for a successor, so that no caller can copy the summary into an entry by accident.

**Tests for the wiring**

- The same entry from the vote, the certificate check, recovery, staged recovery, replay, both installers and the in-process switch.
- Certificates sealed at H and at later suffix rounds, and with different signers, give one EntryID.
- Abort, lapse, retry, supersession on the same frozen block, a changed shard configuration, aggregator shards with their own certificates.
- A state without a descriptor is refused at Prepare and at H, on every root alike, also on one that has no finalized entry yet. That root then does not endorse, and endorses after it has the entry.
- A shard configuration scheduled to start in the empty suffix: a vote that commits H and one that commits a later suffix block give the same descriptor.
- A handoff with an unacknowledged assignment: `shardConfHash` is the stored value, not the one in N's certificate.
- A plan and a Freeze with tuple revision 2 or 3, with another genesis, and with a V2 body are refused, also in the genesis epoch.
- The existing chain profile gives byte-identical entries before and after.
- A regenerated testnet through several handoffs, with each entry opened and verified by `check.py`'s rules.

**Old and mixed binaries.** An existing chain keeps its tuple and its entries. On a chain with this profile, a binary without it doesn't know `--protocol-config-id` and doesn't start with that flag. Started without the flag, it runs, because the genesis files are those of any chain. It cannot decode a version 3 body with an unknown tuple revision, so it does not endorse the handoff and does not follow the chain past it. This holds only because version 2 bodies are refused (section 4); an old binary can read those. If it still voted, its entry would be another one, and votes for different entries are never counted together. So a mixed committee stops at its first handoff when the new binaries have no quorum, and it never finalizes two meanings. All roots of a new generation must run the new binary from the start; the deployment preflight should compare versions.

**Other components**

| Component | Effect |
| --- | --- |
| bft-go-base | none: same entry codec, bounds and signatures |
| JS and Java SDKs | the field stays opaque for following entries, and the size doesn't change. New pins and fixtures for a new generation, as for every generation. A checkpoint-aware SDK adds the descriptor codec and these vectors |
| Rust SDK | the fork that the bridge plug-ins pin (`de79e6c1e393`) decodes these entries and verifies successors strictly. `StateHash` is 32 opaque bytes to it, so it needs no change. Read in its source, not run |
| Aggregator | keeps entries without reading the field, and needs no profile. New genesis entry and pin |
| Bridge verifier and ureth | they get epoch authority from the registry, which does not contain this field. Fixtures with a pinned genesis identity are regenerated. An end-to-end run over an epoch change is needed |
| Operations | a new genesis and new pins; no in-place upgrade |

## 10. The evidence, byte by byte

This section and the documents it names are enough to verify the evidence vectors without bft-core's code. The order of the checks is the one of section 5.

### 10.1 Conventions

- `CBOR(x)` is the encoding of section 1. Maps have their keys in the bytewise order of the encoded keys, without duplicates. `null` is `f6`, and an empty list is `80`, never `null`. `#n[...]` is an array under tag n.
- `H(a, b, ...)` is SHA-256 over `CBOR(a) || CBOR(b) || ...`. Every value is encoded on its own before hashing, so a 32-byte hash adds 34 bytes. `SHA-256(x)` is over the plain bytes.
- A decoded value is always encoded again before it is hashed or its signature is checked. A verifier refuses input that is not in the deterministic encoding.
- **Signatures** are ECDSA on secp256k1 over SHA-256 of the message, 65 bytes `R (32) || S (32) || V (1)`, big-endian. `1 <= R, S < n`, `S <= n/2`, and V is 0 to 3. Recovering the key with V must give the signer's key: bit 0 of V is the parity of the point's y, bit 1 says that its x is `R + n`.
- **A quorum** is a map from node ID to signature. Every signature must be valid and every signer a member; one bad signature refuses the whole map. The weights of the signers must add up to the threshold.

### 10.2 Entries

```text
entry = #39000[2, network, epoch, startRound, [[nodeID, key, weight], ...], threshold,
               stateHash|null, changeRecordHash|null, previousEntryID, signatures|null]
unsigned = the same with signatures = null        EntryID = SHA-256(unsigned)
```

- Network 1 to 65535, epoch at least 1. One to 256 members, strictly ascending by the bytes of the node ID, which is UTF-8 text of 1 to 128 bytes. Keys are 33-byte compressed points and differ. Weights are 1 to 2^40. `threshold = floor(2 * total / 3) + 1`. A hash is absent (`null`) or 32 bytes.
- A genesis entry has 32 zero bytes as `previousEntryID` and no signatures. Every other entry has a quorum of its predecessor's members over `unsigned`.
- A successor has its predecessor's network, the next epoch, a later start round, and the predecessor's EntryID.

### 10.3 The old meaning of `StateHash`

`SHA-256(CBOR(["UNICITY_HANDOFF_PREFREEZE_STATE", 1, network, predecessorBodyID, attempt, 0, zero32, zero32]))`, as in [D3](d3-weighted-consensus-trust-base.md), "Canonical body". `zero32` is 32 zero bytes.

### 10.4 The commit record H

```text
record = CBOR(["UNICITY_ORDERED_HANDOFF_RECORD", 1, network, oldEpoch, predecessorBodyID, attempt, "commit", orderedRound,
               [frozenID, nextBodyID, activationRound, successorTRHash]])
recordID = SHA-256(record)
```

The four hashes are 32 bytes, `frozenID`, `nextBodyID` and `successorTRHash` not all zero. The activation round is at least 3 above the ordered round. Network, epoch, rounds and record ID are the descriptor's.

### 10.5 The control state

```text
control = CBOR(["UNICITY_ROOT_HANDOFF_STATE", 1, network, oldEpoch, predecessorBodyID, attempt, "committed", orderedRound,
                record, previousControlDigest, frozenParent, ...])
```

- Element 8 is the record of 10.4 as a byte string, element 9 is 32 bytes. Network, epoch, predecessor, attempt and ordered round are the record's.
- Element 10, `frozenParent`, is the block hash N that Prepare bound. It must be `IR.blockHash`.
- The optional elements after it are defined in [D4](d4-epoch-handoff-state-machine.md), section 1. A verifier of the checkpoint hashes them and does not interpret them.

### 10.6 The tree under handoffRoot

Each partition is a leaf. The control state is the leaf with the key 0xffffffff, and its value is `SHA-256(control)`. The leaf of a shard partition has the shard tree's root as its value. Keys are 4 bytes, big-endian.

```text
path = #39004[1, partition, [[key, hash], ...]]          steps from the leaf to the root; key is an unsigned integer
h = H(0x01, partitionKey, H(value))                      0x01 and 0x00 are byte strings of one byte
for each step: h = H(0x00, stepKey, stepHash, h)         if partitionKey > stepKey
               h = H(0x00, stepKey, h, stepHash)         otherwise
h must be handoffRoot
```

No step of the control path has the key 0xffffffff.

### 10.7 The frozen shard's leaf

```text
shardPath = #39003[1, shardIDBytes, [siblingHash, ...]]  as many siblings as the shard ID has bits, from the leaf to the root
h = H(inputRecord, trHash, shardConfHash)                trHash is the 32-byte hash of the shard's technical record
for each bit of the shard ID, the last one first: h = H(h, sibling) for a 0, H(sibling, h) for a 1
h is the value of the partition's leaf in 10.6
```

The shard ID of an unsharded partition has no bits (`80`), and `h` is the leaf itself.

```text
inputRecord = #39002[1, roundNumber, epoch, previousHash, hash, summaryValue, timestamp, blockHash, sumOfEarnedFees, etHash]
shardConf   = #39008[1, network, partition, shardIDBytes, partitionTypeID, ...]          shardConfHash = SHA-256(CBOR(shardConf))
```

- Of the input record, the round number, hash, timestamp and block hash are the descriptor's. `hash` differs from `previousHash`, and `summaryValue` is not null.
- Of the configuration, the network, partition and shard are the descriptor's and the type is 8, the EVM. The rest is hashed and not interpreted.

### 10.8 The block header

`header` is the RLP encoding of the block header, a list of strings. Its Keccak-256 hash is `IR.blockHash`. Counted from 0, item 3 is the state root and must be `IR.hash`, item 8 is the number and item 11 the time. Both are at most 8 bytes without a leading zero.

### 10.9 The commit certificate

A certificate is of the vote round `c+1`, whose votes commit the block of round `c`.

```text
certificate = [3, inner, endorsement]                    the envelope of docs/pos/utb-vote-endorsement.md
endorsement = [unsigned entry as a byte string, {nodeID: signature}]

inner of scheme 1 = [vote, seal, {nodeID: signature}]
vote  = #39007[1, round, epoch, timestamp, parentRound, rootHash]
seal  = #39005[1, network, sealedRound, epoch, timestamp, previousHash, rootHash, null]

inner of scheme 2 = [2, [[epoch, round, parentRound, rootHash, timestamp], seal, {nodeID: voteSignature}, {nodeID: sealSignature}]]
```

The last element of the seal is where other messages carry signatures. It is null in what is signed.

**Both schemes:**

- `sealedRound = parentRound = c`, `round = c + 1`, and `c` is at least H's ordered round and below 2^64-1.
- Both epochs are the outgoing one, the seal's network is the descriptor's, both root hashes are handoffRoot.
- The seal's timestamp is at least 1681971084.
- The endorsement is there, its bytes are exactly the `unsigned` form of the entry being verified, and its signatures are a quorum of the outgoing epoch's members over those bytes. **The signers are the same as those of the vote.** How this part proves the endorsement changes with #1493.

**Scheme 1**, for the outgoing epoch 1 (the genesis epoch):

- `previousHash = SHA-256(CBOR(vote))`. The vote's timestamp is not before the seal's.
- The signatures are a quorum over `CBOR(seal)`.

**Scheme 2**, for an outgoing epoch that was installed with a version 3 body. `G` is the root genesis identity, 32 bytes, and `D` is the text `root-vote/` followed by `G` in lower-case hex:

```text
voteInfo = CBOR([network, D, epoch, round, parentRound, rootHash, timestamp])          previousHash = SHA-256(voteInfo)
statement = CBOR(["UNICITY_POS_VOTE", network, D, previousHash, rootHash, sealedRound])
```

- The vote signatures are a quorum over `statement`, the seal signatures a quorum over `CBOR(seal)`, and both have the same signers.
- An older form of the vote has no timestamp: four elements in the certificate, six in `voteInfo`. It is valid too. A timestamp of zero in the five-element form is not.

**The scheme comes from the verifier's authenticated configuration of the outgoing epoch, never from the certificate.** A certificate in the other form is refused. `G` is SHA-256 of the encoded genesis trust base (version 1 record, with its signatures), and a deployment publishes it next to the genesis entry's pin.

### 10.10 The commit proof

bft-core stores and sends the parts of 10.4, 10.5, 10.6 and 10.9 in one value:

```text
commitProof = [2, recordMap, controlMap, controlPath, certificate, null]
```

Both maps have text keys.

| Map | Keys |
| --- | --- |
| recordMap | `Network`, `Epoch`, `Attempt`, `OrderedRound`, `ActivationRound`, `PredecessorBodyID`, `FrozenID`, `NextBodyID`, `SuccessorTRHash`, `Kind` |
| controlMap | `Network`, `Epoch`, `Attempt`, `OrderedRound`, `PredecessorBodyID`, `Phase`, `RecordBytes`, `PreviousDigest`, `FrozenParent`, and only when not empty or zero: `Pos`, `UnackedParent`, `VR`, `PrimaryResult`, `CandidateDigest`, `CommitDeadlineRounds`, `CommitExpiryRound`, `ProtectedBlocks` |

`record` and `control` are built from the maps in the order of 10.4 and 10.5. The elements after element 9 of the control state are, in this order, `FrozenParent`, `Pos`, `UnackedParent`, `VR`, `PrimaryResult` and `CandidateDigest`, up to the last one that is not empty. An empty one before it is an empty byte string. If one of the three last integers is not zero, all six are there, followed by `[1, CommitDeadlineRounds, CommitExpiryRound, ProtectedBlocks]`.

The last element of the proof can hold a second certificate, which the checkpoint does not need. A publisher of checkpoint evidence sets it to null.
