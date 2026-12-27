# Signed checkpoint in the trust-base history

This specification and its offline verifier implement PR 1 of the
[approved revision 4 design](https://github.com/ristik/bft-core/pull/1544).
The selector defined here is reserved for the combined checkpoint and standing-consent profile.
Node validation, activation and release tooling continue to use their existing profiles.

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
| 10 | evmPartitionID | uint | 1 to 0xfffffffc | the frozen shard in that state |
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

## 2. Derivation from finalized state

Use H's actual ordered and activation rounds and the executed Unicity tree
root at H. Decode the floor of three rounds as a format check. Consensus
applies Part B's exact activation rule. Select the sole EVM shard under
H's round configurations. Take its stored configuration hash and resulting
input record from the leaf at H. The configuration that authorized N can
differ when an assignment is still unacknowledged. Verify N's own
certification under its historical authority for any snapshot start.

The outgoing committee finalizes H and then endorses the successor entry.
A seal of a later suffix can prove the same H if it authenticates the same
state. Use H's rounds and authenticated H state for the descriptor in either
case. Exact-K recovery can freeze the same N again. The EVM height and
reference timestamp can stay equal while EntryIDs advance. Abort, lapse and
uncommitted attempts create no entry or checkpoint.

## 3. Values outside the commitment

Leave out the successor EntryID, certificates, signature subsets, the suffix
round and seal time, and snapshot manifests and chunks. These can differ while
the finalized H entries are identical. Keep the pre-Freeze `StateSummary` in
the planned body. Only the successor UTB entry's state commitment changes.

## 4. Deployment pin

For the proposed profile, use the existing nine-field tuple and its
configuration-ID hash.

```text
tuple = [5, network, rootGenesisID, 2, 4, "D3-checkpoint-consent-v2",
         "root-reputation-v3", "mirrored-root-v1", "unit-v1"]
configID = SHA-256(CBOR(["UNICITY_Q3_PROTOCOL_CONFIG", tuple]))
```

`rootGenesisID` is SHA-256 of the canonical signed version 1 root genesis
trust base. The selector fits the existing 32-byte text bound and keeps D3
weight arithmetic. It is valid only on revision 5 with vote codec 4. Use new
genesis keys and artifacts for the regenerated chain. Release both this ID and
its genesis EntryID through the authenticated deployment and release lock.

| Revision | Vote codec | Quorum profile | Current code | Amended rule |
| --- | --- | --- | --- | --- |
| 2 | 2 | `D3` | Accept | Accept |
| 3 | 3 or 4 | `D3` | Accept | Accept |
| 4 | 4 | `D3` | Accept | Refuse |
| 4 | 4 | `D3-checkpoint-consent-v1` | Refuse | Refuse |
| 4 | 4 | `D3-checkpoint-consent-v2` | Accept | Refuse (since revision 5) |
| 5 | 4 | `D3-checkpoint-consent-v2` | Refuse | Accept |

The selector ends in `-v2` because `-v1` was first given to an intermediate
revision 4 with standing consent and no checkpoint commitments (#1546).
Binaries of that state accept a `-v1` pin and would run a regenerated chain
under rules without the checkpoint. An identity never gets a second meaning,
so the amended tuple has a new one, which those binaries refuse at startup as
a pin of no tuple they know (#1566). The amended binary refuses `-v1`.

Revision 5 orders the handoff of a registry result in one root block
([ADR 0006](../adr/0006-epoch-handoff-state-machine.md)). Revision 4 used three
blocks. The encodings are the same, the block rules are not, so each binary
refuses the other's pin at startup.

The offline matrix lives in `checkpoint.ValidateConfig`. A checkpoint opener
derives the applicable profile from independent configuration-ID and genesis
EntryID pins. It verifies the genesis entry against the one projected from the
genesis trust base. Both revision 3 tuples use the intent summary. Revision 2
has no signed successor UTB entry. A pin for revision 4, a
mixed tuple or missing pins cannot select checkpoint semantics. A peer can
supply evidence and cannot choose the deployment profile.

The genesis entry has no checkpoint and keeps its exact bytes. A successor
still uses the same 32-byte field. EntryIDs and signatures change with those
bytes, and downstream links carry the updated IDs in their existing slots.
The vectors compare actual old and amended encoding lengths for unsigned and
signed entries, a paged response, and a complete bundle. The transport uses
tag 39015 with entries embedded verbatim. See [GetTrustBase](../pos/utb-gettrustbase.md).

## 5. Opening a checkpoint

Authenticate the deployment and the entry or its predecessor through the
pinned history. Use the outgoing epoch's authenticated scheme and context
for its proofs. Check the signed entry against its predecessor. Decode the
descriptor, hash it and compare its network, predecessor, successor epoch and
activation round with the entry. Verify both proofs of section 10, then the
control and shard paths to the same authenticated H root. Compare the stored
shard configuration and input record fields, and open the header for N. The
offline package checks this evidence for supplied historical authority. State
import, N's separate certificate, and ancestry to an imported snapshot remain
separate checks.

## 6. Finality and the entry

The certificate that establishes H's finality and the later certificate
carrying the successor endorsement are separate. Strictly verify both
weighted quorums. They may have different voter sets. The endorsement map
must have exactly the later certificate's voters and sign the exact tagged
unsigned successor bytes. The signed entry as distributed can itself carry a
different valid quorum. See [the final-handoff rule](../pos/utb-vote-endorsement.md#the-final-handoff-rule-vote-codec-4-1493).

## 7. Time and pin age

`IR.timestamp` is the certified reference time and is distinct from the
header time and endorsement time. Use an independently confirmed pin and
explicit operator age policy. The codec uses no wall clock. An archive copy,
suffix proof or download time does not renew confirmation of an old pin.

## 8. Vectors

[The shared corpus](../../testvectors/utb-checkpoint) supplies deterministic
bytes and an independent Python implementation. It covers the admissible
tuple matrix, both signing schemes under vote codec 4, different quorums and
later seals with identical commitments, repeated N, changed H configuration,
unequal weights and refusal cases. The stepped EVM shard example exercises
path codec coverage outside the deployed single-shard topology.

## 9. Integration boundary

Part B's chain-pinned body check must use the exact amended tuple at plan
endorsement and Freeze, including exact-K recovery. PR 2 pairs that change
with Part C, validates checkpoint feasibility before Freeze and derives
the same committed bytes at voting, endorsement, replay and installation.
History-only readers can retain a checked, unopened commitment from the
exact endorsed bytes. They still check the other entry fields against
authenticated history. Production deployment, transition routing, recovery,
operator tooling and shipping SDK qualification are separate work. See the
[approved design and PR split](https://github.com/ristik/bft-core/pull/1544).

Check the EVM input-record invariant at ordinary certification under the
amended profile. In the baseline, generic `InputRecord.IsValid` accepts
nonempty block hashes and changed state roots of the wrong width. Configured
proof verification has disabled and startup exceptions. Prepare guards the
frozen block-hash width, and some downstream routes guard the state-root
width. This does not establish a general admission guarantee. PR 2 must
enforce the checkpoint shape where the ordinary EVM input record is
certified, including on the guarded exception paths, before a later handoff
would depend on it.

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

The committed control leaf’s value at H in revision 5 is SHA-256 of these
canonical CBOR bytes.

```text
control = CBOR(["UNICITY_ROOT_HANDOFF_STATE", 1, network, oldEpoch, predecessorBodyID, attempt,
                "committed", orderedRound, record, previousControlDigest,
                frozenParent, pos, unackedParent, vr, primaryResult, candidateDigest,
                [1, commitDeadlineRounds, commitExpiryRound, protectedBlocks], freezeCompanionHash])
```

Element 8 is the record of §10.4 as a byte string. Element 9 is a 32-byte
digest. Network, epoch, predecessor, attempt and ordered round are the
record's. Frozen parent is the block hash N that Prepare bound, equal to
`IR.blockHash`.

All six byte-string slots before the counters stay present. Encode an unset
slot as the empty byte string. The counters array is mandatory even when
all three counters are zero, in which case it is `[1, 0, 0, 0]`.
`freezeCompanionHash` is the 32-byte SHA-256 of the companion bytes admitted
at Freeze and carried forward unchanged into H. It commits the readiness and
support witness. The opener authenticates this digest as part of H through
the control path. Verifying the companion itself is a separate check.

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

`trHash` is the technical record of the leaf the handoff root commits, as
the outgoing epoch's snapshot holds it; that leaf is the source of truth. A UC
sealed after the handoff for the same input record, such as an EVM node's seal
companion of the child block, may carry a different technical record: the
first successor's (the record's `SuccessorTRHash`), or a later one when a
timeout recertifies the same block. On a live chain they differ. With such a
hash the path misses `handoffRoot` and the evidence is refused (#1567).

```text
inputRecord = #39002[1, roundNumber, epoch, previousHash, hash, summaryValue, timestamp, blockHash, sumOfEarnedFees, etHash]
shardConf   = #39008[1, network, partition, shardIDBytes, partitionTypeID, ...]          shardConfHash = SHA-256(CBOR(shardConf))
```

- Of the input record, the round number, hash, timestamp and block hash are the descriptor's. `hash` differs from `previousHash`, and `summaryValue` is not null.
- Of the configuration, the network, partition and shard are the descriptor's and the type is 8, the EVM. The rest is hashed and not interpreted.

### 10.8 The block header

The supported layout is the paired Cancun header. Decode exactly one
canonical RLP list of 20 byte strings, in the order below.

| Index | Fields | Shape |
| --- | --- | --- |
| 0–6 | Parent hash, ommers hash, beneficiary, state root, transactions root, receipts root, logs bloom | 32, 32, 20, 32, 32, 32 and 256 bytes |
| 7–11 | Difficulty, number, gas limit, gas used, timestamp | Difficulty is uint256. The others are uint64. |
| 12–16 | Extra data, mix hash, nonce, base fee, withdrawals root | Extra data is at most 32 bytes. Mix hash is 32 bytes, nonce 8 bytes, base fee uint256 and withdrawals root 32 bytes. |
| 17–19 | Blob gas used, excess blob gas, parent beacon block root | Two uint64 integers and a 32-byte root |

Integers use minimal unsigned big-endian byte strings, with zero encoded
as an empty string. Reject a missing field, an additional field or a
different layout even if its hash is certified. Keccak-256 of the header
bytes must equal `IR.blockHash` and field 3 must equal `IR.hash`. Report
fields 8 and 11 as the height and header time.

The ancestry vectors isolate the header-link check with independently
authenticated endpoints N and M. The intervening headers are ordered
oldest to newest. Each child's height must be one more than its parent's
and its first RLP field must equal Keccak-256 of the parent's serialized
header. A same-height fork, missing headers or an incomplete segment fail.
The vector assumes endpoint authentication and exercises neither state
import nor fetching.

### 10.9 The finality and endorsement certificates

Both certificates use the vote codec 4 envelope. `inner` is embedded CBOR,
and the signature bytes inside the UTB field are unsigned entry signatures.

```text
finalityQC    = [4, inner, null]
endorsementQC = [4, inner, [unsigned entry as a byte string, {nodeID: signature}]]

inner of scheme 1 = [vote, seal, {nodeID: signature}]
vote  = #39007[1, round, epoch, timestamp, parentRound, rootHash]
seal  = #39005[1, network, sealedRound, epoch, timestamp, previousHash, rootHash, null]

inner of scheme 2 = [2, [[epoch, round, parentRound, rootHash, timestamp], seal, {nodeID: voteSignature}, {nodeID: sealSignature}]]
```

The finality QC must commit at `sealedRound = parentRound = c` and
`round = c + 1`, with `H.orderedRound <= c < 2^64-1`. Its vote and seal
name the outgoing epoch and handoffRoot. The seal names the deployed
network and has timestamp at least 1681971084.

The endorsement QC's vote has `H.orderedRound < parentRound < round` and
names the outgoing epoch and the same handoffRoot. If it commits, it
satisfies the same seal and round constraints, now on the suffix. On a
non-committing endorsement the seal has round zero and no root hash.
Scheme 2 uses zero network, epoch and timestamp on that seal and no
seal signatures. The endorsement's voter's justification must prove H
final under the final-handoff rule. The verifier applies the existing
activation-proof check and compares the endorsement's strictly decoded
unsigned bytes with the exact successor entry from section 10.2. The
endorsement signers are precisely the later QC's voters.

**Scheme 1**, for the outgoing genesis epoch, uses
`previousHash = SHA-256(CBOR(vote))`. The vote timestamp is at least
1681971084 and, for the finality QC, is at least the seal's timestamp.
The certificate signatures form a strict quorum over `CBOR(seal)`.

**Scheme 2** uses authenticated root genesis identity G and text domain
D = `root-vote/` followed by G in lowercase hex.

```text
voteInfo = CBOR([network, D, epoch, round, parentRound, rootHash, timestamp])
previousHash = SHA-256(voteInfo)
statement = CBOR(["UNICITY_POS_VOTE", network, D, previousHash, commitHash, commitRound])
```

`commitHash` and `commitRound` are the seal hash and round when committing,
or null and zero when non-committing. Vote signatures form a strict quorum
over `statement`. A committing QC also carries the same voters' strict quorum
over `CBOR(seal)`. The historical scheme 2 form omits the final timestamp
from both the vote information and its hashing preimage. Use the outgoing
epoch's authenticated scheme.

### 10.10 The commit proof

bft-core stores and sends the parts of 10.4, 10.5, 10.6 and 10.9 in one value:

```text
activationProof = [2, recordMap, controlMap, controlPath, finalityQC, optionalQC|null, endorsementQC]
```

Both maps have text keys.

| Map | Keys |
| --- | --- |
| recordMap | `Network`, `Epoch`, `Attempt`, `OrderedRound`, `ActivationRound`, `PredecessorBodyID`, `FrozenID`, `NextBodyID`, `SuccessorTRHash`, `Kind` |
| controlMap | `Network`, `Epoch`, `Attempt`, `OrderedRound`, `PredecessorBodyID`, `Phase`, `RecordBytes`, `PreviousDigest`, `FrozenParent`, and only when not empty or zero: `Pos`, `UnackedParent`, `VR`, `PrimaryResult`, `CandidateDigest`, `CommitDeadlineRounds`, `CommitExpiryRound`, `ProtectedBlocks`, `FreezeCompanionHash` (required at revision-5 H) |

Build `record` and `control` from the maps as in §§10.4–10.5.
For the historical control encoding, a nonzero counter also requires the
full six-slot prefix and counters array. With neither counters nor a
companion hash, the prefix ends at its last nonempty byte string. At
revision-5 H, the companion hash always forces the full prefix and counters.

The vectors set the optional QC slot to null. The native proof may include
a QC of round `c` for the same outgoing epoch and root. If present, verify
its own signature rule and time checks with the finality QC. The last slot
is mandatory. A six-item finality-only proof cannot open a checkpoint.
