# UTB checkpoint vectors

Shared vectors for the checkpoint descriptor that a signed trust-base entry names in `StateHash`. The normative text is [docs/design/utb-checkpoint.md](../../docs/design/utb-checkpoint.md).

`vectors.json`: integers are decimal strings (they go up to 2^64-1), byte strings are lower-case hex.

| Section | An implementation must |
| --- | --- |
| `configs` | build `preimage`, get `configId` as its SHA-256, and check the current and amended validation matrix |
| `deployments` | (validators only) get `profile` from the pins `genesisEntryId` and `configId` and the files `trustBase` and `genesisEntry`, or refuse them with `reason` |
| `descriptors` | encode `fields` to `cbor`, decode `cbor` to `fields`, get `hash` as its SHA-256 |
| `decodeRejections` | refuse `cbor` |
| `entries` | get `entryId` from `unsigned`, open `descriptor` against it, and verify both `signed` forms against `predecessor` with the same `entryId` |
| `sizes` | check equal lengths of `entry` and `legacyEntry`, with exactly equal genesis bytes |
| `transport` | decode and re-encode both tag 39015 byte strings, check equal lengths and authenticate both complete bundles |
| `ancestry` | hash the supplied N and M endpoints and check consecutive heights and hashes through the intervening headers |
| `openRejections` | refuse the pair of `entry` (unsigned) and `descriptor` under `profile`; each descriptor decodes |
| `intentSummaries` | check the old meaning of the field under `profile`, accepting it only where there is no `reason` |
| `evidence` | verify from the entry to block number and time, as in sections 5 and 10 of the specification. `signing` and `predecessor` are what the verifier has authenticated itself |
| `evidenceRejections` | refuse the case `of` after its values are replaced by those in `replace` |

A refusal is what counts. `reason` says which rule the case breaks, and each case breaks one: `encoding`, `domain`, `version`, `length`, `value`, `profile`, `entry`, `evidence`.

The JSON names of the descriptor's fields are the names in the specification, with two exceptions: `shardRound` is `IR.roundNumber` and `stateRoot` is `IR.hash`. `partitionId` and `shardId` are `evmPartitionID` and `shardIDBytes`, `blockHash` and `timestamp` are those of IR.

In `evidence`, `commitProof` is the value of section 10.10. `record`, `control` and `controlPath` are contained in it and are there to compare intermediate results.

`body` is the canonical V3 successor body the record commits: its SHA-256 is the record's `NextBodyID`, its members and threshold are the endorsed entry's, its change record is the entry's, and the descriptor's hash is the entry's state commitment — the body keeps its pre-Freeze `StateSummary`, which the entry does not carry. Its predecessor is the record's `PredecessorBodyID` from epoch 2 on, and in the genesis epoch the V1-to-V3 transition hash of the pinned root genesis, which the record's `PredecessorBodyID` must itself be (a record that names another genesis is refused, and the transition hash is computed from the pin, not from the record), so the two fields differ for the first handoff. `configId` is the identity of the pinned tuple that body must name. In `evidenceRejections`, `body` and `commitProof` are the parts a substituted successor body or a missing or foreign endorsement changes.

`signing` is the signing configuration of the outgoing epoch, which the verifier has authenticated itself: scheme 1 in the genesis epoch and the pinned tuple's scheme 2 from epoch 2 on, with the deployment's root genesis identity in both (scheme 2 signs against it; in the genesis epoch it is the root genesis the first handoff's predecessor must be). A `signing` without that pin is refused as a configuration, not as evidence. The endorsement rules are the tuple's in both.

The seven-item `commitProof` has the vote codec 4 finality QC and the separate post-finality endorsement QC. The intervening optional-QC slot is null. The vectors authenticate the shard leaf at H and open N's header. They do not model execution-state import or the registration, readiness and exact-K transition predicates.

```sh
python3 testvectors/utb-checkpoint/check.py                                        # second implementation, standard library only
go test ./core/trustbase/checkpoint                                                # both, and that the file is what the code builds
go test ./core/trustbase/checkpoint -run 'TestVectors$' -update                    # rewrite the file
```

The keys are fixed test keys. They sign nothing of value.
