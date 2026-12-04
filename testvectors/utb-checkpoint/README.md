# UTB checkpoint vectors

Shared vectors for the checkpoint descriptor that a signed trust-base entry names in `StateHash`. The normative text is [docs/design/utb-checkpoint.md](../../docs/design/utb-checkpoint.md).

`vectors.json`: integers are decimal strings (they go up to 2^64-1), byte strings are lower-case hex.

| Section | An implementation must |
| --- | --- |
| `configs` | build `preimage` from the fields of the protocol tuple and get `configId` as its SHA-256 |
| `deployments` | (validators only) get `profile` from the pins `genesisEntryId` and `configId` and the files `trustBase` and `genesisEntry`, or refuse them with `reason` |
| `descriptors` | encode `fields` to `cbor`, decode `cbor` to `fields`, get `hash` as its SHA-256 |
| `decodeRejections` | refuse `cbor` |
| `entries` | get `entryId` from `unsigned`, open `descriptor` against it, and verify both `signed` forms against `predecessor` with the same `entryId` |
| `sizes` | nothing. `bytes` is the length of `entry`, and `withoutCheckpoint` that of the same entry on a chain without the checkpoint. They are equal |
| `openRejections` | refuse the pair of `entry` (unsigned) and `descriptor` under `profile`; each descriptor decodes |
| `intentSummaries` | check the old meaning of the field under `profile`, accepting it only where there is no `reason` |
| `evidence` | verify from the entry to block number and time, as in sections 5 and 10 of the specification. `signing` and `predecessor` are what the verifier has authenticated itself |
| `evidenceRejections` | refuse the case `of` after its values are replaced by those in `replace` |

A refusal is what counts. `reason` says which rule the case breaks, and each case breaks one: `encoding`, `domain`, `version`, `length`, `value`, `profile`, `entry`, `evidence`.

The JSON names of the descriptor's fields are the names in the specification, with two exceptions: `shardRound` is `IR.roundNumber` and `stateRoot` is `IR.hash`. `partitionId` and `shardId` are `evmPartitionID` and `shardIDBytes`, `blockHash` and `timestamp` are those of IR.

In `evidence`, `commitProof` is the value of section 10.10. `record`, `control` and `controlPath` are contained in it and are there to compare intermediate results.

The endorsement in the certificate has today's form. [#1493](https://github.com/ristik/bft-core/issues/1493) will change it, and with it `commitProof`. The descriptors, entries, EntryIDs and tree paths stay.

```sh
python3 testvectors/utb-checkpoint/check.py                                        # second implementation, standard library only
go test ./core/trustbase/checkpoint                                                # both, and that the file is what the code builds
go test ./core/trustbase/checkpoint -run 'TestVectors$' -update                    # rewrite the file
```

The keys are fixed test keys. They sign nothing of value.
