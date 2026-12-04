# UTB checkpoint vectors

Shared vectors for the checkpoint descriptor that a signed trust-base entry names in `StateHash`. The normative text is [docs/design/utb-checkpoint.md](../../docs/design/utb-checkpoint.md).

`vectors.json`: integers are decimal strings (they go up to 2^64-1), byte strings are lower-case hex.

| Section | An implementation must |
| --- | --- |
| `profile` | build `preimage` and get `genesisStateHash` as its SHA-256 |
| `genesis` | read `profile` from the genesis entry, or refuse it with `reason` |
| `descriptors` | encode `fields` to `cbor`, decode `cbor` to `fields`, get `hash` as its SHA-256 |
| `decodeRejections` | refuse `cbor` |
| `entries` | get `entryId` from `unsigned`, open `descriptor` against it, and verify both `signed` forms against `predecessor` with the same `entryId` |
| `openRejections` | refuse the pair of `entry` (unsigned) and `descriptor` under `profile`; each descriptor decodes |
| `intentSummaries` | check the old meaning of the field under `profile`, accepting it only where there is no `reason` |
| `evidence` | verify from the entry to block number and time, as in section 5 of the specification |

A refusal is what counts. `reason` says which rule the case breaks, and each case breaks one: `encoding`, `domain`, `version`, `length`, `value`, `profile`, `entry`.

`evidence` has the parts of a proof as separate values: `record` and `control` are the preimages of the record ID and of the control leaf, and `commitProof` is the CBOR of bft-core's `OldCommitProof`. The outgoing epoch is the genesis epoch, whose certificates use signing scheme 1.

```sh
python3 testvectors/utb-checkpoint/check.py                                        # second implementation, standard library only
go test ./core/trustbase/checkpoint                                                # both, and that the file is what the code builds
go test ./core/trustbase/checkpoint -run 'TestVectors$' -update                    # rewrite the file
```

The keys are fixed test keys. They sign nothing of value.
