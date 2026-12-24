# Fresh seals and block-hash history: vectors

The formats are in [the specification](../../docs/design/nb2-fresh-seals-block-history.md). `MANIFEST` lists the SHA-256 of every other file here.

| File | Content |
|---|---|
| `flag.json` | `CERT_BATCH_V2` requests with the fresh flag, most with an unflagged twin of the same charge. The layout is that of `b1-vectors-anyage.json` and three more fields: `loadedEpochs` (the only epochs whose entry words the call reads), `sameGasAs` and `supersedes`. |
| `tree.json` | The registry's block-hash tree: storage keys, whole chains from block 1 with every history word after each `open`, the state at sizes 2^k−1, 2^k and 2^k+1, appends and their reverts on a given state, `blockInHistory` and `historyOf` calls with calldata and output. |
| `open.json` | Golden calldata of the full `open`: a genesis state and the calls of six blocks, with one block that installs one epoch and one that installs two, and the client's check of the count. |

Hex has no `0x` prefix. Words are 32-byte storage words at the registry's address, and a word that isn't listed is zero.

**One earlier vector changes.** `enc.header.flags` in `b1-vectors-anyage.json` sends flags 1 on a good request and expects a malformed-input failure. With the flag the same request is valid; `flag.supersedes.enc-header-flags` has the new result. Every other earlier vector keeps its result.

## Reproduce

The generator (`reference/sealregistry/b1gen`) doesn't import the verifier it is checked against. It takes the tree's values from the whole tree over all leaves and not from the append loop. This command writes everything again in memory, compares it byte for byte with the files here, and runs the vectors through the Go reference:

```sh
go test -count=1 ./reference/sealregistry -run '^TestFreshHistory'
```

`-update` rewrites the files and `MANIFEST`.
