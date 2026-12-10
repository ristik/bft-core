# Start a root from a checkpoint

A revision 4 root can start at a verified handoff boundary and follow the chain. Its consensus signer is disabled for the lifetime of that store. It sends no proposals, votes, timeouts, or endorsements. If its transport identity occupies an elected seat, count that seat as absent when checking quorum. Duty reconstruction is unavailable in this release.

## Prepare the archive

Obtain the deployment's genesis trust base, signed trust-base genesis entry, protocol configuration ID, network ID and genesis shard configurations from your approved release. Confirm a recent successor EntryID independently of the archive provider. Keep that confirmation for retries.

Arrange the archive files in one directory. The manifest uses paths relative to that directory. Its sizes and SHA-256 digests check transport integrity.

| Role | Contents |
| --- | --- |
| `sidecar` | The UTB evidence from `ubft trust-base checkpoint-export`. |
| `activation` | The canonical Q3 activation bundle for the boundary, including the full root checkpoint. The root operator's `POST /api/v1/q3/bundle` endpoint returns its bytes as a hex string for the requested `epoch`. |
| `history` | A CBOR array of byte strings containing the canonical signed UTB entry files in the lineage from genesis. |
| `historical-evidence` | Q3 activation bundles for earlier epochs. The importer installs these in epoch order to recover earlier trust bases, shard configurations and candidates. |
| `record-page` | CBOR arrays of root records, each with at most 256 records. Supply the entire prefix through the boundary. |
| `duty-input` | Optional files reserved for later duty reconstruction. |

For example, write the manifest for a first handoff archive with one record page.

```sh
ubft root-node checkpoint-export --dir "$ARCHIVE" --network "$NETWORK" \
  --utb-genesis-id "$GENESIS_ID" --config-id "$CONFIG_ID" --entry-id "$ENTRY_ID" \
  --file sidecar=sidecar.cbor --file activation=activation.cbor \
  --file history=history.cbor --file record-page=records-000.cbor
```

Repeat `--file` for each additional evidence file or record page. An archive with an empty record prefix can omit record pages.

## Import into a new home

Use a new `--target-home` under an existing directory. Supply the independently provisioned genesis and configuration files. `--history` accepts a directory of signed UTB entry files or a comma-separated file list starting at genesis. On registry deployments, also supply `--genesis-identities` and `--vr-deployment` from the release.

```sh
ubft root-node checkpoint-import --target-home "$FOLLOWER_HOME" \
  --network "$NETWORK" --utb-genesis-id "$GENESIS_ID" --config-id "$CONFIG_ID" \
  --confirmed-entry-id "$CONFIRMED_ENTRY_ID" \
  --genesis "$ROOT_GENESIS" --genesis-entry "$UTB_GENESIS" --history "$SIGNED_ENTRY_FILES" \
  --shard-conf "$GENESIS_SHARD_CONFIGS" --archive "$ARCHIVE"
```

Repeat `--archive` to supply other local copies. The importer ranks authenticated boundaries by successor epoch. A missing copy or a resource limit can make it try an earlier eligible copy. A deployment pin mismatch or conflicting evidence stops the import. This offline import requires the chosen boundary to reach the confirmed position. A boundary below it requires a verified suffix, which the offline command does not currently take.

The published home is a link to the completed directory beside it. Preserve both when moving or backing up the store. Read `checkpoint-provenance.json` for the boundary and activation IDs, the confirmation and any skipped archives. An import interrupted before publication leaves the target absent. Retry with the same pins and target. Keep the hidden checkpoint watermark database beside the target so retries preserve the highest trusted EntryID. An existing target is refused, so a retry cannot overwrite a completed import.

## Follow the peers

Start `ubft root-node run` with that home, the usual revision 4 deployment flags and the original genesis configurations. Enable profile 3, Q3, and in-process epoch switching. Give `--key-conf` a transport-only file containing its `authKey`. Provide reachable incumbent bootstrap peers. For a follower outside the committee, configure the serving roots with `--checkpoint-witness-peer` and the follower's transport PeerID so it can fetch control witnesses. Keep the peers' bounded record reads available for record-prefix catch-up.

The follower requests authenticated consensus state and successor activations from peers. With the local operator listener enabled, `POST /api/v1/checkpoint/status` returns the starting EntryID, verified epoch and round, highest verified peer QC, `signing` and `duties`. The peer QC can be absent while the follower holds an epoch anchor and has yet to verify a QC in that epoch. Restart from the same home to reopen the store and recover its install journal. There is no flag that enables voting from this store.
