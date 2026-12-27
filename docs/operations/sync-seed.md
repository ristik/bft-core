# Sync from a seed (VT-11, bft-core#1151)

A new validator starts as a follower from a **public seed** and catches up from peers. No access to our servers is needed: the seed is untrusted data
that the importer verifies from two things it holds itself, the **pinned UTB genesis EntryID** and (optionally) its own shard configuration.
Any synced validator can export and serve a seed (not a node that started from a certified base: it has no history below it); we also publish snapshots (owner input 11).

## How a node syncs today, and what each piece trusts

| Component | How it syncs today | Trust anchor | Manual step or host dependency |
|---|---|---|---|
| Root chain (VR / Q3 roots) | A root with the genesis trust base and bootnodes recovers committed blocks from its peers; a joiner or lagging root takes the activation bundle of each epoch from root peers (`--install-handoff-epoch`, in-process switch) and its VR sources from a quorum of incumbents (#1202); retained records are public reads (`--records-public-reads`) | The genesis trust base (`--trust-base`) and, with UTB, the **pinned genesis EntryID**: every later trust base is a signed successor of the one before | Bootnodes. There is **no root-chain checkpoint start**: a root replays from genesis (cost grows with the chain) |
| Trust-base history (UTB) | `GetTrustBase` libp2p stream (`gettrustbase.Sync`): pages appended through the store's authenticated `Append`; offline `trust-base utb-export / utb-import / utb-verify` | The pinned genesis EntryID; each entry carries a quorum of its predecessor's members | A peer to ask, or a bundle file shipped by the release |
| EVM shard archive | Archive replicas (`--archive-replica`, `archivewiring`), `shard-node restore` replays verified records from the pinned tip; `--follow-source` runs a root-free follower | The **restore pin**: a tip UC and TR plus the trust BodyID, authenticated against the trust base of the UC's own root epoch (`rootinput.AuthenticateHistoricalObservationV2`). Archive records are availability data, never an authority | The pin was a manual, out-of-band step (`docs/operations/bootstrap-trust-pin.md`); lanes derived it from an incumbent's archive files (`scripts/h4-restore-pin`), which is not a trust decision. Restore requires the **signing authority** and refuses local keys (#1220 / `shard_node_run.go`): unchanged |
| ureth (reth state) | Driven by its shard node over the engine API from the archive and peers; reth's devp2p carries gossip. No snapshot import exists | The certified block: the checkpoint UC commits the header hash (`InputRecord.BlockHash`) and the state root (`InputRecord.Hash`) | None, but a long chain means a long replay. A reth snapshot is **not** in seed v1 |
| Aggregator | Its own MongoDB state; in UTB mode its trust bases come from the signed history | The pinned genesis EntryID | Not a validator component; not covered by the seed |

## What the seed is

A directory (any web server can serve it; `ubft seed serve` is the minimal read-only one):

| File | Content | Verified against |
|---|---|---|
| `utb-bundle.cbor` | the complete signed trust-base history, genesis to tip (the GetTrustBase bundle encoding) | the pinned genesis EntryID: `types.VerifyTrustBaseBundle` |
| `tip-uc.cbor`, `tip-tr.cbor` | the certified checkpoint of the shard: the restore pin's own canonical CBOR format | the UC's seal against the trust base of **its root epoch**, taken from the verified history; the TR against the UC's TR hash |
| `manifest.json` | format `unicity.seed.v1`; SHA-256 and size of every file; the network, tip and checkpoint claims; and, as **unverified exporter observations**, the archive frontier (the shard node's certified tip, prune frontier, restore base, archived activation-bundle epochs) and the exporter's execution head | the network, tip and checkpoint claims must equal what the verified bytes say. The frontier and execution-head fields are **not verified**: nothing consumes them for pruning, replay or fork choice, and status shows the head only as an unverified exporter claim |

The **seed's identity** is the SHA-256 of the exact manifest bytes, which commit to every file hash.

What is deliberately not in it: archive records and the execution state. The follower fetches and replays them from archive replicas and peers, each step
authenticated against the verified checkpoint, as `shard-node restore` does today. The manifest's frontier and execution head are unverified exporter
observations: they say how far the exporter claims to have been and nothing depends on them.

**Catch-up is not guaranteed by a seed.** A valid seed is a verified starting point, not a promise that the follower can finish. It depends on peers and
replicas still serving the archive records and the handoff history the follower needs from the checkpoint onward; if they have pruned them or cannot supply
them, recovery can stop, and the follower must be given a fresher seed or other sources.

## Verification (`seed fetch`, `seed import`)

1. Manifest shape (strict JSON, no unknown fields, bounded) and every file's size and SHA-256.
2. The history decodes (consecutive entries, linked by predecessor EntryID) and **verifies from the pinned genesis**; the manifest's genesis, tip epoch,
   tip EntryID and network id equal the history's.
3. `--min-epoch N` (optional floor) refuses a history that ends below N. The checkpoint's root epoch must exist in the history: a checkpoint newer than the
   history is a stale or truncated history and is refused.
4. The checkpoint UC and TR are canonical CBOR; the TR hash equals the UC's; the UC verifies against the trust base of its root epoch; with
   `--full-shard-conf` it must be of this node's partition and shard.
5. The manifest's partition, shard, rounds, block hash, state root and shard configuration hash equal the certificate's.

`seed fetch --from URL --from URL2 ...` takes the manifest from every source and **refuses when any two differ** (it prints each digest and its
sources). `--min-sources N` requires N agreeing sources; an unreachable source is reported, not counted as agreement. Equivalent spellings of one URL
(scheme and host case, a default port, a trailing slash, `..` segments) count once, but two names of one machine cannot be told apart: **choose mirrors
that are independent of each other**, or the threshold means nothing. The destination is a fresh directory (an existing one needs `--replace`); the files
are written with exclusive creation into a private staging directory and published under a lock file (`DIR.lock`: of two concurrent publications one is refused),
by a rename onto the absent destination or, on replace, an atomic exchange (Linux) so the destination is never absent. The replaced version moves into `DIR.versions/` (a directory this tool creates and marks, never an existing one) for ten minutes, so a reader that opened it before the replacement can finish; a later publication removes versions older than that from there and nowhere else. The retention directory is opened once without following a symlink, its marker is checked on the descriptor, the old version is renamed into it and expired entries are removed from it, all relative to that descriptor (Linux; elsewhere retention is refused). It is created complete (marked under a temporary name, then renamed into place if the name is free), so an interrupted creation never leaves an unmarked directory. If the move into retention fails, the old version is not deleted: it stays at the staging path named in the error. A lock left by a crashed command is removed by hand.
A source URL with a query or a fragment (even an empty `?` or `#`) is refused. Equivalent URL paths count once: unreserved escapes are decoded (`%7E` is `~`), dot segments removed, other escapes upper-cased.
`seed serve` opens files only inside its directory, serves each payload at exactly the size the directory's manifest declares, and never blocks on or follows a non-regular file. Files are downloaded under the
manifest's sizes and hash-checked, from any agreeing source. Redirects are refused.

What a seed cannot give: freshness. A valid seed is a point in the past; an attacker who serves an old but valid seed can only make the follower start
earlier, and the follower then catches up from peers that authenticate every later step, **if** peers and replicas still serve the records and handoff history it needs: an older seed needs more of them, and if they were pruned, recovery can stop. Use `--min-epoch`, several sources, or compare the checkpoint's
root round with a public RPC if staleness matters to you.

## Commands

```sh
# on a synced validator (root with --utb-genesis, shard node with its archive; the pin is yours from the release)
ubft seed export --bundle-url http://127.0.0.1:BUNDLE_PORT --utb-genesis-id 0xPIN --archive /path/to/shard/archive \
  --shard-status http://127.0.0.1:SHARD_RPC --eth-rpc http://127.0.0.1:8545 --out ./seed
ubft seed serve  --dir ./seed --utb-genesis-id 0xPIN            # read-only; loopback by default; or give ./seed to any web server

# on the new validator
ubft seed fetch  --from https://a.example/seed --from https://b.example/seed --min-sources 2 --utb-genesis-id 0xPIN \
  --full-shard-conf full-shard-conf.json --out ./seed
ubft seed import --dir ./seed --home $UBFT_HOME --utb-genesis utb-genesis.cbor --utb-genesis-id 0xPIN \
  --root-utb-db root/root-utb-entries.db --shard-utb-db evm/shard-utb-entries.db --source https://a.example/seed
```

The archive must hold every block from 1 to its newest certified one. `seed export` reads the coverage index and the exact tip record from the
same archive view. It also opens the tip's immediate ancestor when the index reports complete history. For an older archive, a copy, or an
interrupted index write, export checks the stored records and follows the certified tip's parent hashes to the deployment's genesis. It saves
the rebuilt index on writable archives. On a read-only archive it verifies the records using temporary storage outside the source. A gap or
an inconsistent view returns `history unknown`. A copy that is still receiving changes may need a quiet window for the rebuild to complete.
Checkpoint publication also uses the index to select the best certified block within its configured height bound.

The index is trusted local operator data, like the archive files. Hand edits can make a seed advertise history the source cannot serve.
Consumers independently verify the seed's checkpoint, and serving a record still requires its bytes. Coordinate archive maintenance with
the node's locking protocol, or stop writers and rebuild the index after external changes.

`seed export` takes the history from the root's **isolated bundle listener**: start the root with `--utb-bundle-address 127.0.0.1:PORT` (with
`--utb-genesis`; off by default). It serves one read-only route, `GET /api/v1/utb/bundle`, never the operator RPC (which stays private): the encoded history
is built once per trust-base tip and reused, with at most four requests in service and an aggregate size budget of 256 MiB. That budget is also the **seed
format's own limit** (`MaxUTBBytes`, for `--utb-bundle` and the manifest): a history beyond it cannot be put in a seed in v1, and a follower of such a network
syncs its trust-base history over the GetTrustBase stream instead. `--utb-bundle FILE` exports from a file (`ubft trust-base utb-export`) under the same limit. Put a cache or a static mirror in front for a public service.

`seed import` first takes the destination lock (`<home>/seed.lock`, held until the record is published, so two imports of one home cannot interleave) and decides whether the destination may take the seed (no import yet, the same seed again, or another seed with `--replace`), before any
store is touched; then it installs the history into each requested entry store (the store's own authenticated appends, idempotent) and writes `<home>/seed/import.json`
last: a failure leaves no import record, and importing the same seed again resumes without `--replace`. A failure part way leaves the entry stores at their last
authenticated entry (they only ever extend), so the retry continues from there. Replacing an existing import needs `--replace` and, so that `import.json` is never
absent, an atomic directory exchange (Linux `renameat2`); on a system without it the replacement is refused before anything changes and the old import is
removed by hand. A crash leaves at most a lock file, named in the next refusal.

The seed directory is opened once per verification or request (a symlink, for the directory or any file in it, is refused), and every file is read relative to
that descriptor, so a concurrent replacement of the path cannot mix two versions.

**Restore from the seed: preflight first.** `ubft seed restore-pin --dir ./seed --utb-genesis-id 0xPIN --full-shard-conf full-shard-conf.json --trust-base trust-base.json [--bundle epoch2.cbor ...] --out PREFIX`
verifies the seed (and that its checkpoint is of **this node's** network, partition and shard, not older than the configuration's shard epoch, and at the
same epoch certifying exactly that configuration's hash: a valid seed for another shard is refused before anything is touched), resolves the BodyID of the checkpoint's root epoch from authenticated history (epoch 1: the genesis trust base's hash; later epochs: the
genesis trust base plus the activation bundles of epochs 2 to the checkpoint's, `ubft q3 proof-envelope`, verified from the genesis by the same lineage the
signing authority uses, and checked against the seed's own history for the same committee), stages the exact `PREFIX.uc.cbor` and `PREFIX.tr.cbor`, and loads
them back with the restore's loader. It touches no validator state; run it **before** stopping the node or clearing its journal, archive or execution
client, and restore only if it succeeds: `shard-node restore --tip-uc PREFIX.uc.cbor --tip-tr PREFIX.tr.cbor --trust-body-id 0x...` (signing authority, as always).
To start at the checkpoint's block instead of replaying to it, also export and pass `--base-evidence`:
[start from a certified block](../single-epoch-archive-restore.md#start-from-a-certified-block).
Then start the root and the execution client, and follow `ubft validator status`:

```
catch-up: public head 1204, local head 1180, behind 24, rate 3.10 blocks/s (head 0.10/s), time to head: 8s
sources: public RPC https://rpc.example; seed 0x... (https://a.example/seed, https://b.example/seed)
seed: imported 2026-11-20T12:00:00Z, trust-base tip epoch 1, checkpoint root epoch 1 round 412, shard round 130
```

`--sample` (default 3 s) is the window over which the local and public heads are sampled for the rate; `--sample 0` skips the rate. The ETA is the gap over
the net closing rate: "caught up" within two blocks, "not closing" when the node is not gaining on the head.

An unavailable public head (a `null` answer) is reported as unknown, never as height 0 or as caught up.

Then join through `ubft validator apply` as usual.

## Destination directories are operator-controlled

`seed fetch --out`, `seed export --out` and `seed import --home` publish into a directory the operator owns. The destination's parent (and the import home) may be
reached through a symlink such as a stable `current` link; it is resolved once, up front, and everything after that (staging, the lock, the atomic exchange, the
retained versions) uses the resolved path, with descriptor-relative, no-follow opens where files are read or removed. A hostile writer that swaps a component of
that parent **after** it was resolved is not defended against: such a writer already has write access to the operator's own directory, which is outside the
tool's threat model. Keep the destination (and its parents) writable by the operator only.

## Starting the signed trust-base history from a pinned entry (shard nodes and followers)

Without any `--utb-pin-*` flag nothing changes: the entry store is rooted in the genesis entry and every entry is verified from it.

An operator may instead pin a recent entry. The pin is operator trust: the entry whose EntryID you name is a genuine finalized entry of this deployment. The EntryID hashes the whole unsigned entry (members, weights, threshold, start round, predecessor), so the bytes are fixed by it; the entry's own signatures are not examined at the start. Everything after the pin is verified exactly as before (network, next epoch, start round, previous EntryID, strict quorum of the predecessor's members). A source's advertised tip carries no authority.

Sources for `utb-compare` and `utb-sync` are HTTP bases that serve the signed trust-base pages on `GET /api/v1/trustbases`: an aggregator, or a gateway that forwards that route unchanged (the testnet public gateway does). A root's own HTTP route of the same name returns V1 trust bases in another format and is not a source; a root answers over the `GetTrustBase` libp2p stream instead, which these commands do not use.

1. Obtain the EntryID independently (release notes, several operators) and compare the sources:
   `ubft trust-base utb-compare --source URL1 --source URL2 --epoch N --expect-id 0x... --entry-out pin.cbor`.
   An agreed EntryID that differs from `--expect-id` causes the command to fail without writing `pin.cbor`. The default requires two distinct agreeing sources, and the same URL counts once. If you have an independently obtained EntryID and only one source, pass `--min-sources 1` alongside `--expect-id`. Disagreement and invalid entries always fail. `--allow-unavailable` permits behind or unreachable sources when enough others agree.
2. Start the shard node with `--utb-genesis`/`--utb-genesis-id` as always (the genesis entry stays the deployment check, but a pin is only compared with its network and start round until older entries are fetched by hash link) and
   `--utb-pin-id 0x... --utb-pin-entry pin.cbor` (the entry file is needed only for a new database). To catch up before starting, run
   `ubft trust-base utb-sync` with the same flags and `--source URL`: bounded pages from the pin forward, durable per entry, restart continues. It exits non-zero if any source served a conflicting history, also when another source added entries or the source's history is not longer than the store's (each source's advertised end is compared with the entry the store holds); the store keeps the first history it received, so after a conflict start again with an empty database.
3. The database never moves silently: opening it with another pin is refused; use the stored pin or a new database. A pinned database has schema 2 and carries a marker under the old genesis key, so a binary from before this feature refuses it ("another genesis is stored") and leaves it untouched.

**A wrong pin.** If the pinned entry is not the real one, a root-free follower refuses connections to every peer that the stored history lists as a root member, so a wrong pin that lists the follower's own sources cuts it off from them and it stops making progress; the remedy is a new database with the right pin. Compare several sources before pinning.

**The age of the pin is not checked.** An entry carries no authenticated time. The node logs one line saying so at every start: take a recent entry. The approved checkpoint profile will bring an authenticated time, and with it the operator's age limit and the default warning.

**What the pin does not shorten yet.**
- The certificate trust history: a shard node verifies certificates with its V1 trust-base history, which still starts from the genesis trust base (`--trust-base`) and follows every handoff. The UTB entry store only supplies the known root committees, the mirror and the ingest of entries. No certificate is checked against the pinned history, so the pin does not protect certificate verification yet. Doing that needs the V1 history to be derived from verified UTB entries from the pin (and the node's own signature rule for old certificates), which is the next step.
- A root: it refuses a pinned database (it starts from the genesis round and its handoffs read entries from the genesis epoch). A root start from a checkpoint is plan step 6.

Also not available with a pinned database: exports, bundles and seeds need the complete history and refuse until older entries were fetched by hash links (`Store.Backfill`, from the pin down to the genesis entry; no operator command yet). Certificates and entries of epochs below the pin are not verified from this store: entries below the base are skipped by the ingest, and a pinned store does not serve them.

## Publishing execution checkpoints

Execution checkpoints use `unicity.seed.v3`. Use a fresh catalog and matching
publisher and follower binaries. The snapshot contains one activation for its
root epoch, or none at genesis. Serve the shared `activations/` directory
alongside the digest directories. It holds each earlier activation once. Keep
it when pruning snapshots. The follower checks the signed UTB history, opens
each earlier handoff in order and verifies the current bundle before importing
execution state. Keep the downloaded `<seed>.activations` directory beside the
seed for offline pin checks and restarts. A new node needs the earlier evidence
once. Its first restore and the signed UTB history still grow with the network.

Monitor the local catalog with `observe.py --checkpoint-catalog /path/to/checkpoints`
alongside the usual generation and output arguments. The sampler reports the
age of `index.json` and alerts if the index is missing or older than nine hours.
Set `--max-catalog-age` in seconds for other schedules. A failed publication
leaves the previous index in place. The age check measures time since the last
new snapshot, including periods when the chain itself has stopped.

For networks that ship `checkpoint-export` in `unicity-reth` and certified-base restore in `ubft`, run the publisher on a dedicated, full-history following replica. Its shard archive must reach back to block 1. Keep `--archive-prune` enabled on the shard follower so acknowledged entries leave the bounded execution journal. The publisher reads the separate on-disk archive. Give the static web server read access to the catalog directory and serve `index.json` and the digest-named subdirectories. Disable directory listings and access to dotfiles. Allow the index to revalidate on each request. The digest directories are immutable.

For a testnet release, use the opt-in launcher from the source checkout. Give the publisher account write access to the served `release/checkpoints` directory and read access to the release and the shard archive. Run the exporter as the replica's execution user. In a container, mount the execution datadir writable so MDBX can register its reader. The exporter opens the state read-only. Use a generation-specific release directory and the `SHA256SUMS` digest from an independently verified release. Stop its publisher before switching the web server to another generation. Start without `--watch` for the first publication. Add `--watch` to run continuously under an existing supervisor, or use one-shot mode on a six-hour scheduler. The generation does not start the launcher automatically.

```bash
python3 deploy/testnet/publish_checkpoints.py \
  --release "$WEB_ROOT/release" --release-sha256 "$VERIFIED_RELEASE_SHA256" \
  --ubft "$UBFT" --ureth "$URETH" --archive "$REPLICA_ARCHIVE" \
  --activation-rpc "$ROOT_RPC" --watch \
  --eth-rpc http://localhost:8545 --datadir "$REPLICA_EXECUTION" \
  --bundle-url "$UTB_LISTENER" --max-checkpoint-bytes "$EXPORT_BUDGET"
```

The generated Compose project serves the catalog but does not start the publisher. Run the launcher as a separate host service. Set `ROOT_RPC` to the root operator's loopback HTTP origin with an explicit port, normally `http://127.0.0.1:8002`. Set `UTB_LISTENER` to the separate read-only signed history listener at `http://127.0.0.1:8011`. Run in the root's network namespace or use private loopback forwards to both listeners. Keep the operator port private. The publisher fetches missing or invalid Q3 activations, verifies them in order and stores them under `checkpoints/activations/` once per catalog. Each v3 snapshot includes only its own epoch's activation. If the root is unavailable, the last index stays in place and watch mode retries on the next interval.

For offline publication, replace `--activation-rpc` with `--activation-dir "$Q3_EXPORTS"` and `--bundle-url` with `--utb-bundle "$SIGNED_UTB_HISTORY"`. Export each epoch N from 2 onward using `ubft q3 proof-envelope --root-rpc "$ROOT_RPC" --epoch "$N" --out "$Q3_EXPORTS/activation-$N.cbor.tmp"` and rename the completed file to `activation-$N.cbor` in the same directory. Keep this directory outside the web root. When the shard archive already contains bundles, omit both activation flags.

Refresh the signed history file atomically as its tip advances, or select `--bundle-url` for an existing read-only UTB bundle listener. The launcher checks the generation's pins against the release checksum and passes them to `ubft seed publish`. The publisher chooses the newest complete certified shard block at or below the replica's finalized height minus the persistence margin. The generated testnet nginx routes serve a fresh catalog at `/release/checkpoints/index.json` and keep publisher work files private. The release checksum manifest covers the immutable bootstrap artifacts. Root-boundary archives under `/release/checkpoints/root/` have their own publication procedure.

The validator container's `follow` action discovers the catalog under its release URL. For validator duty, select the catalog with `init --seed-url URL --utb-genesis-id ID` and complete the validator quick start. The node follows while it verifies the live suffix. The admission checks use the installed shard configuration and current UTB, then the node uses its signing authority once eligible. The history below the checkpoint remains absent. An independent operator can publish the same way on their own static server and followers can select that catalog with `follow --seed-url URL`. Followers verify a checkpoint against their own generation pins before using it. To rehearse, publish twice on an isolated generation as finality advances, check catalog order and continued availability of the prior digest, then check that a fresh follower selects and installs the newer certified execution height. Check disk and I/O during export before scheduling the job.

To tune the interval, retention or persistence margin, use `ubft seed publish` directly with the verified configuration:

For a release with a protocol config ID, use the same `NODE_UTB_PROTOCOL` arguments verified in the [validator handbook](validator-handbook.md#2-create-the-operator-identity-and-start-the-authority) for `seed publish`, `seed fetch --checkpoint`, `seed restore-pin` and `shard-node restore`. The ID comes from the authenticated release.

```bash
nice -n 10 ubft seed publish --watch \
  --activation-rpc http://127.0.0.1:8002 \
  --bundle-url http://127.0.0.1:8011 --eth-rpc http://127.0.0.1:8545 \
  --utb-genesis-id "$PIN" "${NODE_UTB_PROTOCOL[@]}" --trust-base ./trust-base.json \
  --full-shard-conf ./full-shard-conf.json --archive ./replica-archive \
  --chain ./genesis.json --datadir ./replica-execution --out ./checkpoint-catalog
```

The job exports every six hours and indexes the latest three generations by default. `--interval` and `--keep` change those settings. Allow another six hours of storage for generations already removed from the index so downloads can finish. The next publication attempt also reclaims publisher-owned staging and retired data left by an interrupted attempt. Omit `--watch` for one run from an existing scheduler. The publisher reads replica data with the checkpoint exporter’s read-only access. It defaults to a 128-block margin behind the replica’s reported finality for persistence. Adjust `--lag-blocks` for the replica’s persistence settings. A refused export leaves the catalog on its last published generation.

Set `--max-checkpoint-bytes` to the intended snapshot budget. Publication checks that much free space before export, then checks the completed export against the budget. Use a dedicated filesystem or quota to enforce a hard limit on the execution exporter’s writes. The catalog is untrusted. A downloader checks its remaining disk requirement and reuses previously verified files. If the selected generation becomes unavailable, retry with `--from` pointing to a mirror that still has it. Use `--new-checkpoint` to discard the current seed and choose the newest verified checkpoint from the catalog. If that checkpoint is older, the command shows both heights and the new snapshot’s age.
