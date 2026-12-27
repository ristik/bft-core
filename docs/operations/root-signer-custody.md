# Root signer custody

A root started from a checkpoint follows the chain and signs nothing. It can vote again only with signer custody: the consensus key and the key's
signing history live in two files of the root home, and the root signs only through them, only while every voting prerequisite holds and the
persistent voting gate of the generation is on. Production builds permit checkpoint-started voting in no generation; the gate cannot be turned on
there.

Signer custody needs a chain whose genesis has a validator registry. On any other chain `import`, `init-first-use` and `root-node run
--signer-custody` refuse the home: nothing there replays the rounds a catching-up root passes over, so the root could not see that another holder
of its key signed in them. Such a home can still follow the chain without `--signer-custody`.

## The two files

- `signer-key.db`, the key fence, is the only place the consensus private key is kept. `keys.json` of a custody home holds the transport key only;
  `root-node run`, `import` and `init-first-use` refuse a custody home whose `keys.json` carries a `sigKey`, and the VR member key loader refuses
  custody homes.
- `signer-journal.db`, the journal, records every signed decision, proposal reservation, high-water mark, lock certificate and readiness view,
  and the gate.

The fence pins the journal's identity and its write position. Every journal write advances both. A journal restored from a copy, or a fence
restored without its journal, no longer matches the other and the root refuses to open them.

## What custody protects against, and what it does not

Custody is safe against restoring or copying **one** of the two files: a restored journal, a restored fence, a re-presented transfer package and a
package imported into a second home are all refused.

Custody does **not** detect a copy of the **whole home** taken at one moment: a VM snapshot, a disk image, a backup of the home directory, or a
restore of the host from any of these. Such a copy is a second holder of the key, exactly as a copy of `keys.json` is for an ordinary root. What
catches it is the chain:

- before its first signature, a starting root judges every certificate and block it holds; and
- while it runs, it judges every verified vote, timeout, certificate, proposal and readiness of its key in an epoch whose roster names the key,
  including the certificates a recovery jump installs and those of the rounds the jump passes over, which its reconstruction verifies
  before the voting gate can open.

A statement of the key that its journal never released, above the journal's marks, or a different statement where the journal released one,
latches the journal's fault: the root signs nothing more, permanently. In the automated restore drill (a copy started after the original signed
on) the copy faulted within two seconds, before it released any conflicting statement. A copy whose original stopped signing long ago and
whose signatures appear in no certificate the copy sees is not detected; it then signs as the only instance of the key.

A statement counts as the key's only where the key's own signature in the message or certificate verifies; an entry under the node id that
does not verify proves nothing. A judgment that cannot finish (the journal cannot be read, or the fault cannot be written) holds what carried
the evidence: the recovery state is not installed, the reconstruction stays owed, and a starting root stops. A conflict whose fault cannot be
written still closes the running root at once, and it logs `recording the signer journal's fault failed` with the cause. Treat that root as
faulted: do not restart it, because a restarted root may not meet the evidence again. Take the lost-store path.

## Operator rules

1. **A custody home is key material from `home-id` onward.** Treat the directory like a private key: exclude it from snapshots and backups, or
   treat every snapshot as a copy of the key.
2. **Replace a host only through export and import** (below). Never copy the home to the new host.
3. **After any disk or host restore, do not start the root.** A restored home may be behind its original. Take the lost-store path instead:
   create a fresh key with `init-first-use` on a new home and enroll it through the normal membership process.
4. **A faulted journal stays faulted.** Do not delete or replace the files to clear it; take the lost-store path.

## Commands

All commands take `--home`; run them while the root is stopped. A root started while one of them holds the files waits up to 15 s for it.

| Command | Purpose |
|---|---|
| `root-node signer-custody home-id` | Create the home's key fence if needed and print the home identity. |
| `root-node signer-custody import-prepare` | Make the one-time receiving key of the home's next import and print its destination. Repeated calls print the same destination until the import. |
| `root-node signer-custody export --to <destination> --out <file> --utb-genesis-id <id> --utb-genesis <entry>` | Transfer the home's custody to one destination and write the package. Resume an interrupted export with the same destination. |
| `root-node signer-custody import --package <file> --utb-genesis-id <id> --utb-protocol-config-id <id> [--q3-journal-db <path>]` | Install a package into a checkpoint-started home. Always supply the protocol ID from `derived.protocolConfigId` in the network's checked `utb-manifest.json`. The journal defaults to `$UBFT_HOME/q3-journal.db`. The gate starts off. |
| `root-node signer-custody init-first-use --statement <file> --utb-genesis-id <id> --utb-genesis <entry>` | Generate a new consensus key inside the fence. Enroll the printed key through the membership process. |
| `root-node signer-custody sign-enrollment --request <file> --out <file> --utb-genesis-id <id>` | Sign one enrollment statement that `validator apply` requested (see below). |
| `root-node signer-custody gate --enable \| --disable --utb-genesis-id <id>` | Turn the generation's voting gate on or off. |
| `root-node signer-custody status [--decisions]` | Print the fence and journal; `--decisions` lists every recorded decision with the SHA-256 of its statement. |

Run the root with `root-node run --signer-custody`. When the root falls behind and jumps to a newer block, it fetches the rounds it skipped
from the other roots and votes again only after it has verified them. It asks the members of the committee it knows at that moment over their
peer connections, so there is no list to keep up to date. `--checkpoint-suffix-source <url>` adds the operator RPC address of a root that is
asked before them. `backfillSources` in the checkpoint status says how many roots there are to ask, how many
are connected, and what is wrong when there is none.

### Enrolling a first-use key

The membership process needs root key proofs over contract statements: the standing statement's root proof on a registry with standing
consent, or the VR registration proof and the custody registration proof without it. In a custody home `validator apply` never reads a root
signing key (keys.json has none). It takes each proof from a file:

1. Run `validator apply --root-proof <file>` (without standing consent also `--custody-pop <file>`). When a proof is missing, or is the proof
   of a statement the chain no longer asks for, apply writes the request to `<file>.request.json` and stops. With standing consent the
   identity is allocated before the statement is requested, since the statement names it.
2. Stop the root, if it runs, and run `sign-enrollment --request <file>.request.json --out <file>`. The command decodes the typed
   statement, checks it names this home's root node, key and network, rebuilds the contract digest from those fields and refuses a request
   whose digest differs. It never signs a digest it is given.
3. Run apply again with the same flags. Repeat for the next request.

Each signature is a journal decision at the statement's on-chain slot, the counters the contract consumes when it accepts it: the identity's
binding version and action nonce for a standing offer (a pause moves the nonce, so an offer signed before a pause is re-signed at the new
nonce), the sender's VR registration nonce or the identity's binding nonce with its owner, the owner's custody registration nonce. It is
recorded before it is written out. The same statement gets
the recorded signature again; another statement at a recorded slot is refused. The slots, not the gate's history, bound what the key signs,
because a key that already voted signs standing statements again (a replace or resume offer at the next binding version). Enrollment needs
no gate, since the key does not vote yet. Custody that was transferred out or faulted signs nothing, and a transfer package carries these
decisions to the destination.

Upgrading the executable: a journal of the previous format is upgraded when it is opened. A transfer package of the previous format is
refused by the new executable, and the source home has already erased its key; finish a transfer that was started with the old executable
(import it) before upgrading.

### Moving a key to a new host

1. On the new host, import the checkpoint into a new home. Check that `$UBFT_HOME/q3-journal.db` is present before stopping the old root.
   Run `import-prepare` and copy the printed destination to the old host.
2. Stop the old root. Run `export --to <destination>`. The old home is fenced first and signs nothing afterwards; the key is sealed to the
   destination and erased from the old home (`keys.json` of an ordinary root loses its `sigKey`).
3. Move the package to the new host. Run `import --package <file> --utb-genesis-id <id> --utb-protocol-config-id <id>`. Always pass
   `--utb-protocol-config-id` with `derived.protocolConfigId` from the network's checked `utb-manifest.json`. If the journal is elsewhere,
   pass `--q3-journal-db <path>`. Import uses the journal to verify any timeout certificate in the package. If you omitted the protocol ID
   and import refused the package, retry with the same package and the flag. Then turn the gate on when the generation permits it.

The package opens only with the one-time receiving key made by `import-prepare` on that home, and only once. A copy of the empty home taken
before `import-prepare` cannot open it; a copy taken after it can, so do not copy the home between the two steps.

### Exporting from an ordinary root

An ordinary root's store is transferred only when it is this identity's current store of the key in this generation: the pinned history names
the key, the home ran the store's epoch with the history's trust base, the store reached the last epoch that named the key (the tip, when the
tip names it), and the store voted in its epoch. Only the store of the host that signed last is authoritative. A backup or a copy of a store is
not, even when it passes these checks; exporting one can make the key sign twice.

## Known limits

- Signatures the journal made but never released (a vote that lost a race with a conflicting record) are kept in the journal and travel in
  transfer packages in the clear; only the key is sealed.
- Handoff freeze and abort endorsements and proof-of-stake submissions are deduplicated by their exact bytes, not reserved per slot, as on an
  ordinary root. An ordinary root's handoff assemblies are not carried by its export.
- Each journal write commits two files. Measure the first-vote latency on slow disks before relying on a custody root for liveness.
- The duties prerequisite is the root's own duty reconstruction (`checkpoint status` shows it) at the exact committed head: records, VR
  and custody must each be `reconstructed`. The custody duty needs a proof at the head's certified EVM state, read over `--pos-evm-rpc`.
- A lock certificate that only the journal holds is not fed to the block store; a returning key whose lock certificate no online peer serves
  stays closed until a newer certificate reaches its lock.
- Possible future hardening: a hardware monotonic counter or a remote fence would make a whole-home restore detectable locally.

## Live qualification

`scripts/checkpoint-live-gate.sh` runs the live gate on one private four-seat generation on a dev-host lane slot (never slot 0). The
qualification build is the package build itself: `build-images.py --checkpoint-voting-generation <the generation's UTB genesis ID>` builds the
`ubft` and the node image that ships it, `ubft build-info` reports the allowlist back, and `generate.py --checkpoint-voting-generation`
refuses a generation the shipped `ubft` does not permit (and a `ubft` that permits another generation). Nothing mounts a separate
qualification binary, and there is no `-tags` duty stub: the duties prerequisite is the real reconstruction.

The generation's UTB genesis ID only exists after its node keys do. Run `generate.py --prepare-only --prepare-for "$GEN"` with a plain
`ubft` of the same clean source and an empty `--keys-dir`. Build the package for its UTB genesis ID in the `tn1-builder` container, then
use that keys directory once for the generation at `$GEN`. `scripts/checkpoint-live-gate-run5.sh` wraps the tree
preparation: given the bft head and the ureth, aggregator-go and contract checkouts, it makes the clean source and package worktrees, sets the
pin, runs the driver and prints one `RESULT` line.

The run is bound to its own Compose project in three places, because the project is what a teardown's `down -v` acts on: the slot is 1, 2 or 3
(slot 0 never reaches the port arithmetic); the project name is the generation's own, unique to the run, and an inherited `COMPOSE_PROJECT_NAME`
(or `COMPOSE_FILE`, `COMPOSE_PROFILES`) is refused rather than obeyed; and `deploy/testnet/handoff_ops.compose_files` pins `-p <the
generation's own name>` on every `docker compose` call, so the environment cannot select another project for a build, a stage or a teardown.
The driver derives the project from the generated `compose.yaml`, checks that Compose resolves the same name, records the checkpoint-voting
allowlist in the manifest, and the stage dispatch refuses a generation that is not a private `tn-cp-live*` run with that allowlist — before
any stage starts a container.

The stages of `deploy/testnet/checkpoint_live_gate.py`, in the order the driver runs them:

- `cp-returning`: a boundary's archive, `checkpoint-import` into a new home, the last validator's key moved there with `import-prepare`,
  `export` and `import`, the gate turned on, and the returning signer's signature in the incumbents' committed certificates before and after
  the next epoch change. The archive uses the boundary the chain has *just* entered (`BOUNDARY_MODES` `fresh`) and fetches the EVM shard
  configuration named by that boundary. The stage checks each verified install in `recovery-jumps.json` for forward progress by
  `(epoch, round)` and verifies the replacement reaches the incumbents' epoch. The chain can change epochs again during recovery.
  - `cp-returning-crossing`: the same with the boundary one epoch back. The verified recovery has to cross an epoch boundary and the suffix
    backfill has to reconstruct the missing history across it.
- `cp-reference`: the checkpoint-started replacement against the full-replay incumbents: the same committed position, every duty reconstructed
  there, and how it reached it (contiguous history or recovery jumps).
- `cp-late-seat`: one seat late across two epoch changes, restarted from its own store with no newer archive.
- `cp-activation-crash`: killed at an epoch activation, restarted, voting again with no conflicting statement and no lockup.
- `cp-twin`: a whole-home copy started beside the running original with both gates on, after the original signed on. It records the time to
  the copy's fault, the conflicting slots of the two journals, the leaders' `equivocating vote` lines and whether the original faulted.
- `cp-fresh-identity`: a fifth identity whose consensus key is a first-use key in a checkpoint-started custody home, elected through a real
  election and casting its first vote.
- `cp-gate-off`: the gate turned off; after a restart the root records and releases nothing, its journal is kept, and the chain keeps
  committing and changing epochs.
