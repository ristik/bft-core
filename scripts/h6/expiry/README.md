# H6 Freeze/Commit expiry rehearsal

Run this on a Linux dev host with Docker Compose, passwordless `sudo`, `nsenter`, Go with cgo and a C compiler, Python 3, `jq`, `curl`, and Foundry. Use a reserved private slot, 2 or 3. The launcher takes the shared `scripts/lane-slot.sh` lock and creates a new generation with four validators, a new chain ID and slot-offset loopback bindings. The payment driver uses the generation's disposable funder through the loopback RPC gateway. The launcher tears down its Compose project and releases the slot after checking for leftover containers and networks.

Run from the repository checkout.

```sh
scripts/h6/expiry/run.sh 2 /path/to/evidence /path/to/bin \
    /path/to/images.json /path/to/pos-contracts /path/to/foundry/cast \
    --exact-recovery available
```

Use the immutable local image records built by `deploy/testnet/build-images.py`, a clean contracts checkout, and clean `ubft`, `b1genesis`, and `tn-keygen` binaries at the pins in `deploy/testnet/pins.json`. The launcher builds the current checkout's `h6hooks` binary for the four roots and the `h6-proof` helper locally. Only the root services receive the tagged binary and the read-only gate mount. The recorded pin and binary hashes identify both the generated package and the rehearsal tools. The input paths and evidence directory must be accessible to the Docker daemon on that host.

Only the exact recovery of an unacknowledged handoff still takes three root blocks, so it is the only handoff that can stay between Freeze and Commit and expire. The handoff of an election result is one block.

The scenario checks the QCs against the genesis trust base and binds each control record to its authenticated root. It holds the first handoff until every root has the successor's complete certificate, pauses the installed shard committee and lets the handoff commit, so the EVM never acknowledges it. It then proposes the exact recovery, holds its Commit until it has independently verified the Freeze, and refuses that exact Commit until the recovery expires.

Choose the case with `--exact-recovery`, each on a fresh generation.

| Option | Evidence |
| --- | --- |
| `--exact-recovery available` | Restore the installed shard committee during the Freeze. Check for a single Ack and Boundary in the protected turns and refusal of the stale retry. |
| `--exact-recovery unavailable` | Keep the installed shard committee offline through both protected turns. Check the preserved pending primary, a retry deriving the authorized identities, keys and weights, the recovery Commit and exact UTB entry, and a finalized payment. |

The in-process recovery tests also exercise queuing a retry at the first protected parent, checkpoint restore, and a timeout-certificate jump between protected turns.

The available-committee fixture uses four-second root rounds and a 20-second EVM T2, with no EVM block pacing. It resumes the installed committee shortly before expiry so a signed certification request can survive to a protected turn without a timeout repeat replacing its technical record or the shard exhausting its retries during the Freeze. The number of protected turns and the expiry rule stay the same.

The launcher prints its per-run evidence directory. `events.jsonl` and `outside-samples.jsonl` record the observer's time and progress. `exact-recovery/` holds the independently verified proofs of each record. `exit-status` and `teardown.log` record the outcome and private project cleanup. `SHA256SUMS` inventories the evidence.
