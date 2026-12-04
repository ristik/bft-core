# H6 Freeze/Commit expiry rehearsal

Run this on a Linux dev host with Docker Compose, passwordless `sudo`, `nsenter`, Go with cgo and a C compiler, Python 3, `jq`, `curl`, and Foundry. Use a reserved private slot, 2 or 3. The launcher takes the shared `scripts/lane-slot.sh` lock and creates a new generation with four validators, a new chain ID and slot-offset loopback bindings. The payment driver uses the generation's disposable funder through the loopback RPC gateway. The launcher tears down its Compose project and releases the slot after checking for leftover containers and networks.

Run from the repository checkout.

```sh
scripts/h6/expiry/run.sh 2 /path/to/evidence /path/to/bin \
    /path/to/images.json /path/to/pos-contracts /path/to/foundry/cast
```

Use the immutable local image records built by `deploy/testnet/build-images.py`, a clean contracts checkout, and clean `ubft`, `b1genesis`, and `tn-keygen` binaries at the pins in `deploy/testnet/pins.json`. The launcher builds the current checkout's `h6hooks` binary for the four roots and the `h6-proof` helper locally. Only the root services receive the tagged binary and the read-only gate mount. The recorded pin and binary hashes identify both the generated package and the rehearsal tools. The input paths and evidence directory must be accessible to the Docker daemon on that host.

The scenario checks the QCs against the genesis trust base and binds each control record to its authenticated root. It holds Commit until it has independently verified Freeze, then targets refusal at that exact Freeze. It checks expiry, root and aggregator progress during the freeze, a root restart, and matching Abort evidence on all four roots. After Abort it requires two finalized payments, identical execution and receipt history through the frozen parent, and a byte-identical verified UTB bundle.

Append one of these options to the launcher to run an additional case on a fresh generation.

| Option | Evidence |
| --- | --- |
| `--fresh-primary` | Check the aborted result's single `SessionClosed` in finalized execution. Stage a payee change and verify the different assignment, Commit, exact UTB entry and finalized payment. |
| `--late-commit` | With one root offline, order Commit before expiry. Restart that root after its peers pass the cutoff. Check installation and the refusal of an operator Abort for the same attempt. |
| `--exact-recovery available` | Restore the installed shard committee during an exact-recovery Freeze. Check for a single Ack and Boundary in the protected turns and refusal of the stale retry. |
| `--exact-recovery unavailable` | Keep the installed shard committee offline through both protected turns. Check the preserved pending primary, a retry deriving the authorized identities, keys and weights, the recovery Commit and exact UTB entry, and a finalized payment. |

`--restart-root 1` through `--restart-root 4` chooses the root interrupted in the main and late-Commit cases. The in-process recovery tests also exercise queuing a retry at the first protected parent, checkpoint restore, and a timeout-certificate jump between protected turns.

The available-committee fixture uses four-second root rounds and a 60-second EVM T2, with no EVM block pacing. It resumes the installed committee shortly before expiry so a signed certification request can survive to a protected turn without a timeout repeat replacing its technical record or the shard exhausting its retries during the Freeze. The number of protected turns and the expiry rule stay the same.

The launcher prints its per-run evidence directory. `events.jsonl` and `outside-samples.jsonl` record the observer's time and progress. `freeze-root*.json` and `abort-root*.json` retain the independently verified proofs. `exit-status` and `teardown.log` record the outcome and private project cleanup. `SHA256SUMS` inventories the evidence.
