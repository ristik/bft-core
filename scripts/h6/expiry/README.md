# H6 Freeze/Commit expiry rehearsal

Run this on a Linux dev host with Docker Compose, passwordless `sudo`, `nsenter`, Go with cgo and a C compiler, Python 3, `jq`, `curl`, and Foundry. Use a reserved private slot, 2 or 3. The launcher takes the shared `scripts/lane-slot.sh` lock, creates a new generation with four validators and a new chain ID, and publishes only the three slot-offset loopback ports. Its captcha fixture is local and the signer is never started. It tears down its own Compose project and releases the slot after checking for leftover containers and networks.

From the repository checkout:

```sh
scripts/h6/expiry/run.sh 2 /path/to/evidence /path/to/bin \
    /path/to/images.json /path/to/pos-contracts /path/to/foundry/cast
```

Use the immutable local image records built by `deploy/testnet/build-images.py`, a clean contracts checkout, and clean `ubft`, `b1genesis`, and `tn-keygen` binaries at the pins in `deploy/testnet/pins.json`. The launcher builds the current checkout's `h6hooks` binary for the four roots and the `h6-proof` helper locally. Only the root services receive the tagged binary and the read-only gate mount. The recorded pin and binary hashes identify both the generated package and the rehearsal tools. The input paths and evidence directory must be accessible to the Docker daemon on that host.

The scenario checks the QCs against the genesis trust base and binds each control record to its authenticated root. It holds Commit until it has independently verified Freeze, then targets refusal at that exact Freeze. It checks expiry, root and aggregator progress during the freeze, a root restart, and matching Abort evidence on all four roots. After Abort it requires two finalized payments, identical execution and receipt history through the frozen parent, and a byte-identical verified UTB bundle.

The launcher prints its per-run evidence directory. `events.jsonl` and `outside-samples.jsonl` record the observer's time and progress. `freeze-root*.json` and `abort-root*.json` retain the independently verified proofs. `exit-status` and `teardown.log` record the outcome and private project cleanup.
