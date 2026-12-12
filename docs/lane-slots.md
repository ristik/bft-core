# Lane slots: several devnet lanes on one host

`LANE_SLOT=N` (0..3, default 0) moves **every** listening port of `scripts/reth-paired-devnet.sh`, `helper.sh`, `scripts/lib/*.sh` and the step and acceptance
scripts by `N * 1000`. Slot 0 is the historical layout, unchanged (CI lanes keep it). There is no other offset knob (a custom offset would bypass the lock's reservation). `scripts/lib/lane-slot.sh` holds the table and exports `LANE_PORT_OFFSET`;
python helpers (`d1-monitor.py`, `d2c-fault-control.py`, `m1-fee-accounting.py`, `post-m2a-t4-rpc-capture.py`) read it from the environment.

| what | slot 0 | slot 1 (+1000) |
|---|---|---|
| reth eth / engine / devp2p (per validator, +i-1) | 18545 / 18551 / 30401 | 19545 / 19551 / 31401 |
| root p2p / root RPC (+i-1) | 26662 / 25866 | 27662 / 26866 |
| shard p2p / dissemination / RPC (+i-1) | 28111 / 28211 / 28311 | 29111 / 29211 / 29311 |
| aggregator HTTP / its BFT p2p (+k-1) | 3001 / 29101 | 4001 / 30101 |
| MongoDB replica set (`scripts/ci/mongo-up.sh`) | 27117 | 28117 |
| D2C proxies, section-3 negative rethS, F8 HTTP, f6b/f6c acceptance lanes | see `scripts/lib/lane-slot.sh` | +1000 |
| docker testnet package (`deploy/testnet/generate.py --port-offset 1000`) | 8545 / 8088 / 9090 | 9545 / 9088 / 10090 |

`scripts/lane-slot.sh selftest` (`scripts/lane-slot-selftest.sh`) checks the table, that no lane script holds a raw historical port literal (every port goes through `LANE_PORT_OFFSET`; a line that must says `lane-port-ok`), the lock protocol (one winner, exact claim on release, a delayed duplicate release cannot remove a newer claim, the ephemeral-range refusal), and also starts the same command lines in two scratch trees and checks that every process lookup (`owned_pids`: command and cwd) sees only its own tree, and that no lane library or step file uses a bare `pgrep -f` pattern. It checks that no port collides within a slot, across slots 0..3, or (for the lane classes) with the docker package's 8545/8088/8090/9090, and that the `testnet-package` rows equal `HOST_PORTS` plus `1000*N` on every slot.
Per-validator counts are 6 (reth, shard) and 8 (roots); a lane with more must stay on slot 0. The aggregator's port is slot-derived and nothing else
(an `AGG_PORT` that differs from the slot's value is refused).

**Ephemeral ports.** Linux hands out outgoing-connection ports from `ip_local_port_range` (32768..60999 by default), and a listener there can lose its port
to one. `acquire --profile P` (default `paired-default`; also `f6b`, `f6c`, `seed`, `f8`, `testnet-package`, comma-separable) hard-checks every listener the profile starts
(the table's classes: `core`; `neg` = the section-3 negative clients the default paired invocation starts; `f6c`, `seed`, `f8`; `testnet-package` = the docker package's faucet 8088, RPC 8545 and Prometheus 9090, the `HOST_PORTS` of `deploy/testnet/generate.py`, at `--port-offset 1000*N`) against the range and
`ip_local_reserved_ports`, and refuses slots 1..3 on a conflict. On a default host slot 3 is refused (reth devp2p 33401..), slots 1 and 2 are not. **Slot 0 is
exempt**: its historical ports have run for months and CI depends on them (f6c and seed listen in the range there). Every slot is covered instead by a **bind
preflight**: right before a root, shard node (P2P and RPC), reth (the paired lane's, section 3's negative clients, F6B's and F6C's, the F6B bystanders), the F6C root and
shard nodes, or the aggregator starts (`lane_port_preflight`, `scripts/lib/lane-slot.sh`), it probes by an actual bind of PORT on the address the service binds (TCP, `SO_REUSEADDR` as the Go
and Rust listeners set it), which also catches a socket that is bound but not listening. The lanes run reth with `--disable-discovery`, so no UDP listener is probed.
The probe binds the address the service binds: loopback for the Go nodes and the reth RPC ports, the wildcard `0.0.0.0` for reth's P2P port (the lanes pass `--port` without `--addr`), because a listener on another local address conflicts with a wildcard bind but not with a loopback one. The probe retries for 5 s by default. If an independently started process is draining, rerun the lane with `LANE_PORT_PREFLIGHT_SECONDS=30` (allowed range 1–120) to give each listener more time. The lane starts the listener only after a successful bind probe. **The preflight cannot reserve a port**: another
process can take it between the probe and the service's own bind, and that bind failure still fails the lane.

Paths: `test-nodes/` (including the signing-authority sockets `test-nodes/authN/*.sock`) is relative to the tree, so **each lane needs its own tree copy**.
`M2_RUN_LOG_DIR` and the VR `VR_EVIDENCE` default to a directory with a `-slotN` suffix off slot 0.

## Host lock and helper

`scripts/lane-slot.sh acquire|release|status|ports|mongo|selftest`. The lock is `~/host-lock/slot-N.txt` (owner, tmux, tree, token, profile, ports, start), written
and removed only while holding one host-wide `flock(1)` on `~/host-lock/.lanes.lock` (acquire, release and status each take it for their whole critical section,
including the check that a token is unique across all slots; the kernel drops it when the holder dies, so there is nothing to clean up after a killed helper).
A claim is written to `slot-N.txt.tmp.PID` and renamed into place, so an acquire interrupted at any point leaves no partial claim (a temp file at most, which the next `acquire` or `status` removes under the lock), and the slow children of the helper run with the lock fd closed. `acquire` generates the claim token (a uuid; `--token` gives one), prints `SLOT TOKEN`, picks the lowest free slot (or `--slot N`) and refuses an occupied slot.
`release` needs the same `--owner` and the claim's `--token`, so a delayed duplicate release cannot remove a newer claim; `--force` skips both after you checked the
owner's processes. A slot named on the command line (or in `LANE_SLOT`) is the one released: the token is looked up to *find* a slot only when none is given, and a
`--token` of another slot's claim is refused for a named slot instead of redirecting the release. `--force` releases the slot it names, whatever token
the environment carries. `status` also flags a lock whose tmux session (exact name) is gone. Needs `flock` (util-linux), i.e. Linux.

Launcher: the same owner and token on acquire and release, an aborting acquire, the assignment apart from the `export`, the lane as a child that a TERM, INT or HUP
of the launcher is forwarded to and waited for (further signals during that cleanup are ignored) (a background lane ignores SIGINT, so the launcher sends it TERM), and the Mongo teardown and the release only after the
lane has exited, never while it runs. The MongoDB container's ownership is the launcher's *claim*, minted once and passed to both halves:

```
set -e
owner=VT-07
claim=$(scripts/lane-slot.sh acquire --owner "$owner" --tmux vt07)   # aborts here when acquire fails
read -r slot token <<<"$claim"; export LANE_SLOT=$slot
export CLAIM_ID=$(scripts/lane-slot.sh claim-id)   # the Mongo container is this run's, not this directory's
lane=
stop_lane() { [ -z "$lane" ] || { kill -TERM "$lane" 2>/dev/null; wait "$lane" 2>/dev/null || true; lane=; }; }
cleanup() {
  trap '' INT TERM HUP     # a repeated signal during the wait must not cut the cleanup short
  stop_lane; scripts/lane-slot.sh mongo down ~/lane-mongo || true
  scripts/lane-slot.sh release --owner "$owner" --token "$token"
}
trap cleanup EXIT
trap 'exit 143' INT TERM HUP     # the EXIT trap above stops the lane first
scripts/lane-slot.sh mongo up ~/lane-mongo     # only for lanes with the aggregator (VR_AGG=1, UTB)
./scripts/reth-paired-devnet.sh 4 10 &
lane=$!; rc=0; wait "$lane" || rc=$?; lane=; exit "$rc"
```

### The claim in a directory

`mongo-up.sh up|down` and `vt12-monitoring.sh start|stop` keep a *claim* in their directory (a lane's Mongo log directory, a checkout's
`test-nodes/monitoring`). It is one file, `claim`, written atomically under `claim.lock`, and it names the docker owner label of the objects:

```
id=<claim id>       # CLAIM_ID of the run that made the objects
run=<run identity>  # GitHub run and attempt, or local-N; informative
token=<tool>-<id>   # the value of the bft-core.owner label
```

Ownership is the run's, not the directory's: a directory is reused (`lane-slot.sh mongo` defaults to one per slot) and can be shared, so a run never
takes over what it finds there. The launcher mints `CLAIM_ID` once (`scripts/lane-slot.sh claim-id`) and passes it to `up` and `down`; a run that
passes none mints one for its `up`. The claim is validated, used and retired under **one `flock(1)`** on `claim.lock`, held by the calling script from
the validation through the last object operation:

* `up`/`start` refuse (exit 2) a directory that already holds a claim — even this run's own — unless `RESUME=<that id>` says to use it, so a
  directory is never silently reused between attempts;
* `down`/`stop` refuse (exit 2) when the claim is missing or is not named (`CLAIM_ID=<id>`, or `RESUME=<id>`), so an unbound teardown never removes
  what it cannot name;
* a claim that is incomplete or that an earlier version of the script wrote (an `owner` file and no `claim`) is never adopted;
* the token used for the removals is the one read in the same snapshot that was validated, so a teardown cannot act with a token a newer run wrote;
* **retire** the matching claim after a successful teardown, so the next run starts clean.

The lock is the kernel's: a killed run releases it, so there is no stale lock to clean up, and `claim.lock` itself stays for the directory's
lifetime (a new file would be a new lock). `flock(1)` (util-linux) is required; the scripts say so plainly when it is missing.

**An interrupted run.** The lane died (or its launcher was killed), or an `up` was interrupted after it created the container. The claim is still
there and still names the owner label of the objects, so teardown works and needs nothing else:

```
sed -n 's/^id=//p' ~/lane-mongo/claim            # the claim id that made the container
CLAIM_ID=<id> scripts/lane-slot.sh mongo down ~/lane-mongo
```

Then start again with a fresh claim. `RESUME=<id>` instead takes the claim over for a *new* run's `up` (a retried job reusing a warm volume) — pass
the same `CLAIM_ID=<id> RESUME=<id>` to the teardown so it names what the run actually took over. Without the id, nothing in the directory is
removed — that is the point of the claim, not an accident.

**A claim that cannot be validated.** A directory written before this protocol holds `owner` (and possibly `run-id`) and no `claim`: the token is
there but nothing says which run it belongs to, so the scripts refuse it. If nothing of the name is running, drop the files:

```
scripts/lane-slot.sh mongo forget ~/lane-mongo          # refuses while a container or volume of the name exists
scripts/vt12-monitoring.sh forget                        # same for the monitoring pack
```

Both `forget` commands treat only the guard's "no such object" (exit 3) as absence: if docker cannot be read, or answers anything else, the claim is
kept and the command fails, because discarding ownership of objects that may still exist loses them. The monitoring one also refuses while a live
exporter pid is recorded (stop the exporters first).

A directory an earlier version of these scripts claimed has a `claim.lock` *directory* (the old mkdir lock) where the current protocol wants a regular
file; opening it as a file fails, so `forget` fails too until it is gone. The lock it held is not consulted any more, and an interrupted run cannot be
holding it, so remove it and forget:

```
rmdir ~/lane-mongo/claim.lock        # empty; an interrupted old run left it so
scripts/lane-slot.sh mongo forget ~/lane-mongo
```

The regular `claim.lock` file the current protocol uses is **not** removed: it is the lock, and a new file would be a new lock.

If the container is still there, remove it through the guard with the owner named in the file, then forget:

```
python3 deploy/testnet/docker_guard.py --owner "$(cat ~/lane-mongo/owner)" rm container "$CI_MONGO_NAME"
```

The helper kills nothing and does not detect a dead owner; release a stale lock with `release --force` after checking the owner's processes.
