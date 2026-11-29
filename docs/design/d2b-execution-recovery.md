# D2-B execution recovery (M1)

An Engine API seal shard uses `--execution-journal` in fresh D2 state. The journal's verified certificates, not the executor's latest payload, select the certified execution target. On startup and after executor identity loss, the recovery owner checks head and finalized identities, replays the ordered certified suffix when needed, and withholds Build and signing until the head exactly matches the certified anchor. It revalidates readiness under the finality gate before a child Build or signature. Recovery never lowers executor finality or finalizes a speculative suffix.

If the local journal lacks certified bodies, the node asks configured shard validators for the exact suffix between its retained anchor and certified target. `/unicity/shard-journal-suffix/1.0.0` is a bounded libp2p request/response protocol, separate from consensus messages and the F7 archive. The server accepts configured validator peers only. Peers supply bytes only. Before journal admission, the node authenticates original and resulting UC/TR pairs, checks the raw execution header hash and parent linkage, and runs adapter `Verify`. Requests and responses have frame, block, byte, peer, and deadline limits. There is no discovery or retention guarantee.

## Operator state

`/api/v1/health` reports `executionRecovery` as `ready`, `unready`, or `stopped`, with `executionRecoveryDetail` naming the current cause. `unready` covers retryable executor RPC or identity loss and missing peers or certified bodies; admission keeps the authenticated target and retries peer catch-up with bounded attempts and backoff. A peer's malformed response is rejected and the next configured peer is tried. `stopped` is latched for local journal corruption, authenticated contradiction, finalized-branch conflict, or journal/replay capacity exhaustion. A follower rejects a leader-supplied proposal conflict without entering this stop state. A stopped node refuses subsequent Build and signing; restart only after the cause has been resolved and the durable journal inspected. The Prometheus counter `shardnode.execution_recovery.stops` records stop events. This is the M1 stop state; there is no special process exit code.

At startup, the journal verifies a follower candidate's original authorizing UC/TR independently even if that pair's own body or observation has not yet been fetched. A locally built candidate also requires a durable authorization witness. The journal first checks retained observations and the active frontier.

For a retained, certified local body strictly below the active frontier, the journal can corroborate its authenticated authorizing UC/TR with durable coverage of its immediate parent. The coverage row must match the parent's height, block hash, and state root and the authorizing UC's root epoch and round. Its coverage sequence must precede the active frontier's sequence. With no other authorization witness, a missing or invalid parent coverage row triggers a terminal `ErrUntrusted` operator stop.

In all cases the resulting certificate and candidate body must match. This permits catch-up after a missed interval without trusting a peer or relaxing root signature checks.

`--evidence-recover` is refused with `--execution-journal` because that older recovery path does not use journal admission. Serving authenticated anchor evidence remains available independently.

The capped journal currently re-verifies its full retained history per certificate. This cost is a follow-up for a later incremental verifier and does not weaken M1 admission checks.
