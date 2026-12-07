# A signed EVM checkpoint at each epoch change

**Decision for the owner · 7 December 2026**

After each completed epoch change, the outgoing validators sign a fingerprint of the frozen EVM block, its execution state and the root chain’s state at the handoff. It fits in the existing 32-byte field in the Unicity Trust Base, the signed history of validator committees. Aborted handoffs create no checkpoint.

## Why this matters

- **Joining the genuine chain.** A newcomer can obtain a recent trust-base fingerprint from independent sources and reject a download that points to another history, even if it carries old validators’ signatures.
- **Auditing a snapshot.** Verify its certification and follow the block links back to the signed boundary. Replay the transactions to check execution correctness.
- **Recovering from an EVM failure.** Restore the latest independently checked boundary and replay with a fixed client. If replay disagrees with certified history, stop at the first discrepancy. Correcting the network or its effects requires a separate decision.

The fingerprint remains a stable reference if the network later changes how it signs. This proposal changes no signing algorithm. The checkpoint guarantees neither snapshot availability nor correct execution when validators share the same bug.

## Cost and normal operation

**Trust-base entries, pages and ordinary SDK downloads grow by zero bytes.** Released SDKs keep their format and current networks. A public app with the old network fingerprint built in needs a trusted fingerprint update to join a newly created chain. Archives serve the description and proof on request. The pilot measures the larger cost of storing and transferring snapshots and audit history.

At the planning cadence, a mainnet boundary normally arrives every one to two weeks, covering about 60,000–121,000 EVM blocks. On testnet it arrives every 20 minutes, covering about 1,200 blocks. The existing quick start from a recent certified block stays available between boundaries. Consensus uses its normal weighted voting thresholds and never waits for a snapshot publisher. The next revision also uses the agreed rule that validators prove control of their keys when registering or changing them. An elected member’s silence does not by itself block the change when the required voting weight is available.

## Decisions requested

1. **Approve the checkpoint at the frozen EVM block.** Activate it in the first deployment of revision 4, together with the agreed registration change. Keep the existing quick start.
2. **Approve an archive and recovery pilot.** Test at two independently operated sites with the last three distinct recoverable boundary snapshots and the certified history needed to replay forward. Keep an operator’s choice of how old a trusted reference may be. Mainnet’s epoch length alone provides no safe expiry rule.
3. **Keep voting approval separate.** Start by qualifying followers, audits and recovery. Enable voting from checkpoints only after verifying that nodes restore outstanding duties and their own signing history safely, and after the owner approves it.
