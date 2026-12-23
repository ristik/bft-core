# Recent native bridge fixtures · candidate 1

**Draft for #1702. Waiting for the owner's decision on the deposit word.** See the [candidate specification](../../docs/design/nb2-recent-v1.md). This corpus makes no deployment or fee claim.

## Reproduce

From the repository root on the development server, use the repository Go toolchain and module cache. This single command creates a new output directory, compares the manifests and checks both copies. It leaves the output under the temporary path it prints.

```sh
(
  set -eu
  v=testvectors/nb2-recent-v1
  work=$(mktemp -d)
  echo "$work"
  go run -mod=readonly "./$v/_fixture" "$work/generated"
  cmp "$v/MANIFEST" "$work/generated/MANIFEST"
  (cd "$work/generated" && sha256sum --quiet -c MANIFEST)
  (cd "$v" && sha256sum --quiet -c MANIFEST)
)
```

`profile.json` is the frozen input. The manifest covers its exact bytes and every generated artifact. The underscore directory is an explicit fixture producer, excluded from normal Go package discovery. It uses existing deterministic NB2 keys, wire encoders, native RSMT and signed committee fixtures and geth trie primitives. It constructs the new mint reasons, allocations, output commitments, signed transactions, claims, sparse trees, page proofs, ABI and checkpoints from the recipes. Expected payments come from the specified input balances and payout schedules. No candidate implementation supplies the verdict or state changes. The producer checks unlocks, signed certificates and exclusion roots with existing library routines. It does not execute calls or implement a bridge.

## Inputs and known answers

Hex is lowercase without a prefix except JSON-RPC fields. Binary files are raw bytes, with no newline. Numbered packets are full canonical calldata. Paths in JSON start here. Each independent family starts fresh. These are isolated deterministic snapshots. Do not combine alternative histories of the same root into one ledger.

* `deployment.json`, `gamma.cbor`, `trust.cbor` give synthetic identities, Γ and a five-epoch authenticated bundle. Use the prefix through E. Genesis is 1. Epochs 2…5 start at rounds 1000, 2000, 3000 and 4000. The regular E is 3. Descriptor strings and runtime hashes stand in for deployment artifacts. They are never authority for a real deployment.
* `deposits/` gives exact inputs for 100 native units at n=1, n=2 and the maximum nonce. For a deposit alone begin at n−1 with Q=0 and the target word zero, then expect n, Q=100 and the published word. The deposit transaction has value 100. Entry 2 deliberately duplicates the first commitment to isolate nonce separation. Test wallet secret reuse refusal separately. `reason.json` is decoder-only. The legacy shape fails before its dummy receipt could be used.
* `receive.json` includes the signed EVM UC, header, EIP-1186 answer, public request and forwarded parameters. Use it both online and as sender-carried evidence. Both open deposit 1. Check against the independently installed block identity and epoch. The committee, account, storage and block are fixtures. The vectors exercise the proof after acquisition.
* `immediate` and `transferred` return 100 intact. `left`, `middle`, `right` share one signed split tree and certified view. The first split divides 60 and 40. The nested split divides 60 into 25 and 35. `nonce-*` are independent additional opening cases. Each directory provides signed held-prefix and return evidence. Held verification must stop before the return burn and must never yield a payment. These prefix cases test lineage, without asserting current unspent status. `expected.json` records each exact transaction, CD, original time, SID, leaf value, output hash and exclusive byte end in the return. The verdict is the full nine-word result.
* Replay `epochs.json` by replacing the named operation's **inline** UC with the corresponding file, recomputing enclosing length prefixes. Each variant uses the same tree and unchanged CD, t, path, deadline, burn and η. Apply to return evidence and every applicable held prefix. Test the window against E=3. Future and stale results specify the bridge window predicate even if ordinary historical verification would independently fail. Renewed evidence at E=5 retains the immediate burn ID.
* `trace.json` gives header, caller, session, storage slot, incoming and outgoing digests, exact opening and read ranges for each run. Each numbered call consumes one signed source. Begin at zero unless a schedule explicitly overwrites the slot. Start ignores old contents. At each successful run expect one Checkpoint13 event with those fields and the one-based step number. The gap update uses the next sequence. `unseen` freezes a stale final seal beyond page zero. Start succeeds. The final packet rejects under the original window and preserves the prior word.
* `custody.json` gives before and after **live** state and payments. Default head is genesis, spacing already satisfied. For one gap use the listed sorted IDs as the previous segment and the published head. Alternate buffer slots follow c parity. A direct case uses direct.bin or direct-gap.bin. Recovered cases run the trace then settle.bin, or advance.bin then gap-settle.bin. Also test the positive suffix directly on Complete using the advance payload with the settlement selector. The final digest remains unchanged at payment. Retry after a reverted payout with the identical state. In sibling series pay each once in the specified order. All unmentioned slots remain unchanged.
* `schedules.json` lists ordered calls (append .bin) starting from the immediate zero-gap before state. Use each directory's caller, switching to the authenticated epoch-5 tip only at restore. Restore from saved bytes with no change to storage. Apply the named trace transition to that caller alone, the first immediate after state at Paid, and no state change on refusal. One successful payment per schedule. For a rollover replay, use `payment.json` after eviction from both buffers. Verify the three linked logs against the supplied trusted end head. Removing an intermediate log makes the result unresolved.
* `edits.json` gives single-byte substitutions at absolute offsets with expected SHA-256. Replay through the named pre-step inclusive, then submit only the edited input. For `swapped-page.bin` the first page and path come from another session. `refusals.json` supplies other boundary and observation cases. For settlement inputs prepare the referenced trace and segment state first. Errors on raw evidence denote verifier results before vault wrapping. An unresolved wallet decision never authorizes payment or discarding a burn.

The later ordinary and recovered contract implementations, Go reference and both bridge plug-ins must replay the corresponding cases independently. The public gateway must test forwarding and refusal. Real idle-shard renewal, archive availability, full release artifacts, admission, bytecode size and gas are separate release tests under §5.
