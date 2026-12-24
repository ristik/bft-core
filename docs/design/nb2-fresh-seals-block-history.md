# Native bridge: fresh seals and the block-hash history

**Specification for the next bridge generation · issue [#1702](https://github.com/ristik/bft-core/issues/1702).** Bridge protocol version **11**. Flat evidence and continuation packets use `w = u16(0x0102)`. This document amends [NB2 continuation v1.1](nb2-continuation-v1.1.md) (§2 root allocation, §3 RootMint openings, §4 claim map, §5 authority and receipt proof), [B1 admission at the imported tip](b1-imported-tip.md) (one flag) and the [SealRegistry contract](f4a-seal-registry-contract.md) (`open` calldata, layout words, two views). Everything they say and this document doesn't mention stays. The deployed bridge profile commits to the bytes of those three documents, so they are not edited; this one names the clauses it replaces. Notation is that of v1.1 §1.

## 1. What it closes

Whoever later holds a quorum of the keys of a retired root committee can sign a seal for a round inside that committee's interval over a state that never existed. Today the bridge verifiers accept such a seal at any age. Two rules close this.

1. **Fresh seals.** A certificate counts by its signatures only if its seal is of the newest root epoch the verifier knows or the one before. A holder replaces older aggregator proofs by fresh ones before a return or a hand-over.
2. **Block-hash history.** An EVM receipt may instead be proven against the chain's own block hashes, which the SealRegistry accumulates, with no certificate at all. The deposit receipt needs this: it is signed into the mint and can't be replaced.

**Assumptions.** The current root committee and the previous one have an honest quorum. The previous epoch counts without a time limit. **Aggregator data availability is assumed: every shard keeps every leaf and serves a proof for it.** Certified EVM execution, single spending and the wallet's secret are as in v1.1 §1.

**Unchanged.** Root consensus, the trust-base entries, the SDK token and proof formats, the signed mint, transfer and burn bytes, the redemption ID, segments and gap proofs, fees.

## 2. The fresh flag of `CERT_BATCH_V2`

The request stays `u8(2) || u8(flags) || u16(count) || claim…` at `0x0100`. `flags` is 0 or 1. Any other value is malformed, as every nonzero value is today.

- `flags = 0`: the imported-tip relation, byte for byte as today.
- `flags = 1`: the same relation with the lower bound raised. Let `g` be the genesis epoch and `T` the imported tip, both from the registry's common words in the call's state, and `lo = max(g, T − 1)` (`lo = g` when `T = g`). A seal of epoch `e` counts only if `lo ≤ e ≤ T`.

An epoch outside `[lo, T]` is not loaded: no entry word is read for it, and every seal that declares it makes the verdict false. It is never a malformed request and never a registry error. An epoch inside the range is loaded and validated as today, so a missing or malformed entry there is a registry error. Interval, quorum, folds, limits and the answer `abi.encode(uint256(2), bool)` don't change. The charge is the same function of the same dimensions; `E` counts the distinct declared epochs whether or not they are loaded.

The native and ERC20 bridge verifiers send `flags = 1` in every batch and every single-claim call. Other callers choose.

## 3. Block-hash history in the SealRegistry

### 3.1 Words

Fixed words are `F(name) = keccak256(UTF8("unicity.seal-registry/" || name))`, as for every other field.

| Word | Key | Meaning |
|---|---|---|
| count | `F("history.count")` | number of leaves appended, a uint64 in a word |
| branch `h`, `h = 0…31` | `keccak256(abi.encode(F("history.branch"), uint256(h)))` | the tree's frontier |
| epoch record `(e, 0)` | `keccak256(abi.encode(F("history.epoch"), uint256(e), uint256(0)))` | root stored when epoch `e` was installed |
| epoch record `(e, 1)` | `keccak256(abi.encode(F("history.epoch"), uint256(e), uint256(1)))` | count stored with it; zero means no record |

All are absent at genesis.

### 3.2 The tree

Depth 32. A node is `Kec(left || right)` over 64 bytes. The empty leaf is `Z[0]` = 32 zero bytes and `Z[h+1] = Kec(Z[h] || Z[h])`. Leaf `i` is the hash of EVM block `i`.

```text
append(x):                       // c = count
  require x != 0                 // ZeroParentHash()
  require c < 2^32 − 1           // HistoryFull()
  node = x
  for h = 0 … 31:
    if bit h of c is 0: branch[h] = node; break
    node = Kec(branch[h] || node)
  count = c + 1

root():                          // c = count
  node = Z[0]
  for h = 0 … 31:
    if bit h of c is 1: node = Kec(branch[h] || node)
    else:               node = Kec(node || Z[h])
  return node

contains(root, count, i, x, s[0…31]):
  if i >= count: return false
  node = x
  for h = 0 … 31:
    if bit h of i is 1: node = Kec(s[h] || node)
    else:               node = Kec(node || s[h])
  return node == root
```

An append reads at most 32 words, hashes at most 32 times and writes two words (one branch word and the count). The root reads and hashes 32 times. The limit of `2^32 − 1` leaves is 136 years at one block a second and is accepted.

### 3.3 `open`

`open` gets one more parameter, the last: `bytes32 parentHash`. The executing node passes the hash of the parent block, the same value it requires the header's parent hash to equal. That is an execution-client rule like the other projections of the root input; the contract checks only that the word is nonzero.

Effects, in this order inside `open`:

1. after the caller, initialization and phase checks: `append(parentHash)`;
2. the existing checks and effects, including the B1 update;
3. if the update installed one or more epochs: `r = root()`, and for each installed epoch `e` store `(e, 0) = r` and `(e, 1) = count`.

A revert anywhere reverts all of it, as today.

**Invariant.** In the state after `open` of block `b`, for every `b ≥ 1`: `count = b`, and leaf `i` is the hash of block `i` for every `i < b`. An epoch record therefore covers every block before the one that installed the epoch. The registry installs an epoch only in a block whose root origin is of that epoch, so every block certified under an earlier epoch is covered.

What guarantees it:

- **Genesis.** The genesis allocation holds no history word, so the count is zero. Block 0 runs no `open`. Block 1 is the first to run it, and its parent is the genesis block, so the first leaf is the hash of block 0.
- **One append per block, none without a block.** A block is valid only if `open` is its first execution and runs exactly once ([registry contract](f4a-seal-registry-contract.md) §6.4, §12); the phase word refuses a second `open` without a `finalize` between. No other caller can append. The node passes the hash it requires `header.parentHash` to equal, for a header whose number is the parent's plus one.
- **Rounds without a block.** A shard round that times out, a repeat certificate, a pause and the freeze at a handoff execute no block and so run no `open`. The count follows blocks, never shard rounds.
- **Blocks that don't become canonical.** The tree is ordinary contract state. A block that is built but not certified, or replaced, takes its append with it, because the next block builds on another parent state.
- **Replay and state import.** Replaying a block runs the same `open` with the same parent hash and must reach the same state root. A node started from a state snapshot has the words with the state.
- **Tracing and simulated calls.** They run on a copy and commit nothing. A call to `open` from any address but the system caller reverts. The parent hash is an argument and not the `BLOCKHASH` opcode, so the result doesn't depend on the block environment a path runs with.

**Why a counter and not the parent's number as an argument.** The node always knows the parent's number. But the registry holds no word that follows the block number (`round.authorized` is the shard round and may advance by more than one), so checking "one above the last appended" needs the last index stored. Once it is stored the argument adds nothing. The counter costs one word and about 5,000 gas of system gas a block.

### 3.4 Views

```solidity
function historyOf(uint64 epoch) external view returns (bytes32 root, uint64 count);
function blockInHistory(uint64 epoch, uint64 number, bytes32 blockHash, bytes32[32] calldata siblings)
    external view returns (bool);
```

`blockInHistory` is `contains` over the record of `epoch`. It returns false when there is no record or `number` is at or above its count, and reverts on no input the ABI decoder accepts. `siblings[h]` is the sibling at height `h`.

### 3.5 What else changes, and what doesn't

The runtime, its code hash, the `open` selector and the layout list of the artifact change, and with them the registry digest in the bridge pins. The system-gas allowance is fitted again on the new runtime. The B1 entry and member words, the update bytes the paired node proves, the record log and `finalize` don't change.

## 4. Receipt proofs

### 4.1 Containers

```text
v1 = [1, b(evmUC),   b(headerRLP), txIndex, logIndex, [b(nodeRLP)…]]     // as in v1.1 §5
v2 = [2, b(witness), b(headerRLP), txIndex, logIndex, [b(nodeRLP)…]]
witness = u64(epoch) || s[0] || … || s[31]                               // exactly 1,032 bytes
```

Bounds on header, indices and nodes are those of v1.1.

- The deposit proof inside the signed root reason `J` is always v1. Its witness, when one is used, is the **root level's allocation blob** of the flat evidence: empty, or exactly the 1,032 witness bytes. Any other length is refused.
- A receipt proof that travels by itself (the predecessor Progress of `run`, the Complete and Gap receipts of `redeemRecovered` and `advanceGaps`) is v1 or v2.

### 4.2 By path

Used for a v2 container, and for the deposit when the root allocation holds a witness. A path is allowed at any age.

1. Check the header exactly as v1.1 §5 does, except the two comparisons with the certificate.
2. `blockInHistory(epoch, header.number, Kec(headerRLP), s)` on the pinned registry must be true.
3. Prove the receipt under `header.receiptsRoot` and select the log as today.

The certificate bytes of a v1 deposit proof are then not parsed. No claim is formed: nothing is added to the batch, nothing is entered in the claim map, and a recovery RootMint carries one claim opening (the mint's) in place of two.

### 4.3 By certificate

As v1.1 §5, with `flags = 1`. A RootMint then carries two openings as today.

### 4.4 Refusals

The ordinary verifier refuses with `BadStep()`, the predecessor and settlement checks with `BadPredecessor()`, as for the receipt faults they have today. A wrong root allocation length is a framing fault of the level.

## 5. Wallet rules

**Before a return and before handing a token over.** Replace every aggregator proof older than the window, at every level, split parents included. One batch request goes to each shard the lineage touched. With up to eight shards the partition view puts all of them under one seal. With more there is no view: take one proof from each shard and the rest by that exact root, which gives one seal per shard. Signed bytes, leaf times, deadlines and the redemption ID never change. If a shard doesn't answer, wait; nothing else replaces its proof.

**Receiving.** Let `T` be the tip of the wallet's verified trust-base history, synchronized within its freshness window.

- Every aggregator seal, at every level, is of epoch `T` or `T − 1`.
- A receipt (deposit, segment seal, recovery event) is accepted by certificate under the same rule, or by path. For a path the wallet verifies an EVM certificate of epoch `T` or `T − 1`, the header it certifies, the account of the registry at `0xff…02` under that header's state root with the pinned runtime code hash, and the two epoch-record words under the account's storage root. It then runs `contains` itself.
- "Already paid" is taken only from vault state proven the same way, or from a segment chain that ends at such a state.

**Around a switch.** A seal of an epoch the EVM hasn't imported yet is refused there; the wallet waits for the import, as today. Proofs of the previous epoch keep counting until the next switch. After two switches a return reverts; the wallet replaces the proofs and resends. A recovery session in that state restarts.

## 6. Path RPC

For the node, specified here so wallets can be written against it:

```text
unicity_getBlockHistoryProofV1(blockNumber, epoch?) →
  { epoch, count, root, blockHash, siblings: [32 × DATA32] }
```

Without `epoch` the node picks the earliest recorded epoch whose count exceeds the block number. It answers from the block hashes it holds. An unknown block or no covering record is an error. The answer is untrusted: the caller checks it against the registry.

## 7. Wording for the yellowpaper

> **Fresh anchoring.** A relying party accepts a Unicity Seal by its signatures only when the seal's epoch is the newest it has authenticated or the one before. Older inclusion proofs are replaced by ordinary proofs under a recent seal (Proof Consolidation); the leaf and its reference time don't change. Data availability of the aggregation layer is assumed.
>
> **Source-chain history.** A bridge on an enshrined chain proves an old source-chain event against an append-only Merkle tree of that chain's block hashes kept in the chain's own state, with one stored root per epoch, and not against a certificate of the epoch in which the event happened.

## 8. Vectors and reference

The corpus `testvectors/nb2-fresh-history-v1` and the Go reference (`reference/sealregistry` for the flag, tree and views; `reference/nativebridge` for receipts by path, the packet version and the wallet rules) follow in the same pull request. Families: flag, tree (including the first blocks of a chain: genesis state, blocks 1 to 3 with every word, and proofs of blocks 0 to 2), receipt by path, recovery, wallet.
