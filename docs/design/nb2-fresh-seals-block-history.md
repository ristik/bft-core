# Native bridge: fresh seals and the block-hash history

**Specification for the next bridge generation · issue [#1702](https://github.com/ristik/bft-core/issues/1702).** Bridge protocol version **11**. Flat evidence and continuation packets use `w = u16(0x0102)`. This document amends [NB2 continuation v1.1](nb2-continuation-v1.1.md) (§2 root allocation, §3 opcodes and RootMint openings, §4 claim map, §5 authority and receipt proof, §7 limits), [B1 admission at the imported tip](b1-imported-tip.md) (one flag) and the [SealRegistry contract](f4a-seal-registry-contract.md) (`open` calldata, layout words, two views). Everything they say and this document doesn't mention stays. The deployed bridge profile commits to the bytes of those three documents, so they are not edited; this one names the clauses it replaces. Notation is that of v1.1 §1.

## 1. What it closes

Whoever later holds a quorum of the keys of a retired root committee can sign a seal for a round inside that committee's interval over a state that never existed. Today the bridge verifiers accept such a seal at any age. Two rules close this.

1. **Fresh seals.** A certificate counts by its signatures only if its seal is of the newest root epoch the verifier knows or the one before. A holder replaces older aggregator proofs by fresh ones before a return or a hand-over.
2. **Block-hash history.** An EVM receipt may instead be proven against the chain's own block hashes, which the SealRegistry accumulates, with no certificate at all. The deposit receipt needs this: it is signed into the mint and can't be replaced.

**Assumptions.** The current root committee and the previous one have an honest quorum. The previous epoch counts without a time limit. **Aggregator data availability is assumed: every shard keeps every leaf and serves a proof for it.** Certified EVM execution, single spending and the wallet's secret are as in v1.1 §1.

The genesis allocation is trusted, and for the registry that includes that it holds no block-history word (§3.1).

**Unchanged.** Root consensus, the trust-base entries, the SDK token and proof formats, the signed mint, transfer and burn bytes, the redemption ID, segments and gap proofs, fees.

## 2. The fresh flag of `CERT_BATCH_V2`

The request stays `u8(2) || u8(flags) || u16(count) || claim…` at `0x0100`. `flags` is 0 or 1. Any other value is malformed, as every nonzero value is today.

- `flags = 0`: the imported-tip relation, byte for byte as today.
- `flags = 1`: the same relation with the lower bound raised. Let `g` be the genesis epoch (`b1.genesisEpoch`) and `T` the imported tip (`b1.importedTipEpoch`), both read from the registry in the call's state, and `lo = max(g, T − 1)` (`lo = g` when `T = g`). A seal of epoch `e` counts only if `lo ≤ e ≤ T`.

An epoch outside `[lo, T]` is not loaded: no entry word is read for it, and every seal that declares it makes the verdict false. It is never a malformed request and never a registry error. An epoch inside the range is loaded and validated as today, so a missing or malformed entry there is a registry error. Interval, quorum, folds, limits and the answer `abi.encode(uint256(2), bool)` don't change. The charge is the same function of the same dimensions; `E` counts the distinct declared epochs whether or not they are loaded.

The native and ERC20 bridge verifiers send `flags = 1` in every batch and every single-claim call. Other callers choose.

## 3. Block-hash history in the SealRegistry

### 3.1 Words

Fixed words are `F(name) = keccak256(UTF8("unicity.seal-registry/" || name))`. This is the prefix the deployed contract uses for every field and the valid one; §4.1 of the registry document still shows `unicity.seal-registry.v1/`.

| Word | Key | Meaning |
|---|---|---|
| count | `F("history.count")` | number of leaves appended, a uint64 in a word |
| branch `h`, `h = 0…31` | `keccak256(abi.encode(F("history.branch"), uint256(h)))` | the tree's frontier |
| epoch record `(e, 0)` | `keccak256(abi.encode(F("history.epoch"), uint256(e), uint256(0)))` | root stored when epoch `e` was installed |
| epoch record `(e, 1)` | `keccak256(abi.encode(F("history.epoch"), uint256(e), uint256(1)))` | count stored with it; zero means no record |

All are absent at genesis. This matters most for the epoch records: `blockInHistory` believes a record that is there, so one that came with the genesis allocation would prove blocks that never existed, until its epoch is installed or for good. Whoever trusts the genesis trusts that there is none. The check is exact and already in place: a bft-core node, and the genesis tool's verification, build the registry's account again from the root genesis and the profile and refuse an allocation whose code or storage differs in any word.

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

`open` gets one more parameter, the last: `bytes32 parentHash`.

```solidity
function open(
    uint64 n, uint64 rootRound, uint64 rootEpoch, uint64 timestamp,
    bytes32 treeRoot, bytes32 originIdentity, bytes32 trHash, bytes32 shardConfHash,
    uint64 certifiedRound, uint64 certEpoch, uint64 authEpoch,
    bytes32 stateHash, bool hasBlockHash, bytes32 blockHash, bytes32 inputCommitment,
    uint64 transitionCount, bytes32 bodyID, bytes32 genesisID, bytes32 frozenID,
    bytes32 commitID, bytes32 frozenParent, bytes32 successorTR, bytes32 activeConfHash,
    AssignmentProjection calldata assignment, B1Update calldata update,
    bytes32 parentHash
) external;
```

The canonical type string is the current one with `,bytes32` before the closing parenthesis:

```text
open(uint64,uint64,uint64,uint64,bytes32,bytes32,bytes32,bytes32,uint64,uint64,uint64,bytes32,bool,bytes32,bytes32,uint64,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,(uint64,uint64,bytes32,uint64,uint64,bytes32,uint64,bytes32,bytes32),(uint64,bool,uint64,(uint64,uint64,bytes32,bytes32,uint64,bool,uint64,uint64,bytes32,(uint64,bytes32[4],bytes32[2],uint64)[])[]),bytes32)
```

Its selector is `0xc9e67fac` (today `0x724236c0`). `update` is the only dynamic parameter, so the added word changes its offset. The head has 34 words: words 0 to 22 are the scalars, 23 to 31 the nine static words of `assignment`, word 32 the offset of `update`, now `0x440` where it was `0x420`, and word 33 is `parentHash`. A golden calldata vector fixes this (§8).

The executing node passes the hash of the parent block, the same value it requires the header's parent hash to equal. That is an execution-client rule like the other projections of the root input; the contract checks only that the word is nonzero.

Effects, in this order inside `open`:

1. after the caller, initialization and phase checks: `append(parentHash)`;
2. the existing checks and effects, including the B1 update;
3. if the update installed one or more epochs: `r = root()`, and for each installed epoch `e` store `(e, 0) = r` and `(e, 1) = count`.

A revert anywhere reverts all of it, as today.

**Invariant.** In the state after `open` of block `b`, for every `b ≥ 1`: `count = b`, and leaf `i` is the hash of block `i` for every `i < b`. An epoch record therefore covers every block before the one that installed the epoch. The registry installs an epoch only in a block whose root origin is of that epoch or a later one (when one block installs two or more epochs, only the last is the origin's), so every block certified under an earlier epoch is covered.

What guarantees it:

- **Genesis.** The genesis allocation holds no history word, so the count is zero. Block 0 runs no `open`. Block 1 is the first to run it, and its parent is the genesis block, so the first leaf is the hash of block 0.
- **One append per block, none without a block.** A block is valid only if `open` is its first execution and runs exactly once ([registry contract](f4a-seal-registry-contract.md) §6.4, §12); the phase word refuses a second `open` without a `finalize` between. No other caller can append. The node passes the hash it requires `header.parentHash` to equal, for a header whose number is the parent's plus one.
- **Rounds without a block.** A shard round that times out, a repeat certificate, a pause and the freeze at a handoff execute no block and so run no `open`. The count follows blocks, never shard rounds.
- **Blocks that don't become canonical.** The tree is ordinary contract state. A block that is built but not certified, or replaced, takes its append with it, because the next block builds on another parent state.
- **Replay and state import.** Replaying a block runs the same `open` with the same parent hash and must reach the same state root. A node started from a state snapshot has the words with the state.
- **Tracing and simulated calls.** They run on a copy and commit nothing. A call to `open` from any address but the system caller reverts. The parent hash is an argument and not the `BLOCKHASH` opcode, so the result doesn't depend on the block environment a path runs with.

**Client check.** After `open` the executing client reads `history.count` and requires it to equal the parent's block number plus one, next to its existing checks of the stored round, the outcome commitment and the phase. If it doesn't, the block is invalid, as when one of those checks fails. A broken invariant could not get a wrong header accepted, because every leaf is a real parent hash and the index comes from the number inside the hashed header. But it would refuse valid paths silently and for good, so the check makes it show at the first block.

**Why a counter and not the parent's number as an argument.** The node always knows the parent's number. But the registry holds no word that follows the block number (`round.authorized` is the shard round and may advance by more than one), so checking "one above the last appended" needs the last index stored. Once it is stored the argument adds nothing. The counter costs one word, written once a block.

### 3.4 Views

```solidity
function historyOf(uint64 epoch) external view returns (bytes32 root, uint64 count);
function blockInHistory(uint64 epoch, uint64 number, bytes32 blockHash, bytes32[32] calldata siblings)
    external view returns (bool);
```

`blockInHistory` is `contains` over the record of `epoch`. It returns false when there is no record or `number` is at or above its count, and reverts on no input the ABI decoder accepts. `siblings[h]` is the sibling at height `h`.

### 3.5 What else changes, and what doesn't

The runtime, its code hash, the `open` selector and the layout list of the artifact change, and with them the registry digest in the bridge pins. The system-gas allowance is fitted again on the new runtime (below). The B1 entry and member words, the update bytes the paired node proves, the record log and `finalize` don't change.

Extra system gas of a block, measured with the new runtime (code hash `0x0907f0e1…3257`) against the old one at Cancun prices, `open` and `finalize` together:

| Block | Extra gas |
|---|---|
| average of 4,096 blocks after 2^20 leaves | 10,464 |
| dearest append, at 2^31 − 1 leaves | 101,612 |
| dearest append with one epoch installed | 156,264 |
| dearest append with two epochs installed | 202,690 |

For this runtime the allowance beside the entries' own writes becomes 1,350,000 + 300,000 for each epoch an update can install (before: 1,150,000 + 250,000).

## 4. Receipt proofs

This section holds for the native verifier and recovery and, unchanged and with the same `w`, for the ERC20 verifier and recovery.

### 4.1 Containers

```text
v1 = [1, b(evmUC),   b(headerRLP), txIndex, logIndex, [b(nodeRLP)…]]     // as in v1.1 §5
v2 = [2, b(witness), b(headerRLP), txIndex, logIndex, [b(nodeRLP)…]]
witness = u64(epoch) || s[0] || … || s[31]                               // exactly 1,032 bytes
```

Bounds on header, indices and nodes are those of v1.1.

- The deposit proof inside the signed root reason `J` is always v1. Its witness, when one is used, is the **root level's allocation blob** of the flat evidence: empty, or exactly the 1,032 witness bytes. Any other length is `BadStep()`, decided from the blob's four-byte length prefix before a byte of its payload is read.
- A receipt proof that travels by itself (the predecessor Progress of `run`, the Complete and Gap receipts of `redeemRecovered` and `advanceGaps`) is v1 or v2.

### 4.2 By path

Used for a v2 container, and for the deposit when the root allocation holds a witness. A path is allowed at any age.

1. Check the header exactly as v1.1 §5 does, except the two comparisons with the certificate.
2. `blockInHistory(epoch, header.number, Kec(headerRLP), s)` on the pinned registry must be true.
3. Prove the receipt under `header.receiptsRoot` and select the log as today.

The certificate field of a v1 deposit proof must still be a byte string of at most 16,384 bytes, as today; its content is not parsed. No claim is formed: nothing is added to the batch and nothing is entered in the claim map. In `run` the root mint then uses opcode 4 (§4.4).

### 4.3 By certificate

As v1.1 §5, with `flags = 1`. In `run` the root mint uses opcode 1 with two openings, as today.

### 4.4 Opcodes of `run`

v1.1 §3 frames the whole packet before any page is authenticated, and the opcode alone says how many claim openings follow. So the path gets an opcode of its own.

| Opcode | Operation | Claim openings after the SID opening | Root allocation |
|---|---|---|---|
| 1 | RootMint by certificate | two, deposit then mint | length 0 |
| 2 | ChildMint | one | |
| 3 | Transfer | one | |
| 4 | RootMint by path | one, the mint's | length 1,032 |

Opcode 4 consumes one certified source like opcode 1 and is valid in phase 1 only, where opcode 1 is. Opcode 0 and opcodes above 4 are `BadPacket()` at framing, as unknown opcodes are today. An opcode that doesn't match the phase, or a root opcode that doesn't match the allocation length, is `BadStep()`. The match with the length is judged where the length is (§4.5).

### 4.5 Refusals

- **Ordinary verifier.** Every fault of the deposit receipt, by either route, and a root allocation of another length: `BadStep()`.
- **`run`.** The same faults of the root mint, and an opcode that doesn't match the allocation: `BadStep()`. A fault of the predecessor receipt, v1 or v2: `BadPredecessor()`.
- **`redeemRecovered` and `advanceGaps`.** A fault of their receipt, v1 or v2: `BadPredecessor()`.

The allocation length, and in `run` whether it matches the opcode, are judged on the length prefix, before anything after it is read. So a page that is missing behind a wrong or mismatched length never turns the refusal into `BadPage()`.

### 4.6 Limits (v1.1 §7)

- Mint object: the root allocation has length 0 or 1,032 (was 0).
- `run`: one maximal root operation including the prelude spans at most 108,066 bytes (was 107,034). It still fits 28 pages.

Every other limit of v1.1 §7 stays.

## 5. Wallet rules

**Before a return and before handing a token over.** Replace every aggregator proof older than the window, at every level, split parents included; for a return, replace every proof that isn't of the current epoch. One batch request goes to each shard the lineage touched. With up to eight shards the partition view puts all of them under one seal. With more there is no view: take one proof from each shard and the rest by that exact root, which gives one seal per shard. Signed bytes, leaf times, deadlines and the redemption ID never change. If a shard doesn't answer, wait; nothing else replaces its proof.

**Receiving.** Let `T` be the tip of the wallet's verified trust-base history, synchronized within its freshness window.

- Every aggregator seal, at every level, is of epoch `T` or `T − 1`.
- A receipt (deposit, segment seal, recovery event) is accepted by certificate under the same rule, or by path. For a path the wallet verifies an EVM certificate of epoch `T` or `T − 1` for the configured network, EVM partition and shard, the header it certifies, the account of the registry at `0xff…02` under that header's state root with the pinned runtime code hash, and the two epoch-record words under the account's storage root. It then runs `contains` itself.
- "Already paid" is taken only from vault state proven the same way, or from a segment chain that ends at such a state.

**Around a switch.** A seal of an epoch the EVM hasn't imported yet is refused there; the wallet waits for the import, as today. A proof of epoch `e` counts on the EVM while its imported tip is `e` or `e + 1`. A return whose proofs are all of the current tip's epoch survives one switch; with a proof of the previous epoch it reverts at the next one. So the wallet uses proofs of the current epoch for a return. The tip can also advance by two or more epochs in one block. Then every proof of the two epochs that counted before stops counting at once, also for a return in flight. In both cases the wallet reads the imported tip, replaces the proofs and resends; the redemption ID doesn't change. A recovery session in that state restarts. The wallet applies the same to its own `T`: after its history advances by two or more epochs, nothing it verified under the older epochs counts for a new acceptance.

## 6. Path RPC

For the node, specified here so wallets can be written against it:

```text
unicity_getBlockHistoryProofV1(blockNumber, epoch?) →
  { epoch, count, root, blockHash, siblings: [32 × DATA32] }
```

Without `epoch` the node picks the earliest recorded epoch whose count exceeds the block number. An unknown block or no covering record is an error (−32603). `blockNumber` and `epoch` are JSON numbers or hex quantities; `epoch` and `count` in the answer are JSON numbers. The answer is untrusted: the caller checks it against the registry.

A path is made from the hashes of all blocks the record covers, back to block 0, and not only from those around the requested block. So a node that started from a checkpoint and lacks the earlier blocks can't answer, and says so with an error; asking it again doesn't help. The wallet needs a node or an archive with the full history. The registry doesn't depend on this: its frontier words are part of the checkpoint's state, so such a node executes and checks every `open` like any other.

The first query after a node starts hashes the whole chain, which can take a while. The node does this in the background and meanwhile answers at once with JSON-RPC error −32002, which means "not ready yet, retry". It is a temporary state, so the caller must be able to tell it from the lasting errors above; the wallet waits and asks again, or asks another node.

## 7. Wording for the yellowpaper

> **Fresh anchoring.** A relying party accepts a Unicity Seal by its signatures only when the seal's epoch is the newest it has authenticated or the one before. Older inclusion proofs are replaced by ordinary proofs under a recent seal (Proof Consolidation); the leaf and its reference time don't change. Data availability of the aggregation layer is assumed.
>
> **Source-chain history.** A bridge on an enshrined chain proves an old source-chain event against an append-only Merkle tree of that chain's block hashes kept in the chain's own state, with one stored root per epoch, and not against a certificate of the epoch in which the event happened.

## 8. Vectors and reference

The corpus `testvectors/nb2-fresh-history-v1` and the Go reference (`reference/sealregistry` for the flag, tree and views; `reference/nativebridge` for receipts by path, the packet version and the wallet rules) come with this document. Families: flag, tree (including the first blocks of a chain: genesis state, blocks 1 to 3 with every word, and proofs of blocks 0 to 2; the golden `open` calldata with selector, the offset of `update` and `parentHash`; two or more epochs installed in one block; the client's count check), receipt by path, recovery (opcode 4 with one opening, opcode and allocation mismatched both ways, opcode 4 outside phase 1, a wrong allocation length with its payload page missing, a mismatched opcode with a later page missing), wallet (including a tip that advances by two or more epochs), and the v1.1 transcripts once more with version 0x0102.
