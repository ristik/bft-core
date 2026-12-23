# Native bridge · recent certificates and deposit openings · candidate 1

**Draft for [#1702](https://github.com/ristik/bft-core/issues/1702). Waiting for the owner's decision on one stored hash per deposit. No activation or funding approval.**

The vault remembers what it locked. A sender renews the proofs of each spend before handing over a token. A recipient checks both the deposit and the history. An intact return retires the deposit entry. A split leaves the entry available to every child. Both ways to withdraw pay the same signed address through the same settlement rule.

## 1. Scope and precedence

This proposal covers native UCT in a fresh deployment. No change to consensus, UTB entries, B1, the released SDKs or existing vaults. No upgrade or migration. The words must and reject are normative for this candidate only. The [profile](../../testvectors/nb2-recent-v1/profile.json), [ABI](../../testvectors/nb2-recent-v1/abi.json) and [known answers](../../testvectors/nb2-recent-v1/README.md) belong together. Hash the exact profile file including final LF. A profile change requires new pins and vectors.

Baseline sources are bft-core `b31e09b861f80627ef52c60176fa12caa14a810c` and native-bridge-plugins [protocol](https://github.com/ristik/native-bridge-plugins/tree/9f642d07133bb3c46c7f6eccb2f5736cc8f74a10/protocol) (`interop.md`, `profile.json`, `abi.json`). Apply this document first, followed by the following surviving rules in order.

| Source | Retain |
|---|---|
| [v1.2 holder terms](nb2-continuation-v1.2-holder-terms.md) | All native admission, recipient, time, fee, journal, retry and restore rules. Quote the new calldata and gas. No ERC20 deployment here. |
| [Continuation v1.1](nb2-continuation-v1.1.md) | §1 primitives and Γ fields, §2 flat grammar and signed transitions except the root reason, §3 page tree, operation reads and cursor, §4 sparse maps and native batching, §5 imported-tip and native checks, §6 segments and common settlement, §§7–8 bounds, backup and qualification as amended below. Keep the framing clarification headed “A page index that prevents framing”. Replace old pins, receipts, continuation authority, events, byte budgets and §9 goldens. |
| [Base bridge](native-bridge-v2.md) and plug-in wire profile | Base §§3–5 primitives, deployment, secret journal, deposit and identity, §§8–10 payment and segment rules, §§11–14 compatible ABI, safety checks and errors. Keep plug-in SDK pins, native proof encoding, unlock ID restriction, accounting and gap layout. Flat grammar prevails over recursive lineage. |

No EVM receipt checker, proof, predecessor certificate, receipt role, receipt event transport or waiting for a certificate between recovery steps survives. A wallet still authenticates EVM **state**. Historical logs are untrusted reconstruction data.

### Identity

Use protocol 11, `w = u16(0x0103)` in NB2L and every packed call, and 19-field Γ from v1.1 §1 with config version **4** in place of 2. Keep the native `nb2-11` type and coin derivations, network, asset and split domains. Use a new vault address, ordinary verifier, recovery verifier, generation salt and authenticated manifest. `D = U(Γ)`. No alternate decoding. Here U is SHA-256, Kec is Ethereum Keccak-256, uW is W bits big-endian, `blob(x) = u32(len(x)) || x`. Tags, C, b and A follow v1.1. All labels are ASCII. Addresses occupy 20 bytes and hashes 32 unless ABI encoded.

```text
H(label, fields…) = Kec(Kec("UNICITY/NB2/CONT/1.3/" || label) || fields…)
G = H("GEN", freshSalt32, D)
P = H("PINS", release, u16(count), records…)
```

Recompute v1.1 §3 release, registry and records with this H. Keep roles 1, 3, 4, 5 and all transitive helpers starting at 256. Forbid role 2. Record 1 must match Γ. Pin native descriptors and addresses, registry layout and runtime, chain, genesis blocks, generation, vault and recovery runtime hashes, constructors and compiler settings in the authenticated deployment. Allocate addresses before construction. The ordinary verifier takes exact Γ from the vault. Bind recovery to Γ, G, P and the fixed vault. Bind the vault to the recovery address and runtime independently of Γ. Check code, binding and chain before delegation, reject changed dependencies or unavailable authority. No mutable proxy. Fixture identities are synthetic.

## 2. One deposit

The vault keeps slot 0 for A, 1–2 for alternating heads, 3–4 for tags, 5 for last seal height, 16–143 for the two ID buffers. Keep K=64, B=16, seal spacing from the manifest and

```text
A = (n << 200) | (c << 152) | (m << 144) | Q
key(n) = Kec(u256(n) || u256(6))
rho    = Kec(Kec("UNICITY_NB2_DEPOSIT_SECRET") || D || r)
F      = Kec(u256(originalValue) || rho || firstOwner42)
J      = tag(39051, [2, b(D), n, b(r)])
salt   = U(C(b("UNICITY_NB2_DEPOSIT_SALT"), b(D), n, b(r)))
id     = U(C(b(salt), network))
```

Use raw fixed widths for F, without offsets, lengths or padding on the owner. One vault serves one asset. The owner is the exact canonical signature predicate with a valid compressed key. Journal a new intent before funding and derive a fresh secret under base §5.1. Even an abandoned intent cannot be reused.

Under the common guard, check positive value, first owner, liability room, then counter room. Increment n from zero without wrap, admitting 1 through 2^56−1. Reject zero F or an occupied destination (`ZeroCommitment`, `DepositMismatch`). Store F at key(n), credit Q, emit the unchanged Deposited event, all atomically. Ordinary value transfers create no credit.

Root allocation is empty. Require canonical J, exact lengths D32 and r32, salt, root ID, network, type, one native coin and positive original amount within Qmax. Reconstruct F from the verified root mint. Carry n and F unchanged through every split. A receiver must open this slot. A payout must open it again even if a recovery finished earlier. No proof of the slot is embedded in the signed token. The general SDK continues to carry opaque J. A legacy bridge plug-in cannot accept this generation.

Keep v1.1 §2 source signatures, SID uniqueness, allocation sums, parent links, terminal return R and η exactly. An intact claim has one level, no split, the original ID and the whole original amount. Ordinary transfers preserve that ID. A singleton split is still a split. The verifier derives this fact. A submitter cannot supply it independently.

## 3. Recent authority

Let g be genesis. Read E once per ordinary evaluation or Start from the authenticated open registry's `qualityContext().rootEpoch` and require that it equals the imported tip. Fail closed during an inconsistent or unavailable import. The wallet independently establishes its current canonical tip and epoch E from a recent trusted checkpoint and authenticated successors. An offline peer, supplied UC or unauthenticated clock cannot choose E. A returning wallet must refresh its trust anchor before acting. This strengthens bridge admission only. Keep all [B1 imported-tip checks](b1-imported-tip.md).

For **each** root mint, intermediate transfer, split burn, child mint and return burn, require seal epoch e equal to E or (E > g and e = E−1). Test before unsigned subtraction. Also require the ordinary B1 interval, weighted quorum, shard, claim consistency, native path and membership checks. Never substitute shard epoch or leaf time for seal epoch. Preserve `t ≤ IR.timestamp` and `t < deadline` when present. The epoch window applies to the proof, with no age limit on the burn.

Before sending, renew every stale path and seal at the owning aggregator. A receiver verifies the entire held lineage under its own window, including ancestors, and the certified deposit opening below. A sender can carry the proof to an offline receiver who knows E and a suitable recent authenticated state. Refresh on handoff before accepting, forwarding or submitting. If overtaken, renew and retry with identical signed transactions, CD, t, deadlines, split allocations, burn and η. Retain the original evidence for any in-progress recovery.

### State proof and payment status

Extend the public gateway's `eth_getProof` with precisely this additional parameter form.

```text
[vault, [key(n)], {blockHash: block, requireCanonical: true}, {depositNonce: n}]
```

Use 0x-prefixed lowercase hex, 20-byte address, 32-byte key and block hash, and a minimal unsigned JSON-RPC hex **string** for n in the deposit range. One key and one hint only, exact object members. Every gateway layer recomputes the key and checks the vault at this canonical block under the existing pinned/registered role policy. Distinguish the existing factory address-list hint. Keep the existing request, result, role lookup and heavy rate limits. Malformed or unauthorized requests receive 400, throttling 429, unavailable canonical authority 503. Strip the hint only at the final execution boundary. Return the ordinary EIP-1186 result unchanged. No general slot access.

Use the same block for the role, account and storage proofs. Authenticate the canonical Cancun header as in v1.1 §5 with witness zero of the certified child companion or equivalent already authenticated UC. Require recent authority, configured EVM shard, IR block hash and state root. Verify canonical MPT paths at Kec(vault20) then Kec(key32), exact account fields including pinned code hash, storage root, requested key and canonical RLP scalar. Reject extra or missing nodes, wrong block, mismatched response or absent/zero/different F. Apply identically to sender-supplied proofs. Use the existing fixed slot proofs for accounting, heads and live IDs at one certified block.

Before burning, sign a = c from authenticated A with head h[c] or use a = 0 and genesis. Reconcile payment against recent authenticated vault state. Accept **paid** only for exact η at a live position, or in a complete verified chain of consecutive SegmentSealed records containing that payment and ending at a certified vault head. Check domain, vault, indices, strict order, 32K bytes, circular roots and every head link from a known anchor. A matching historical event signature alone, an absent deposit word or incomplete history leaves payment unresolved. Preserve the burn, retry and follow v1.2 payer consent. Never abandon the principal on a timeout.

## 4. One statement, two routes

The ordinary verifier reads flat evidence in order. It returns **exactly 288 bytes**. The first six ABI words retain their meanings. The last three carry facts from the verified mint and lineage.

```text
V = abi.encode(bytes32 D, bytes32 eta, uint64 a, bytes32 asset, address payee,
               uint256 amount, uint64 n, bytes32 F, bool intact)
```

All external functions, returns, errors and event signatures are in the candidate ABI. Its indexed count denotes the first that many arguments. Require canonical ABI including offsets, zero padding, narrow integers, boolean, lengths and exact consumption. Keep the existing function argument order, change the verifier result size and add recovery as below. In particular `verifyReturn(bytes,bytes)` keeps its selector even though its result changed. Check the generation and pinned runtime too.

### Authenticated continuation

Let caller be the immediate external sender to recovery or the vault. Each address controls exactly one replaceable recovery word in the pinned recovery contract. `checkpoint(address)` returns that word. No caller-supplied delegate, mutable pointer or contract upgrade. At each successful step write once, after all checks. Zero means absent and a zero digest is refused.

```text
slot       = Kec(u256(caller) || u256(0))
header     = w || u64(N) || Rpage || u64(E)                          50
S          = H("SESSION", w, u64(chainId), G, D, vault, recovery,
               recoveryRuntimeHash, P, caller, u64(N), Rpage, u64(E))
digest     = H("CHECKPOINT", S, u8(kind), opening)
Progress   = cursor290 || u64(n) || F || u8(intact)                331   kind 0
Complete   = u64(seq) || V                                         296   kind 1
Gap        = u64(seq) || V || u64(next) || head                    336   kind 2
```

N counts every byte of NB2L evidence. Use the complete v1.1 §3 page tree, padding and paths with the new H. Start requires the supplied E equal the live E. Even the evidence on unopened pages is fixed at that point. On Resume and gap updates reconstruct S and verify the exact previous digest in the caller's slot. At settlement the vault recomputes S for its own caller, checks the pinned recovery code and uses a static read of `checkpoint(caller)` with exactly one nonzero return word. Require equality to the digest for this opening. Recheck the epoch window of each newly read seal against **initial E**, even after several handoffs. B1 still validates under the installed history at execution. A witness signed later cannot be spliced into a fixed page root.

```text
run(bytes) payload =
  header || u8(mode) || [Progress if mode=1] ||
  u8(pageCount) || pages || u8(opCount) || operations
operation = u8(opcode) || sidOpening || claimOpening
```

Mode 0 starts from the prelude and empty maps, replacing any previous session only upon success. Mode 1 resumes. Use §3 cursor bytes in order (phase, seq, pos, levelsLeft, transfersLeft, seenRoot, claimRoot, owner, state, tokenID, amount, parentLink, parentManifest). Apply the v1.1 phase rules. Start executes at least RootMint. Set n and F there, and set intact to one iff the prelude contains exactly one level. Retain all three across cursors. At completion enforce the intact predicate of §2 on the verified terminal lineage. No held token can complete. Require exact page coverage, operation ordering and discharge of all checks before Complete.

Use v1.1 §4 sparse and batch rules with **one** aggregator claim per source, including RootMint. No deposit or predecessor claim. The claim cache resets per call. Increment seq per successful update starting at 1. Emit exactly one `Checkpoint13(bytes32 indexed S,address indexed caller,uint8 kind,uint64 seq,bytes32 digest)`. Events aid recovery only. Backup the evidence, initial E, openings, position and map witnesses or their reconstruction inputs before sending. After a crash reconcile against the live word. Resume indefinitely, or start again from renewed evidence. Serialize sessions per address. Another payer can start independently. A completed or abandoned word remains reusable. No deletion on settlement.

### Gap continuation and settlement

```text
advanceGaps(bytes) and redeemRecovered(bytes) payload =
  header || u8(kind) || opening || u16(count) || [startHead] || gapBytes
```

Only Complete and Gap are legal here. Include startHead32 iff kind=1 and count>0. Start at a for Complete or next for Gap. Enforce a ≤ next < 2^48. Fold exactly count consecutive 257-byte proofs under v1.1 §6. Advance requires 1…1024, increments seq, stores Gap with the new cursor and head, and moves no funds. Recovered settlement allows 0…1024 and leaves the recovery word unchanged. Require endpoint e = c or c−1 when c>0. Compare every positive fold and **every Gap**, even with zero suffix, to the stored head at e. Only a suffix-free Complete with a=e is headless. Keep the direct history format (empty or 32-byte head and one or more gap proofs).

**Error order.** Stop at the first failing stage. Use these rules in place of receipt errors.

1. Enter the shared guard for custody calls. Reject malformed cold framing or limits with BadPacket, including version, mode, kind, page index outside N, opcode grammar, lengths and trailing bytes. Reject wrong deployment with BadConfig. On Start check E (EpochWindow). For other cold calls authenticate the predecessor first (BadPredecessor), including caller, context, cursor, seq, verdict, digest and canonical opening. An untrusted opening is never a substitute for slot equality.
2. On run, authenticate page order and paths (BadPage). Read operations in order. Missing required pages and leftover pages are BadPage. Evidence syntax, phase, bounds, signatures, source, native and semantic failures are BadStep. Use BadOpening for a false sparse opening. For a decoded seal perform the window check before authority verification (EpochWindow). Check counter overflow (BadStep) and zero output digest (ZeroCommitment). The ordinary relation uses the same evidence errors. Caller-visible direct failures wrap verifier reverts up to 1,024 bytes in VerifierRefused, with oversized or malformed results mapped to VerifierBadReturn.
3. For direct settlement start with history length (BadHistoryLength). For both payouts reject a>c (FutureIndex), overflow (BadStep) or stale endpoint (StaleEndpoint). For all folds reject bad proof at its local index (BadGapProof) then a wrong required head (ChainMismatch). Scan current positions and, for e=c−1, all previous positions (AlreadyPaid). Direct calls now verify and compare claimed η and a (ClaimMismatch).
4. Check D, asset, nonzero non-vault recipient and positive amount in order. Require 1 ≤ n ≤ deposit counter and live slot = F ≠ 0 (DepositMismatch), then amount ≤ Q (LiabilityUnderflow). Under the guard insert η and tag, debit Q, clear key(n) iff intact and emit Paid. On rollover retain segment counter and spacing checks, sorting, commitment, event and rotation. Send exactly amount to the signed address. PayoutFailed reverts all effects including deletion and logs. A rejecting inner reentrant call cannot modify state. Every failure leaves pre-call custody and checkpoint state intact.

The same burn always yields the same η. A previous payment lies either in a live scanned buffer or in a segment for which strict absence cannot be shown. An intact payout also consumes the only opening, including for competing completed sessions. Certified single spending means the original root can end in a split or a return only once. A split consumes it before any child exists. Exact allocation sums conserve value, and no child, even the last or only child, can erase sibling backing. No per-child tally is needed. A later deposit with the same owner and even the same rho has a fresh nonce, storage key, salt and mint ID. It cannot restore the old opening.

## 5. Bounds and release gates

J is 74…82 bytes (including its tag). At maximum, the root M uses 274 bytes including the nine-byte deadline and an 18-byte native amount. The prelude and first level header use at most 14 + 12 + 274 + 40,960 = 41,260 bytes, at most 11 pages from offset zero. A child header uses at most 12 + 20,480 + 512 + 40,960 = 61,964 bytes. Keep v1.1 §7 child, pair, UC, path, batch and depth limits. Require 1…32 pages, 1…16 operations and at most 16 claim occurrences per run. Each path is at most 8,224 bytes before mode and old value. Independent maxima do not guarantee joint fit. For all three cold calls require `68 + 32 ceil(payloadBytes / 32) ≤ 393216`. Complete and Gap bases are 349 and 389 payload bytes. Add the optional head and 257 per proof. Keep whole signed envelope, measured qualification, recipient, fees and admission under v1.2. No old gas calibration authorizes a burn here.

A trusted current and previous committee and a recent independent wallet anchor remain assumptions. Lost aggregator leaves, missing segment history, censorship and insufficient budget can delay settlement indefinitely. No expiry cures missing data.

Before funding, run a real Go aggregator with one shard. Record signed mint, spend and burn, original leaf bytes, times, saved proofs and owning state IDs. Leave the shard idle through two root handoffs and eviction of the old view. Request `get_inclusion_proofs.v1` with those IDs and no root before and after a disk restart. No resubmission. Record E, seal epochs and verification outcomes. Require unchanged leaves and deadline results, successful B1 verification and a current or previous seal. The saved proofs must still verify historically and fail the window alone. Failure blocks funding.

Require independent consumer replay, fresh compiler size checks (24,576 bytes per runtime), cold and warm gas including refund limits, and full native immediate and recovered transactions before adopting the profile. No gas saving is asserted by these fixtures.
