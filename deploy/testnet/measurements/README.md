# Sixteen-seat PoS hook measurement

## Stake values

Contracts #162 (`b2df2a9777fd7ea06d816720a5c84c6331e70a45`) lets the Foundation change the minimum bond
and voting limit. Genesis now includes QualityLimits and SelectionCore.
The reviewed runtimes come from the standalone genesis scripts in a clean
checkout. Ureth (`97e10e2c4a06e9db73ab34c44e5e0908b5e1ed36`) carries the new fixtures and gas requirements.

We ran `vr_hook_measurement` twice per build. Each pair matched byte for
byte. The full batches and election gas pins stay the same. The boundary
and combined reservations change the record gas pins.

| Build | Boundary | Combined | M_H | HookRecordGas |
|---|---:|---:|---:|---:|
| poa | 18,317,167 | 68,094,891 | 70,612,573 | 2,758,304 |
| pos | 20,274,421 | 60,265,802 | 63,907,683 | 4,992,788 |
| pos-standing | 20,327,280 | 101,317,427 | 101,317,427 | 7,915,424 |

## Timing record

Contracts #161 (`f0520a8b219e7fe9318b272edf010866cd8de155`) lets the
Foundation change the round and block timings. The registry and its
governance, repair and records facets change. Ureth #169
(`a8858af68ddb3f0d4bd23456bf5d0de0cec41bc0`) accepts the result for a
timing record in a block whose ordinary election is not due and carries
the new hook fixtures.

We ran `vr_hook_measurement` twice for each of the three builds on the
new fixtures. Both runs gave the same bytes. The records, boundary and
election figures rise by less than 0.06 %. The election gas pins stay.
Cargo.lock, the receipt rule and the issuer calibrations are unchanged.

## One pending removal per member

Contracts #158 (`caac919c131605ee985bb60b2caea84fb63dee25`) changes
the governance facet's queue check. Ureth #167
(`0051cf6c2acaebda27e3e806ffa01eae99211c94`) refreshes the three fixtures
and their test pins. In each registry runtime the only change is the
embedded governance facet hash. The other accounts, storage and scenarios
are identical. Neither records delivery nor election calls queue.

The measurement files name the new registry hashes and fixture digests.
The gas figures, including the independent PoS measurements, carry over
from the returned-removal runs below. The pinned envelope tests replay
each scenario on the new fixtures. The execution code, Cargo.lock and
issuer calibrations are unchanged.

## Returned removals

The joint contracts revision `3719c89cd8bbffd77577fbe80d8b1750723b2372` uses the
registry and records runtimes from contracts #155. Ureth #167
(`f7344e86ef5e0aa69929a49a041374c697b60a57`) pins the same three
hook fixtures and updates their test bounds. The fixture bytes match the
joint revision. The execution code and Cargo.lock are unchanged.

We ran `vr_hook_measurement` for PoA, PoS16 and PoS16 with standing
consent. The records path now returns bound removals to Scheduled after
recovery. The measured record batch requirements are 70,610,646,
63,905,756 and 101,310,241 gas respectively. Both PoS builds used
PosElectionAdapter `0xb71347140923caa2174ef394f62d4d2873f6728f9205105486c3767469176bf0`.
The independent PoS runs reproduced the recorded files byte for byte.
The election limits, governed budget and issuer calibrations carry over.
The selection order changes in the PoS contracts, outside the measured
registry hook.

## Regen13 governed execution

The regen13 tag pins ureth
`4deacd8dc3fac2c89dc415ac67b32b2d83af75dc` and governed contracts
`6504a1a722052d053cd96e7a2025d47522ed55e6`. The original three VR
measurements used the fixtures from
`c3962a906e79e7d3933e0c2acf5cd412f8e92f93`. Each recorded SHA-256
matches the fixture in both release checkouts.

After that tag, the package moved to ureth
`33926ff1b7fd0f67c093a94aef5bb88abbb96ab3` for the restart CPU fix.
The download change leaves the execution rules and measured fixtures
unchanged. The forwarding test feature stays off in release builds.

The portable build paired ureth `d5ab7e4dda2e4766f1605602cf90d5c04ba8ac6d`
with governed contracts `aca1eb3ae3a81a239e1a3123de3ef295c6aa4236`.
Ureth #156 enables portable blst through Cargo features. The lockfile,
execution rules and measured hook fixtures are unchanged. The two issuer
calibrations retain their measured bounds and name the new ureth commit.
The shard time reference changes the shared closure fixture and requires
a fresh genesis.

The #1822 package paired ureth `529f8002635e9c9f8c21bcc35c467cb8b0299f23`
with governed contracts `92e3781ddb95d532010dc13edb541b18bcc5167e`.
Ureth #157 updates the shared quality vectors and the manifest hash asserted
by their test. The contracts revision updates the native closure fixture and
its cross-repository reference. Neither change affects the measured code or
hook fixtures. Both issuer calibrations retain their bounds under the new
ureth revision. Use a fresh genesis with the new root order.

The separate 16-seat governed replay used contracts
`bb454dce47cf2a0c0e023834eece72e1161e902c` and ureth
`674d2143835ae182a70ed5e39b9ff78407bf4312`. The tag preserves the
same production contract sources and the same ureth tree.

## Lost and departing members in the election

The package pairs contracts `74af15a94b28d346f8b6b03b089044282da79ea8`
with ureth `95eba8b6f0d3a1c7248ab8f68c62a6725a9a0616`. Three quality
facets, the selection engine and the reader have new code. The adapter is
the same, so the hook measurements and the table below still apply. The
costliest cold election entry in the contract suite needs 34,430,309 gas,
well inside the 96,000,000 of the governed profile. The bridge contracts
did not change and keep their own pin and measurements. Use a fresh
genesis.

## Block-hash history in the SealRegistry

The package pairs contracts `edc51f19be6b8ccd86b2e3d69e67e90f559447af`
with ureth `95eba8b6f0d3a1c7248ab8f68c62a6725a9a0616`. The governed
SealRegistry is now
`0x0907f0e1f8657d243b055053d2200fd3703cb450900f9cbffe15ab32b3653257`.
Every `open` also stores the parent block's hash, so the allowance beside
the entries' own writes is 1,350,000 + 300,000 for each epoch an update
can install. With two epochs the governed envelope needs 251,252,168 gas,
so 256,000,000 stays. The validator registry contracts and the hook
fixtures did not change, so the table below still applies. Both issuer
measurements still apply: a certificate batch without the new flag runs
and costs as before. Use a fresh genesis.

## Counted members in service evidence

The package pairs contracts `39eba7fb235c0d7fa5590c571d3aa58bf16c5f2e`
with ureth `9137a57125fc2982d33683fa57711be46d75df36`. The service
evidence has a new field, so the four quality facets, the selection
engine, the reader, the election and its adapter have new code. The
adapter is now
`0xb71347140923caa2174ef394f62d4d2873f6728f9205105486c3767469176bf0`.
Both PoS builds were measured twice again with that hash. Only the hash
changed, so the table below still applies. The costliest 16-seat cold
replay now needs 62,985,663 election gas instead of 62,990,335, so the
budgets stay. Both issuer measurements still apply: ureth changed only
the length checks and evidence encoding of the service history, and its
dependencies are the same. Use a fresh genesis.

## Fine voting at 16 seats

The fine-voting package paired contracts
`4a2ca6c242aab3d3009a99691a78c24552eab700` with ureth
`e4ed4a2a9b7fe2a7d5c57964b1f12a7e225b4c82`. Only ureth tests
and test data changed from #157. Both issuer measurements
remain applicable. The PoA hook fixture is unchanged. The governed
allocation verifies the queue and selection separately.
Use the vr_hook_measurement command below on each build twice. Set
VR_HOOK_MODULE_CODE_HASH to the deployed adapter for both PoS builds. It
was `0x9608bec6efa152d5db0dccc80aac2673e376c3ff75116837cbd3940454155763`
for fine voting. Each pair matched byte for byte after updating
the first run's source description to the final contracts revision.
The fixture hashes and measurements matched as emitted.

| Build | Batch minimum | Amortized per record | Repair-inclusive elect |
|---|---:|---:|---:|
| poa | 70,609,330 | 2,758,177 | 15,890,148 |
| pos | 63,904,440 | 4,992,535 | 31,370,118 |
| pos-standing | 101,308,930 | 7,914,761 | 31,370,118 |

Both PoS builds measured 21,686,093 on the module path. The standing
build peaked at 25,062,314 with native repair. The repair model sets
the larger requirement of 25,096,094 for both builds before the 25%
allowance. Governed elections also run the quality gate and reader.
The checked-in 16-seat ureth fixture requires 62,990,335 election gas
for a cold replay, including nested call reserves. The separate replay
with uneven raises, four applicants and a full queue required 62,614,038.
At 1.5 times the higher threshold the minimum is 94,485,503. Reserve 96M for
the election, including the 16M adapter. Reserve another 16 × 8M for
records and 150,000 for the cursor, giving 224,150,000 for the hook.
B1 and record import take the requirement to 250,952,168. Allocate 256M
system gas with ordinary gas on top.

## Historical election clocks

These measurements use the three hook fixtures from `unicity-pos-contracts` at
`c875c01b1e2a2bc3dc1524e387c3338cda0b1451`. The two PoS builds use
the adapter runtime returned by `vr_genesis.pos_module_hash` with the 600-round,
1,200-second sample. PoA uses the fixture's own election module.

| Build | Records | Boundary | Elect | Batch requirement | HookRecordGas | ElectGas |
|---|---:|---:|---:|---:|---:|---:|
| poa | 52,289,192 | 18,302,525 | 8,782,235 | 70,591,717 | 2,757,489 | 15,890,148 |
| pos | 43,627,341 | 20,259,292 | 12,394,237 | 63,886,633 | 4,991,144 | 19,760,140 |
| pos-standing | 43,363,600 | 20,313,993 | 15,763,887 | 101,294,958 | 7,913,669 | 19,760,140 |

The standing batch is limited by `standing-foreign-split-staged`. Its
`native-stall-tail` election still fits the 15,808,112 gas repair budget before
the 5/4 margin. The two runs for each build produced identical files.

For reproduction, use a scratch checkout of ureth
`28fdd458dbaa4e65294fb161afacaa1f0a5edcda`. The pinned harness still contains
the previous fixtures. Copy all three `test/vr/fixtures/vr-hook*.json` files
into `crates/unicity/execution/testdata`. In `tests/vr_hook.rs` under that
crate, set the three fixture SHA-256 constants to the hashes of those files and
replace the contracts revision and PR in each source label with
`unicity-pos-contracts regen13 election clocks`. For calibration, set all three
`record_requirement` bounds to 21,000,000 and the PoA and PoS
`elect_requirement` bounds to 9,100,000 and 12,700,000. The standing build
inherits the PoS bound. These are search bounds. The table uses the measured
minima with the standard profile rules. Execution code and the parity and
landing checks are unchanged.

Run the measurement command below twice per build, each time with a distinct
absolute output path. Omit the module override for PoA. Before using the
in-tree ureth measurement path for release, coordinate the matching fixture
and gas pins in ureth. The Compose tests use the recorded and independent
measurements in this directory.

## Earlier measurements and reproduction command

Use a private ureth worktree at the `ureth` pin in `deploy/testnet/pins.json`. Its `crates/unicity/execution/testdata/vr-hook*.json`
(`vr-hook.json`, `vr-hook-pos.json`, `vr-hook-pos-standing.json`) are byte-identical to `test/vr/fixtures/vr-hook*.json` at the `vr-contracts`
pin `40897069d` (unicity-pos-contracts main, the #126 merge, test-only over `e0a918fa5`, the #124 merge), and ureth's test refuses any other bytes (`FIXTURE_SHA256_*`). ureth carries the
#1215 compact caps (`cap_elect` 7,000,000), the fixture label and the three builds itself: no patch is applied (`ureth-pos16.patch` is gone).
If the pins move, copy the three fixtures from the matching contracts revision to ureth's `testdata` first.

The build is `VR_HOOK_BUILD=poa`, `pos` or `pos-standing`; the last is the sixteen-seat build with standing consent (its own VR core and the
standing facet), whose custody takes the records of every batch.

Run from the ureth worktree. Set `MODULE_CODE_HASH` to the compiled PoS adapter hash from the verified genesis deployment (the same for `pos` and `pos-standing`: the standing consent changes the VR core only) and use an absolute path for the fresh measurement.

```sh
VR_HOOK_BUILD=pos VR_HOOK_MODULE_CODE_HASH="$MODULE_CODE_HASH" \
  VR_HOOK_MEASUREMENT="$FRESH_MEASUREMENT" CARGO_BUILD_JOBS=4 \
  cargo test -p reth-unicity-execution --features test-utils --test vr_hook -- --ignored --exact vr_hook_measurement --nocapture
```

The hook fixture drives the real VR runtime with cap-bounded module paths. The matching contracts revision's `PosCompactSixteenTest` exercises the real adapter. For genesis and the live lane, use `vr-hook-pos16.json` as the recorded measurement and pass the independently generated file as `VR_FRESH_MEASUREMENT`. The run uses 15 genesis validators plus one joiner, `VR_POS16=1`, `VR_POS_RECOVERY=1`, `SIGNING=authority` and `VR_UTB=1`.

The earlier Compose ceremony used `vr-hook-pos16-independent.json`,
the independently recorded #1215 rerun from
`~/evidence/1215/vr-hook-measurement-pos16-fresh.json` on the dev host. The two
runs produced identical bytes. Current package CI uses the independent
standing measurement for the governed four-, five- and eight-seat checks.

bft-core#1303 re-measured both files twice: for the parking adapter (contracts#102, `0x307acec9…`) and then for contracts main `d86eb106` (the contracts#103 merge: the adapter emits `ParkSkipped` when a park fails), whose PosElectionAdapter is `0x64e35cd3…` (`script/vr-pos-genesis.sh` on the sample input). The ureth revision, the patch, the VR runtime (`0xbd919cb8…`) and `vr-hook-pos.json` (sha256 `0xe2273a50…`) are unchanged. Each time the two runs are byte-identical and every gas figure equals the #1286 measurement; only the module code hash moved.

bft-core#1319 re-measured both files for contracts `85950b44` (record kind 9 `PoPMissed`: the VR records facet, the core `0xe1a8cc6b…`, the PosElectionAdapter `0xeca12529…` and `vr-hook-pos.json` sha256 `0xa7b8d74e…` all move) on the ureth #1319 branch with the refreshed `ureth-pos16.patch` (its `record_requirement` is now 19,926,739). The two runs are byte-identical. The boundary rises from 19,926,696 to 19,926,739, the records requirement from 43,606,278 to 43,607,048 and the combined reservations by 770 each; the elect figures are unchanged.

The standing-consent re-measurement (unicity-pos-contracts #120; the package's `vr-contracts` pin `98bd8b8`, whose `src/` is #120's merge
`cc87667`) took all four files at ureth `c05f8082f`, each twice on the dev host; both pairs are byte-identical. The VR core and all three
facets move in both builds (the reviewed builds of `evm/registry/projection/hookgas.go`): the PoS16 core is `0x5f985e69…`, the PoA core
`0x779e0f6a…`. The module code hashes are the contracts genesis' own (`vr_genesis.pos_module_hash` for the PosElectionAdapter, `0xb17984b4…`;
`script/vr-genesis.sh` over `test/vr/fixtures/vr-genesis-input.json` for PoaElection, `0x78f5c739…`); the same derivation at `e54a0225`
reproduces the previous files' `0xeca12529…` and `0xdc32fd06…`. PoS16: the boundary (the records requirement) rises from 19,926,739 to
19,955,215, elect from 11,660,689 to 11,660,716, records from 43,607,048 to 43,620,609 and the combined reservations by about 32,000 each.
PoA: the boundary rises from 17,977,775 to 17,998,448, elect from 7,981,487 to 7,981,514, records from 52,265,192 to 52,282,032.

The #123/#124 re-measurement (the package's `vr-contracts` pin `e0a918fa5`, tree-identical to the #124 head `da355e84`; its runtimes are #123's merge) took all five files at ureth
`a6ff634a2` (the #139 head), and again at its merge `8758f1cb2` (the same execution tree and `Cargo.lock`) with the same bytes, each twice on the dev host; every pair is byte-identical. The files' `source` strings name the contracts #124 head, whose tree is the pinned main commit's. The module code hashes did not move (PosElectionAdapter `0xb17984b4…`,
PoaElection `0x78f5c739…`, derived as above at the new pin). The reviewed builds (`evm/registry/projection/hookgas.go`):

| build | VR core | records facet | standing facet |
|---|---|---|---|
| poa | `0xcdfd891a…` | `0x3ff75479…` | none |
| pos16 | `0x3bb095eb…` | `0x8e4631ff…` | none |
| pos16-standing | `0xa1d193f6…` | `0x8e4631ff…` | `0xf8db9d73…` |

| build | records R_H | boundary B | elect E | combined max | M_H | ElectGas | HookRecordGas | hook envelope |
|---|---|---|---|---|---|---|---|---|
| poa | 52,282,032 | 17,998,663 | 8,769,113 | 67,771,881 | 70,280,695 | 15,890,148 | 2,745,340 | 103,891,028 |
| pos16 | 43,620,609 | 19,955,429 | 12,381,115 | 59,935,963 | 63,576,038 | 19,760,140 | 4,966,878 | 99,380,188 |
| pos16-standing | 43,356,911 | 20,010,130 | 15,747,848 | 100,988,938 | 100,988,938 | 19,760,140 | 7,889,761 | 146,146,316 |

M_H is the larger of R_H + B and the combined maximum (poa 70,280,695 and pos16 63,576,038 are R_H + B; pos16-standing's is its staged foreign-split fixture); the measured source strings name the contracts #126 merge `40897069d`. `ElectGas` is the rule `b1state.VRElectGas` (it matches ureth's `elect_gas()`): the larger of ceil(5 E / 4) and the build's custody repair pin; that is, ceil(5 E / 4), raised to the build's custody repair step with the margin (`NATIVE_VR_GAS` 7.5 M, a pre-step
allowance of 900,000: poa 12,712,118 need, pin 15,890,148; pos16 and pos16-standing 15,808,112, pin 19,760,140), because the measured E is the
module path and does not include the step. The standing build carries the three mixed fixtures and the five standing-foreign ones; the largest
of all sets M_H (standing-foreign-split-staged, 100,988,938). The standing measurement is `measurements/vr-hook-pos16-standing.json` with its
independent copy `vr-hook-pos16-standing-independent.json`; `generate.py` selects them for a successor-derivation (standing) generation.

The #141 re-measurement (the package's `vr-contracts` pin `40897069d`, the contracts #126 merge, test-only over `e0a918fa5`, so the runtimes and module code hashes are unchanged) took all five files at ureth `c810e615b` (the #141 merge), each twice on the dev host; every pair is byte-identical. ureth #141 raises the custody repair step's pre-step allowance to 900,000 (861,682 measured with contracts #126's native-stall tail, ForceRemoves last in pending order, plus 38,318 margin) and adds `standing-foreign-split-staged` (the foreign split with 16 staged consent clears) to the standing build's combined fixtures: it is the new standing maximum. The PoA and PoS16 measurements move only in their `source` strings. For pos16-standing, E moved from 15,664,348 to 15,747,848 (the native-stall-tail elect scenario of contracts #126), and M_H from 100,675,968 to 100,988,938. The E increase alone leaves its election pin where it was, because the custody repair pin dominates ceil(5 E / 4) = 19,684,810. The pins still rise, for the other two changes. The 900,000 allowance raises every build's repair pin, and so `ElectGas`, by 125,000: poa 15,765,148 to 15,890,148, pos16 and pos16-standing 19,635,140 to 19,760,140. The hook envelopes rise with it, poa 103,766,028 to 103,891,028 and pos16 99,255,188 to 99,380,188. The staged fixture raises pos16-standing's `HookRecordGas`, 7,865,310 to 7,889,761. Its envelope takes all of these changes together with the new E and M_H: 145,630,100 to 146,146,316. The module code hashes were supplied unchanged (PosElectionAdapter `0xb17984b4…`, PoaElection `0x78f5c739…`).
