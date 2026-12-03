# NB2 v1.1 on the testnet package

Use a fresh, running UTB generation and the exact contract and plug-in commits in
[bridge/pins.json](pins.json). The release uses a single K=64, B=16 vault with
continuation. [NB2 v1.1 specification](../../../docs/design/nb2-continuation-v1.1.md)

```sh
python3 deploy/testnet/bridge/build-bridge-image.py \
  --bft-source "$BFT" --contracts-source "$CONTRACTS" --nbp-source "$PLUGINS"
go build -o /tmp/nb2-evidence ./scripts/nb2-evidence
sudo python3 deploy/testnet/bridge/nb2/deploy_nb2.py "$GENERATION" --nb2-evidence /tmp/nb2-evidence
```

The deployer is the generation's funder account (`funder-secrets/`), never the
faucet key, whose nonces belong to the faucet signer (bft-core#1287). It uses that
keystore, validates the tool and node pins, and predicts the vault address before
creating the recovery verifier. It deploys `FlatReceipts`, `FlatLineage`,
`NativeBridgeVerifier11`, `NativeBridgeRecovery11` and `NativeBridgeVault11`.
It verifies each creation block and reads the registry, all five runtime code
hashes and their immutable bindings at a recorded canonical finalized block
hash on every paired validator before publishing. If deployment fails partway
through, keep the logs and use a fresh generation for the next deployment.

Distribute the wallet files from `GENERATION/bridge/nb2/public/` over the
operator's authenticated HTTPS release channel. Pin the SHA-256 of
`nb2-release.json` in the demo wallet build and the handbook, and compare it
before opening the wallet. The channel and pinned digest select the intended
testnet deployment. The UTB pin authenticates the trust history. Binding the
release selection to an authority verifiable from that UTB pin remains a
real-value gate. [#1282](https://github.com/ristik/bft-core/issues/1282)

The public directory contains `nb2-release.json`, the exact descriptors, and
`trust-base.bundle.cbor` with `trust-base.genesis.entryid`.
For deployment-bound fees, place the generation's original
`network/b1-profile.json` beside the wallet release as `b1-profile.json`.
The wallet verifies its bytes against the admission binding.

| Release field | Contents |
| --- | --- |
| `package`, `bridge.sources` | Generation and immutable node and bridge tool pins. Use the recorded plug-in commit. |
| `deployment`, `profile` | Graph, constructor arguments, transactions and blocks, Γ and its domain, runtime hashes, descriptors and binding digests. |
| `trust` | Bundle, genesis EntryID, and a 15-minute freshness window (`freshnessMs: 900000`). The wallet authenticates contiguous UTB entries from the gateway. |
| `pins`, `limits` | Wallet installation pins, deployment block, effective gas and byte ceilings, and proof-source requirements. |
| `recovery`, `feeEnvelope`, `peakWindowEnvelope` | Wallet recovery inputs and B1 admission envelopes. Releases without the receipt rule retain the historical disposable T7 budgets. |
| `blockRate` | Vault seal spacing in blocks, the certified block interval policy and the arrival bound they imply. |

On a generation with the bridge receipt rule, the publisher emits
`unicity-nb2-fee-v1` and `unicity-nb2-peak-v1`. Both bind the same genesis,
Γ hash, runtimes, recovery pins, receipt rule and emitter digest, B1 policy,
wallet revision, codecs, calibration and effective ingress. The generated
envelopes have `qualification: unqualified` and null bounds. Historical T7
measurements remain under `peakWindowEnvelope.measurements`.

### Seal spacing and the arrival bound

A generation that enforces the certified block interval v1 records the NB2 seal
spacing in `manifest.json` under `nb2.seal_spacing_blocks`. The default is
`L = 11` blocks with an interval of at least 1 s, otherwise 0. Use
`generate.py --nb2-seal-spacing` to override it. The generator refuses a positive
spacing without the interval. `deploy_nb2.py` passes the spacing to
`NativeBridgeVault11` and to the ERC20 factory release, which fixes it for every
vault it activates. On each paired validator it verifies the finalized native
vault creation against the pinned initcode and reads `SEAL_SPACING()` from
the finalized factory. A manifest without the field deploys with spacing 0.
Both native and WUCT releases publish the verified `sealSpacingBlocks` in
`pins` alongside `executionGenesis`, `vaultAddress`, and `vaultRuntimeCodeHash`.
The common fee and peak envelope binding carries the same value so the wallet
can verify it against the release binding digest. Both include an explicit zero
for unpaced vaults.

With interval `I` and at most one certified block unseen at a fresh head,
`B(t) = 1 + ceil(t / I)`. Any `(L - 1) I` therefore hold at most one seal per
vault. The publisher derives the 10 s curve from the packaged shard policy and
the finalized vault or factory. It emits the curve only for `L = 11` and
`I = 1 s` with independently reviewed evidence for the authenticated tip source
and the pinned wallet's certified-tip ancestry check. Let `d` be the tip
source's maximum lag, `T` its authenticated height and `H` the snapshot height.
The wallet checks `0 ≤ T − H` and `(T − H) + d ≤ 1`.

The settlement policy specifies inclusion and certified payment deadlines
relative to the first eligible seal height, as well as a maximum block
interval for the service commitment. Both envelopes bind the complete
`blockRate` under `binding.blockRateSha256`. Without the verified policy,
the curve and holder window stay unset. Both funding flags remain false.
Qualification requires a wallet revision on the reviewed list in
`release_nb2.py` and `d2-deployment-bound` fees for both assets. When vault
spacing controls the window, the deadlines are `E+1` for inclusion and
`E+2` for certified payment, where `E` is the first eligible seal height.
At an idle vault, the pinned wallet uses `H+L−1` and `H+L` and commits to
that window with `settlementWindowVersion: 1` in the signed burn admission.
The publisher's `L = 11` and `d ≤ 1` requirements satisfy the wallet's
`L ≥ d + 5` preparation margin.

The qualification campaign supplies the holder window and reviews the successful
execution and service bounds. Publish its reviewed JSON against the checked
release without deploying again.

```sh
python3 deploy/testnet/bridge/nb2/publish_admission.py "$GENERATION" \
  "$GENERATION/bridge/nb2/public/nb2-release.json" reviewed-admission.json qualified-release.json \
  --settlement-policy "$PRIVATE_POLICY" --settlement-policy-sha256 "$VERIFIED_POLICY_SHA256"
```

For the #1410 ERC20 deployment, generate a funding-disabled candidate for one
factory token from the verified and checksummed deployment evidence.
The publisher opens the token's deployed Γ pins with the ERC20 build index and
its referenced native index. The archived #1410 deployment predates the holder
commitment amendment. Its release supports the wallet loader test with funding disabled.

```sh
python3 deploy/testnet/bridge/nb2/publish_admission.py "$GENERATION" \
  "$NATIVE_RELEASE" erc20-deployment.json wuct-release.json --erc20-token "$TOKEN" \
  --evidence-sha256 "$VERIFIED_EVIDENCE_SHA256" --wallet-revision "$WALLET_COMMIT"
```

For ERC20 qualification on a deployment that binds the amendment, supply
`--erc20-evidence`, `--evidence-sha256` and `--native-release` again so the
publisher can verify that the review still names the deployed asset and indices.

The settlement policy uses schema `unicity-nb2-settlement-policy-v1` with the
execution `genesis` hash. Its `observationFreshness` contains
`tipSourcePolicySha256`, `maxTipLagBlocks`, `walletCheck` set to
`certified-tip-ancestry-v1`, and `walletRevision`. Its `finalSettlement`
contains `inclusionBlocksAfterEligibility`, `paidBlocksAfterEligibility`, and
`maxCertifiedBlockIntervalMs`. The review attests to the tip policy's lag
through use, including read latency, and to wallet behavior for that generation.
Supply the independently verified `0x`-prefixed SHA-256 of the policy file.
The publisher creates the output with owner-only permissions.

The TypeScript wallet requires `NB2_ADMISSION_BINDING` from independently
verified release inputs. Its value is the `0x`-prefixed SHA-256 of the compact,
key-sorted JSON binding object. The reference wallet checks the executing
checkout revision. Embedded SDK callers supply the independently pinned wallet
revision and binding digest.

The review input contains `binding`, `fee`, `peak`, `ranges`, `ordinaryRanges`,
`runAndGapWork` and `ordinaryWork`. The work arrays follow their respective
ranges and give `ownGas`, `coldGas`, `memoryWords` and `calls`. Each child call
specifies `overheadGas`, `childGas`, `afterGas` and `peakFrameMemoryWords`
for its deepest memory-using frame. The publisher checks the 1 MiB bound
for every frame independently of peer and signed-transaction limits. It recomputes memory and the EIP-150 forwarding allowance and checks the quoted execution
bound for each row. The review must substantiate the work counts against the
pinned code, including cold access, proof decoding, verification, both settlement
buffers and a simultaneous full seal. For `d2-deployment-bound`, supply
the certified pricing parent and the last qualified payout block in the fee
bounds' `erc20Reference` field for either asset class. Its `d2` array covers
successive child-block ranges ending at each `throughBlock`. Each range gives
a reviewed bound on all senders' ordinary gas in the parent in `maxOrdinaryGas`,
the child floor bound in `floorWei` and the D2 `denominator`. Each interval must
use denominator 8. The publisher checks `ordinaryGasCapacity` against the
generation's pinned B1 profile and requires 60,000,000, giving a D2 target of
30,000,000 gas. Include scheduled policy changes and the reference parent's
load when bounding `maxOrdinaryGas`. The starting fee, every floor and the
worst-case base fee must fit the reviewed ceiling of at most 2,000,000 wei/gas.
The SHA-256 of the compact, key-sorted object containing the `fee` and `peak`
bounds becomes `admissionBoundsSha256` in both envelope bindings. Review the ERC20 runtime and log policy for an ERC20
release. The receipt rule must already protect its vault, recovery
contract and factory. Publication leaves `realValueAuthorized` false.

Use `scripts/nb2-t7/check-qualification.py --admission-release ... --admission-identity ...` to include the
envelopes in the campaign evidence when the wallet and deployment pins match.
For deployment-bound fees, pass the generation's `network/b1-profile.json`
with `--admission-block-profile`. The checker verifies its checksum against
the independently pinned binding before using the profile's capacity.

The release is marked `testnet-provisional` and `realValueAuthorized: false`.
The samples set a disposable test-value envelope. Sustained peak recovery, live
oversized archive history and the combined worst-case fee and reserve remain
qualification gates. [#1269](https://github.com/ristik/bft-core/issues/1269)

## Paced native test admission

Build the optional signer with `build-images.py --certified-tip` and pass
`--certified-tip --block-interval-ms 1000 --min-certified-block-interval-ms 1000
--nb2-seal-spacing 11` to `generate.py`. Use the normal native NB2 deployment and
the signed UTB history and bridge tools built at the reviewed paced-test wallet revision. Both funding
flags must be false wherever they occur, and the release must be
`testnet-provisional` with unqualified fee and peak envelopes. This mode admits
native test UCT at market fees under the payer's limits. Qualified publication
continues to use its reviewed fee, holder and settlement inputs.

The generation creates a fresh signing key on its host. The Compose service is
the only container with the read-only key mount. It runs under a separate UID,
restarts after a process exit, and keeps the same key across restarts. The
package backup excludes the key and a same-host restore mounts the original
file. Keep that file for the lifetime of the release. A lost key requires a new
signer, policy, release digest and wallet pin.

Install the `/certified-tip` POST route with `public_routes.py` on the same HTTPS
host as the demo. Check the service's Compose health and the `certified-tip`
check in `liveness_watch.py`. The host loopback `/healthz` provides the compressed
public key and genesis. The watcher compares that genesis with the generation
manifest. The public route serves the signed tip and its exact header and
companion evidence from the signer's recent samples. A signature expires one
second after sampling began.

The signer polls each configured validator every 900 ms on a dedicated
internal network. Each peer reads its latest child first. For an unchanged
child hash, it serves the cached evidence after that one execution read. On
a change it checks the chain ID and genesis and reads the parent and
companion, for at most five execution reads in that poll.

The signer extends the verified UTB history from the generation's pinned
genesis EntryID using signed pages from the internal aggregator. It verifies
the certificate's root signatures and inclusion paths under the committee
for its root epoch and round, then checks the header, state root and technical
record bindings. Only authenticated candidates count toward quorum or set
the highest height. In a generation of N validators, at least `floor(2N/3) + 1` must
return valid candidates. At the highest reported height, at least two and
more than `N - quorum` must agree on the child, parent and certificate witness.
For four validators, three must answer and two must corroborate the highest
candidate. A lagging validator can count toward the response quorum. An
uncorroborated higher candidate, conflicting corroboration or too few valid
responses causes the signer to withhold new attestations. The wallet verifies
the root signatures and applies its own expiry and ancestry checks.

Public requests use the cached sample and do not consume the gateway's RPC
budget or trigger validator work. The peers expose only the tip evidence on
their internal network, and the validators' raw RPC is never published.
When the signer or the certified tip is unavailable, the wallet waits before
signing or broadcasting a paced burn. Receipt reconciliation and the other
generation services can continue.

For the 1 s target, use `blockRate.certifiedBlockInterval.minimumMs = 1000`,
eleven blocks of seal spacing, and `maxTipLagBlocks = 1`. A usable attestation
is at most one second old from the start of its poll. With the verified
one-second minimum interval, one more certified block can have arrived in
that time. The signer reserves that one block in the signed policy, so the
wallet's own certified observation must match the attested height to stay
within one block total. If the next poll cannot produce a fresh corroborated
sample before expiry, the endpoint waits for one. Set the inclusion and certified payment offsets to
`E+1` and `E+2`. Carry `maxCertifiedBlockIntervalMs = 5000` only after review
on the live generation. That upper bound allows up to 65 s for thirteen
certified intervals from a full spacing wait through certified payment.
Waiting for funds or affordable gas, restore, proof delivery and catch-up
take their own time.

Review the 5 s assumption on the actual generation before publishing. Check
the running shard commands and the packaged shard configuration for the 1 s
target and certified minimum. With synchronized clocks, sample faster than the
target and record the time each new certified height becomes available, along
with its hash and its child's verified companion. Compare consecutive heights
through normal load, busy ingress, rotations and validator restarts. Verify
the public tip with the pinned wallet, check that its signed height follows the
newest certified head served by the generation, and check signature expiry
and the one-block total lag through signing and broadcast. Repeat on the same
genesis after timing or routing changes. Investigate missed heights and gaps
over 5 s before relying on the bound. A 1 s target or an average block time
covers neither the longest certified gap nor the public proof latency.

Record the reviewed values in the settlement policy described above. Compute
`observationFreshness.tipSourcePolicySha256` over the compact JSON
`{"publicKey":"0x..."}` using SHA-256 with a `0x` prefix. Pin the policy file's
SHA-256 independently and publish to a fresh output file.

```sh
python3 deploy/testnet/bridge/nb2/publish_admission.py "$GENERATION" \
  "$GENERATION/bridge/nb2/public/nb2-release.json" paced-release.json \
  --paced-native-test --tip-hostname "$PUBLIC_HOSTNAME" \
  --settlement-policy "$PRIVATE_POLICY" --settlement-policy-sha256 "$VERIFIED_POLICY_SHA256"
```

The publisher checks the full finalized deployment record for funding flags
before selecting the native vault. It verifies the input's exact bytes against
the digest recorded at installation in `bridge/nb2/deployment-release.sha256`
before reusing recovery ranges or transaction limits. It also checks the
generation policy, reviewed wallet revision and running signer's public identity.
It adds `admissionMode: paced-native-test-v1` and the signer's public key and URL
in `certifiedTip`. Pin the exact output bytes in the wallet build and update
the published checksums before staging the release. Exercise the exact pinned
wallet and release from native lock through certified payment.

## Wallet freshness and settlement

The wallet refreshes UTB history when the signed seal names a newer epoch or the
last successful sync is older than 15 minutes. Before signing a payout, it reads
the destination registry's imported epoch at a canonical finalized block and
keeps the pending return if that epoch is behind the proof.

At public cutover, disable the retired generation's checkpoint timer and keep
its journals and release for audits.

## Private wallet smoke

```sh
sudo python3 deploy/testnet/bridge/nb2/smoke_nb2.py "$GENERATION" --evidence "$EVIDENCE"
```

The smoke runs the pinned reference wallet's deposit, mint, split, transfer,
burn and redeem through the package gateway. It pays both split outputs to a
separate recipient, one by ordinary redemption and one by recovery. It checks two distinct certified payments and verifies zero
remaining custody liability. For the PoS handoff workflow, use `--phase mint`
before handoff and `--phase return` after handoff against the same wallet.
Keep the wallet's private journal under the disposable generation.
[Reference wallet guide](https://github.com/ristik/native-bridge-plugins/blob/f153a9914c12d12382bef8de5a6da62908b86a3c/docs/nb2-wallet-guide.md)

## Shared files

| file | what it does |
|---|---|
| `pins.json` | the bridge release's inputs: contracts and native-bridge-plugins commits, plus the Node, Go and Foundry images or releases by digest or sha256 |
| `Dockerfile.tools`, `build-bridge-image.py` | `tnops-bridge:<bft12>-<id12>` (an immutable tag per pin and image, #1092; every consumer runs the image by the ID in `artifacts/bridge-images.json`, and `:verified` is only a human alias): forge/cast, the built contracts, the plug-in checkout with the wallet, and dnb-tool built from the node images' bft pin (`--bft-source`, deploy/testnet/pins.json; `deploy_bridge.image` refuses an image recorded for another pin, #1075). The build refuses a source that is not at its pin or not clean, and records the image ID in `../artifacts/bridge-images.json`. |
| `deploy_bridge.py` | the tools image and how a generation runs it (`image`, `record_image`, `validators_network`, `tools`), shared by `nb2/deploy_nb2.py`, `nb2/release_nb2.py` and `sdk_clients.py`. It deploys nothing itself |
| `sdk_clients.py` | the PoS lane's `pos-sdk-clients` stage of `nb2/rehearse_nb2.py`: the public JS, Rust and Java SDKs' trust-base sessions against the roots' served history |

The protocol 6/7 bridge (TN-B #429/#438: BridgeVault and TokenVerifier, the lock-proof endpoint and its Compose overlay, the bridge tester, its
release manifest, recovery runbook, rehearsal stages, PoS stages and load driver) was removed by NB2-10 (#1106, #1139). A generation that still
runs it (`compose.bridge.yaml`) is retired with its pins; it is not migrated.
## Protected ERC20 test deployment

Build the bridge tools image from the package's pinned sources. Read
`/opt/bridge/contracts/out-nb2-erc20` from that image and make the genesis plan
before generating the network.

```sh
python3 deploy/testnet/bridge_receipts.py --erc20-artifacts PATH --wuct-instances 1 > erc20-plan.json
# Add to the VR-PoS generate.py command:
# --bridge-erc20-plan erc20-plan.json
```

WUCT is the pinned immutable-behavior test asset. Its transfer path has no
tax, callback, or privileged blocklist. The dedicated deployment key creates
the native graph first, followed by the ERC20 helpers, factory, and the planned
WUCT instances. Factory activation transactions follow the creations. The
deployer checks the artifact bytes and both account nonce views before signing.
The factory and each CREATE2 vault and recovery appear in the immutable
genesis emitter table.

Run the normal NB2 deploy command against the fresh generation. The deployer
checks each activation and all asset runtimes at finalized checkpoints on all
validators. If someone has already activated a planned token, the deployer
still spends its scheduled activation nonce. It recovers the original factory
event from its finalized receipt and publishes the original transaction.
`bridge/nb2/public/erc20-deployment.json` records the resulting graph
and keeps `fundingQualified=false`. The table has to be chosen at genesis.
Other tokens activated through the permissionless factory fall outside the
protected test deployment.
