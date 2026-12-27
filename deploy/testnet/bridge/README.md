# NB2 v1.1 on the testnet package

Use a fresh, running `--vr-pos --utb --governed-genesis --quality-profile 1 --bridge-receipt-rule` testnet and the exact contract and plug-in commits in
[bridge/pins.json](pins.json). The release uses a single K=64, B=16 vault with
continuation and fresh seals. [NB2 v1.1 specification](../../../docs/design/nb2-continuation-v1.1.md) ·
[Fresh seals and block history](../../../docs/design/nb2-fresh-seals-block-history.md)

The deployment refuses a network generated without `--governed-genesis`. Its registry keeps no block history, and
a deposit could not be returned once its certificate is older than the previous epoch.

```sh
python3 deploy/testnet/bridge/build-bridge-image.py \
  --bft-source "$BFT" --contracts-source "$CONTRACTS" --nbp-source "$PLUGINS"
go build -o /tmp/nb2-evidence ./scripts/nb2-evidence
sudo python3 deploy/testnet/bridge/nb2/deploy_nb2.py "$GENERATION" --nb2-evidence /tmp/nb2-evidence
```

For a public generation pass `--public` to both `deploy_nb2.py` and `publish_admission.py`.
Use the reviewed digests in [governed-inputs.json](../governed-inputs.json) for both issuer calibrations.

The dedicated bridge deployer starts at nonce zero. Before signing, the
package compares the genesis table at `0xff000000000000000000000000000000000000e1`
with the EVM shard configuration and the deployment plan, and verifies the
running chain's block-zero hash. It refuses to release a bridge on a generation
without this table, even for disposable test value. The native recovery, vault
and ERC20 factory use CREATE nonces 3, 4 and 7 respectively.
Each new ERC20 vault has a separate outstanding liability limit of 10^27 base
units (one billion tokens at 18 decimals). The factory fixes this limit for
all its vaults. The native UCT vault has its own `--qmax` option, which
defaults to 10^27.
It deploys `FlatReceipts`, `FlatLineage`,
`NativeBridgeVerifier11`, `NativeBridgeRecovery11` and `NativeBridgeVault11`.
It verifies each creation block and reads the registry, all five runtime code
hashes and their immutable bindings at a recorded canonical finalized block
hash on every paired validator before publishing. If deployment fails partway
through, keep the logs and use a fresh generation for the next deployment.

Distribute the wallet files from `GENERATION/bridge/nb2/public/` over the
operator's authenticated HTTPS release channel. Pin the SHA-256 of
`nb2-release.json` in the demo wallet build and the handbook, and compare it
before opening the wallet. The digest covers limits such as gas and the return
reserve. The UTB genesis pin lets the wallet verify which bridge the chain names.
When exporting with `vr_release.py --wallet-dir`, keep the issuer profile and
the native release from the same generation together. The exporter checks
both against the staged genesis. A validator-only export needs no wallet files.

The public directory contains `nb2-release.json`, the exact descriptors, and
`trust-base.bundle.cbor` with `trust-base.genesis.entryid`.
For qualified admission, place the generation's original
`network/b1-profile.json` beside the wallet release as `b1-profile.json`.
The wallet verifies its bytes against the admission binding.

| Release field | Contents |
| --- | --- |
| `package`, `bridge.sources` | Generation and immutable node and bridge tool pins. Use the recorded plug-in commit. |
| `deployment`, `profile` | Graph, constructor arguments, transactions and blocks, Γ and its domain, runtime hashes, descriptors and binding digests. |
| `trust` | Bundle, genesis EntryID, and a 15-minute freshness window (`freshnessMs: 900000`). The wallet authenticates contiguous UTB entries from the gateway. |
| `pins`, `limits` | Wallet installation pins, deployment block, effective gas and byte ceilings, and proof-source requirements. |
| `recovery` | Gas and byte calibration for recovery. The default test release also carries the disposable T7 quote inputs. |
| `admissionEnvelope` | `unicity-nb2-admission-v2`, with one deployment binding and reviewed call-count bounds. |

The default native release has `qualification: unqualified`, null bounds and
`realValueAuthorized: false`. Pin its exact bytes when enabling test-only mode.
Its quote inputs are observations from the T7 runs. The qualified release uses
native UCT to an EOA or recovered-only WUCT. The payer supplies the fee caps
and budget when authorizing a return. [Holder terms](../../../docs/design/nb2-continuation-v1.2-holder-terms.md)

### Seal spacing

A generation that enforces the certified block interval v1 records the NB2 seal
spacing under `nb2.seal_spacing_blocks`. The generator defaults to 11 blocks
with an interval of at least one second and zero otherwise. The deployer checks
the finalized native vault constructor and reads `SEAL_SPACING()` from the
finalized ERC20 factory. Both releases bind the verified value in `pins` and
`admissionEnvelope.binding`, including explicit zero for unpaced vaults.

### Publish reviewed admission bounds

The review contains `binding`, `bounds`, `ranges`, `ordinaryRanges`,
`runAndGapWork` and `ordinaryWork`. Each work array follows its corresponding
ranges. The publisher checks the measured execution inputs, including cold
access, per-frame memory and EIP-150 forwarding. The generation must already
protect the vault and recovery emitters, plus the factory for WUCT. The exact
B1 profile must specify 60,000,000 ordinary gas after system and forced gas.

The envelope binds the execution genesis, Γ, contract runtimes, seal spacing,
recovery pins, receipt rule, emitter and token identities, wallet revision,
codecs and ingress. Its `admissionBoundsSha256` hashes only the `bounds` object
as compact key-sorted JSON. Supply the `0x`-prefixed SHA-256 of the entire
independently reviewed binding as `NB2_ADMISSION_BINDING` to the reference
wallet. Publication leaves `realValueAuthorized` and `fundingQualified` false.

```sh
python3 deploy/testnet/bridge/nb2/publish_admission.py "$GENERATION" \
  "$GENERATION/bridge/nb2/public/nb2-release.json" reviewed-admission.json qualified-release.json
```

For issuer ERC20s, publish one network profile after the factory's finalized
readback. Supply the reviewed calibration and its independent SHA-256. The
calibration pins the contracts and execution revisions, factory build, ERC20
semantic profile, receipt rule and seal spacing. Its measurements cover both
published templates. The publisher accepts only a release whose bridge was built from the same contracts
commit.

```sh
PUBLIC="$GENERATION/bridge/nb2/public"
python3 deploy/testnet/bridge/nb2/publish_admission.py "$GENERATION" \
  "$PUBLIC/nb2-release.json" deploy/testnet/bridge/nb2/issuer-calibration-v1.json "$PUBLIC/issuer-network.json" \
  --issuer-network --calibration-sha256 "$CALIBRATION_SHA256"
```

The deployer writes `erc20-vault.initcode` and `erc20-recovery.initcode` into
the public wallet directory from the pinned bridge build after finalized
readback. Pass `--wallet-dir "$PUBLIC"` to `vr_release.py`. The exporter includes
the issuer profile and both activation files in `SHA256SUMS`, alongside the
original `b1-profile.json`, `trust-base.bundle.cbor` and `trust-base.genesis.entryid`.
Announce the release URL, `issuer-network.json` SHA-256, RPC URL, and compatible
wallet version through the authenticated operator channel.
The issuer provides the network and token address. The wallet verifies each
token and its factory activation from certified data.

For the batch planner, use `issuer-calibration-batches-v1.json`, its reviewed
SHA-256 and a distinct output path. The current generation can publish this
profile if its finalized factory, execution and receipt pins match. This profile
allows one ordinary return for a mint and burn with no sealed gaps and at most
56,000 evidence bytes. The recovery schedule still covers 256 future seals.
For wider histories, use `issuer-calibration-wide-v1.json` in the same command,
with its own reviewed SHA-256 and a distinct output path. Use a wallet that
supports planner `46c9f924cf0b133ae230dbcccfd5380e7152ddb4` before selecting
this profile. It adds eight- and nine-operation Runs with full map openings,
Advances through 64 segments and settlement tails through 63. It retains the
ordinary return and all earlier Run quotes. The smoke driver uses the previous
batch profile until the package pins a compatible wallet.

Keep the earlier profiles available with their digests for saved returns.
Open a separate wallet against the new profile to use its quotes.

Use `scripts/nb2-t7/check-qualification.py --admission-release ... --admission-identity ... --admission-block-profile ...`
to attach the envelope to a matching campaign generation. Supply the original
`network/b1-profile.json` for the checker to verify against the binding.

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
After the native return, `--phase issuer` publishes the batch profile and uses
the funded account to issue, deposit and immediately return a fixed-supply ERC20.
It checks the payer nonce, the ordinary call, the exact recipient balance and
gas below the wallet quote at the certified payout block. The public result is
`issuer.json`. Keep the wallet's private journal under the disposable generation.

For longer live trials, `--phase restore` and `--phase peak` take `--transfers` (default 48) and `--splits` (default 0) for the
token's history, and `--phase peak` takes `--wait-seals` (default 1): the number of segments sealed before recovery starts. The
summary records the quoted reserve and the fees paid, and each phase's rows give the gaps settled, the time to a certified proof
and the remaining backlog of each call. A large `--wait-seals` takes long to prepare, since the load is certified and verified
token by token.

The hosted rehearsal first runs `wallet/deployment.test.ts` offline in the
pinned image. It exercises two genuine vaults under one trust pin, a false
configuration, mismatched proofs, offline reopen and recovery from damaged
evidence. The governed election can leave a healthy, unchanged committee in
the same epoch. The PoS job stages a payee change for a different test validator
before each election. It waits for all roots to certify epoch 2 between mint
and return, then checks the second handoff and restarts at epoch 3.

For manual setup or restore of a native v2 test-only wallet, pass
`--release-sha256 HEX` to `init` or `resume`. Use the 64 lowercase hex
characters published by the operator for the exact `nb2-release.json`.
[Reference wallet guide](https://github.com/ristik/native-bridge-plugins/blob/98a6100ec7425c5010fe9d5088310b892be11d55/docs/nb2-wallet-guide.md)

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

Build the bridge tools image from the package's pinned sources. A VR-PoS
generation with bridge receipt rule v2 pins the factory artifacts from
`deploy/testnet/bridge-erc20-build.json`. To reproduce the artifact hashes, run
the following with `PATH_TO_ARTIFACTS` set to the image's `out-nb2-erc20` directory.

```sh
python3 deploy/testnet/bridge_receipts.py --erc20-artifacts "$PATH_TO_ARTIFACTS"
```

WUCT is the pinned immutable-behavior test asset. Its transfer path has no
tax, callback, or privileged blocklist. The dedicated deployment key creates
the native graph first, followed by the ERC20 helpers and factory. The genesis
table contains the native vault, native recovery and predicted factory.
The factory is deployed after genesis with an empty child-role mapping. Every
successful activation records the resulting vault and recovery in that mapping.

Run the normal NB2 deploy command against the fresh generation. Add
`--wuct-instances 1` to deploy one sample WUCT after genesis. The deployer checks the pinned factory creation and
configuration, each activation, the registered roles and all asset runtimes
at finalized checkpoints on all validators. If someone has already activated a sample token, the deployer
still spends its scheduled activation nonce. It recovers the original factory
event from its finalized receipt and publishes the original transaction.
`bridge/nb2/public/erc20-deployment.json` records the resulting graph
and keeps `fundingQualified=false`. Future tokens can activate through the same
factory and receive receipt protection in the current generation.
