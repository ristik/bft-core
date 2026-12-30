# Next network

Use Bash with `set -euo pipefail` from the reviewed package checkout. Keep the old network live until its duties end. Stop on any failed check. The owner chooses when to switch.

**1. Prepare.** On a private machine the owner installs the matching `ubft` from the BFT revision in [pins.json](pins.json) and puts it on PATH. Set `FOUNDATION` to a new directory outside every Git work tree. Run this once. The script creates five testnet signers. Keep the entire directory private and make an encrypted offline backup. Send only `signers.txt` to the launch operator over an authenticated channel. The contract requires three approvals.

```bash
python3 deploy/testnet/foundation.py init "$FOUNDATION"
```

Set `ADDRESSES` to the received file and use it unchanged for both passes. Follow [build checks](README.md#build-artifacts-on-linux) and [governed genesis](../../docs/operations/testnet/OPERATOR.md#5a-governed-proof-of-stake). Set `umask 022` before checking out the sources so UID 10001 can read the runtime files. Use fresh paths for `CONTRACTS`, `BRIDGE_CONTRACTS`, `GEN`, `PRE` and `KEYS`. The bridge keeps its own contracts pin. Update contract submodules after selecting the pin. Keep Go, Forge and Cast on the host PATH and check it under sudo.

Set `BFT`, `URETH` and `AGG` to separate clean checkouts at the package pins. Set `PLUGINS` to the wallet plug-in checkout at the [bridge pin](bridge/pins.json) and `DEMO` to the reviewed demo checkout. Use absolute paths. Set `ORIGIN` to the public HTTPS origin without a trailing slash and `HOST` to its DNS name. Use the same host for both passes. Choose unused ports and subnets for the new generation. Set `N` to the validator count and `UNITS` to one positive integer per validator, comma-separated. The next network starts with `N=4` and `UNITS=1,1,1,1`; volunteers join after the launch. Equal stakes keep it running when one of the four fails. Each genesis unit locks 100 UCT. This launch starts with a 100 UCT minimum bond and a 200 UCT voting limit. The Foundation can change both after launch. Set `CAPTCHA` to the private site secret file owned by UID 10001 with mode 0400. Use a fresh public generation name starting with `tn-public` directly under the generations root. Use a separate unused pre-pass path with a private generation name starting with `tn-`.

Follow the [host network setting](README.md#host-network-setting) before generating either network. Use the same timing arguments for both passes. The public launch uses test profile 1 with an explicit 8 s EVM target and certified minimum. The generator sets the EVM shard timeout (T2) to 18 s. The root round starts at 800 ms and can end after 500 ms when a shard request is waiting. These are the starting values. The [Foundation](../../docs/operations/foundation-handbook.md#changing-network-timings) can change all four after the governance delay.

For full blocks with four validators, budget at least 1.5 CPU cores per shard node and 1.0 per execution client. See the [measurements](README.md#vr-proof-of-stake-package).

Before the first pre-pass, check all five Docker networks together. The pool check creates temporary networks and removes them. Expect `Docker address pools OK: faucet, edge and 3 automatic networks`. Stop on any error. Free ports and two unused subnets alone cannot guarantee capacity for the three automatic networks.

```bash
python3 deploy/testnet/generate.py --check-network-pools --faucet-subnet "$FAUCET" --edge-subnet "$EDGE" --public-p2p-ip "$P2P"
```

Build the host binary with an empty checkpoint voting list. The check below must print `true`. A build from a previous ceremony can still carry its pin. Set `OLD` and the authenticated `OLD_PIN`. Verify [prior history and retired keys](README.md#retired-root-keys) into a fresh `PRIOR` directory. Record the printed chain ID as `CHAIN`.

```bash
umask 022
git clone --recurse-submodules https://github.com/ristik/unicity-pos-contracts.git "$CONTRACTS"
git -C "$CONTRACTS" checkout --detach "$(jq -er '."vr-contracts"' deploy/testnet/pins.json)"
git -C "$CONTRACTS" submodule update --init --recursive
git clone --recurse-submodules https://github.com/ristik/unicity-pos-contracts.git "$BRIDGE_CONTRACTS"
git -C "$BRIDGE_CONTRACTS" checkout --detach "$(jq -er .contracts deploy/testnet/bridge/pins.json)"
git -C "$BRIDGE_CONTRACTS" submodule update --init --recursive
python3 deploy/testnet/repin_governed.py --check --bft "$BFT" --contracts "$CONTRACTS" --ureth "$URETH"
sudo env PATH="$PATH" bash -c 'command -v go forge cast'
test -r deploy/testnet/faucet/relay.py
test -r deploy/testnet/faucet/gateway.py
go build -o build/tn-keygen ./deploy/testnet/keygen
go build -C "$BFT" -o build/b1genesis ./scripts/b1genesis
make -C "$BFT" build UBFT_LDFLAGS=
"$BFT/build/ubft" build-info --json | jq -e '.checkpointVotingGenerations == []'
sudo python3 deploy/testnet/root_keys.py "$OLD" --public --ubft "$BFT/build/ubft" --utb-genesis-id "$OLD_PIN" --out "$PRIOR"
HISTORY="$PRIOR/history-keys.json"
RETIRED="$PRIOR/retired-root-keys.json"
ARGS=(--vr-pos --utb --aggregator-proof --bridge-receipt-rule --governed-genesis --quality-profile 1 --block-interval-ms 8000 --min-certified-block-interval-ms 8000 --validators "$N" --quality-genesis-units "$UNITS" --governor-signers "$ADDRESSES" --governor-threshold 3 --public-rpc-url "$ORIGIN" --public-p2p-ip "$P2P" --port-offset "$OFFSET" --edge-subnet "$EDGE" --faucet-subnet "$FAUCET" --captcha-sitekey "$SITEKEY" --captcha-secret-file "$CAPTCHA" --prior-generation "$HISTORY" --prior-generation "$RETIRED" --pos-contracts "$CONTRACTS" --vr-fresh-measurement deploy/testnet/measurements/vr-hook-pos16-standing-independent.json --ubft "$BFT/build/ubft" --keygen "build/tn-keygen" --b1genesis "$BFT/build/b1genesis" --keys-dir "$KEYS")
sudo -E env PATH="$PATH" python3 deploy/testnet/generate.py "${ARGS[@]}" --prepare-only --prepare-for "$GEN" --out "$PRE" --chain-id random
PIN=$(sudo jq -er .utb_genesis_id "$PRE/utb-pin.json")
```

The network starts with [aggregator consistency proofs](README.md) on: the roots check in every round that the aggregator only added entries.

**2. Start.** On newer Linux hosts replace the first command below with the [Debian builder](../../docs/operations/testnet/OPERATOR.md#3-build-images-from-exact-revisions) with the same allowlist argument. Check the image allowlist and manifest against `PIN` and `CHAIN`. Verify [genesis and advancing certified heights](../../docs/operations/testnet/OPERATOR.md#5-verify-before-opening-to-the-public) using the new generation's ports. The public startup leaves the faucet signer stopped. Check the root vote journals and reserve space for their growth. Wait for the first certified parent on every shard before timing the two reads. While the parent is unavailable, retry the read for up to three minutes. Keep authorities running. A failed final pass consumes the pre-pass. Check for running authorities before cleanup. Use fresh keys and a new pre-pass and rebuild for the new pin. First run `make -C "$BFT" build` again without the old allowlist. Check `"$BFT/build/ubft" build-info --json | jq -e '.checkpointVotingGenerations | length == 0'` before repeating the pre-pass.

```bash
python3 deploy/testnet/build-images.py --bft-source "$BFT" --ureth-source "$URETH" --aggregator-go-source "$AGG" --checkpoint-voting-generation "$PIN"
python3 deploy/testnet/check_release_cpu.py "$BFT" "$URETH"
IMAGES=deploy/testnet/artifacts/images.json
docker run --rm --network none --user 10001:10001 --entrypoint python3 "$(jq -er .images.guard "$IMAGES")" -c 'from pathlib import Path; [Path(f).read_bytes() for f in ("/app/faucet/relay.py","/app/faucet/gateway.py","/app/faucet/index.html")]'
docker run --rm --network none --user 10001:10001 --entrypoint /bin/sh "$(jq -er .images.signer "$IMAGES")" -c 'test -r /app/backend-entrypoint.sh'
sudo -E env PATH="$PATH" python3 deploy/testnet/generate.py "${ARGS[@]}" --out "$GEN" --public-project-name --chain-id "$CHAIN" --checkpoint-voting-generation "$PIN"
sudo jq -e --arg pin "$PIN" --argjson chain "$CHAIN" --rawfile signers "$ADDRESSES" '
  .chain_id == $chain and .utb.genesis_id == $pin and .aggregator_proof == "aggregator_rsmt_v1" and .pos.governor_threshold == 3 and
  .timing.rootRound == 800 and .timing.earlyEnd == 500 and
  .timing.blockInterval == 8000 and .timing.t2 == 18000 and
  .evm_block.interval_ms == 8000 and .evm_block.certification.minimum_ms == 8000 and
  .evm_block.t2_ms == 18000 and
  (.pos.governor_signers | sort) == ($signers | rtrimstr("\n") | split(",") | sort)
' "$GEN/manifest.json"
sudo python3 deploy/testnet/start_generation.py "$GEN" --public
for i in $(seq 1 "$N"); do
  timeout 180 bash -c 'until sudo python3 deploy/testnet/compose_guard.py --public --require-root "$1" -- exec -T "shard$2" ubft shard-node certified-parent --url http://localhost:9101; do sleep 5; done' bash "$GEN" "$i"
done
```

**3. Bridge.** Check [finalized deployment](bridge/README.md). Check both issuer profiles against the reviewed package pins.

```bash
python3 deploy/testnet/bridge/build-bridge-image.py --bft-source "$BFT" --contracts-source "$BRIDGE_CONTRACTS" --nbp-source "$PLUGINS"
go build -o build/nb2-evidence ./scripts/nb2-evidence
sudo python3 deploy/testnet/bridge/nb2/deploy_nb2.py "$GEN" --public --nb2-evidence "$PWD/build/nb2-evidence"
PUBLIC="$GEN/bridge/nb2/public"
for suffix in "" -batches; do
  file="deploy/testnet/bridge/nb2/issuer-calibration$suffix-v1.json"
  sha=$(jq -er --arg file "$file" '.sha256[$file]' deploy/testnet/governed-inputs.json)
  printf '%s  %s\n' "$sha" "$file" | sha256sum -c -
  sudo python3 deploy/testnet/bridge/nb2/publish_admission.py "$GEN" --public "$PUBLIC/nb2-release.json" "$file" "$PUBLIC/issuer-network$suffix.json" --issuer-network --calibration-sha256 "$sha"
done
```

**4. Stage.** Export in root epoch one. Set `FOUNDRY_ARCHIVE` to the Linux archive pinned in `scripts/ci/lane-pins.json`. Check both inventories. Stage [routes](README.md#one-public-host-name-staging) in an isolated TLS preview. Use fresh `EXPORT` and `WEB`.

```bash
sudo -E env PATH="$PATH" python3 deploy/testnet/vr_release.py "$GEN" --public --out "$EXPORT" --ubft "$BFT/build/ubft" --ureth "$URETH/target/release/unicity-reth" --wallet-dir "$GEN/bridge/nb2/public" --validator-bundle-url "$ORIGIN/release" --validator-foundry-archive "$FOUNDRY_ARCHIVE"
sudo python3 deploy/testnet/public_routes.py "$GEN" --hostname "$HOST" --out "$WEB" --web-root "$WEB" --release-source "$EXPORT"
RELEASE="$WEB/release"
DIGEST=$(sha256sum "$RELEASE/SHA256SUMS" | cut -d' ' -f1)
BUNDLE="$RELEASE/validator-container"
BUNDLE_DIGEST=$(sha256sum "$BUNDLE/SHA256SUMS" | cut -d' ' -f1)
jq --arg sha "$BUNDLE_DIGEST" '{bundleSha256:$sha,imageId,handoffUbftRevision,sourceReleaseSha256,chainId,genesisHash,utbGenesisId}' "$BUNDLE/manifest.json" | sudo tee "$BUNDLE/announcement.json" >/dev/null
(cd "$RELEASE" && sha256sum -c SHA256SUMS && cd validator-container && sha256sum -c SHA256SUMS)
test "$(jq -er '.bridge.sources["native-bridge-plugins"]' "$RELEASE/nb2-release.json")" = "$(jq -er .commit "$DEMO/vendor/native-bridge-plugin.provenance.json")"
jq -e '.evm_block | .interval_ms == 8000 and .certification.minimum_ms == 8000 and .t2_ms == 18000' "$RELEASE/manifest.json"
npm --prefix "$DEMO/wallet" ci
npm --prefix "$DEMO/wallet" run build:release -- "$RELEASE" "$DIGEST"
sudo cp -R "$DEMO/wallet/dist" "$WEB/demo"
```

**5. Preview.** Include the staged zones in the preview HTTP block and the routes in its TLS server block. Set `RESOLVE` to `hostname:port:address` for that listener. Start the isolated preview before verifying the served release. The first checkpoint needs 72 finalized blocks. Check the [catalog](../../docs/operations/sync-seed.md#publishing-execution-checkpoints) and [restore a checkpoint](../../docs/operations/validator-handbook.md#start-from-a-snapshot) on a separate host with a fresh follower volume. Check the signed history and keep the follower out of the election. Compare the validator page with the installed weights and both election clocks. Check that the page shows a 100 UCT minimum bond and a 200 UCT voting limit against the genesis values in `governed-genesis.json`. Use a certificate trusted by both browsers for the preview. Check the release and the preview's RPC before enabling the signer. Test the faucet, gateway and demo in Firefox and Chromium. Connect, fund, burn, save the return backup, reload, redeem and reload again. Check that the paid result persists and Redeem is disabled.

```bash
sudo nginx -t
# Start or reload the isolated preview here.
python3 deploy/testnet/public_routes.py verify-release "$RELEASE" "$ORIGIN/release" --resolve "$RESOLVE"
sudo python3 deploy/testnet/publish_checkpoints.py --generation "$GEN" --public --release "$RELEASE" --release-sha256 "$DIGEST" --max-checkpoint-bytes "$BUDGET"
# The publisher waits for the replica and retries failures after 1, 2 and then 5 minutes.
docker logs --tail 10 "${GEN##*/}-snapshot-publisher-1"
timeout 900 bash -c 'until curl -fsS --resolve "$1" "$2/release/checkpoints/index.json" | jq -e ".checkpoints | length > 0"; do sleep 5; done' bash "$RESOLVE" "$ORIGIN"
curl -fsS --resolve "$RESOLVE" "$ORIGIN/rpc/$CHAIN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' |
  jq -e --arg id "$(printf '0x%x' "$CHAIN")" '.result == $id'
curl -fsS --resolve "$RESOLVE" "$ORIGIN/rpc/$CHAIN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"eth_getBlockByNumber","params":["0x0",false]}' |
  jq -e --arg hash "$(jq -er .genesis_hash "$RELEASE/manifest.json")" '.result.hash == $hash'
sudo python3 deploy/testnet/compose_guard.py --public --require-root "$GEN" -- up -d --no-deps signer
curl -fsS --resolve "$RESOLVE" "$ORIGIN/api/network" | jq -e --argjson id "$CHAIN" --arg hash "$(jq -er .genesis_hash "$RELEASE/manifest.json")" '.chain_id == $id and .genesis_hash == $hash'
curl -fsS --resolve "$RESOLVE" "$ORIGIN/demo/" >/dev/null
```

**6. Switch.** Fill the placeholders only in the [release page](../../docs/operations/testnet/RELEASE.md). Use the public URL `$ORIGIN/release` for `RELEASE`, the staging digests for `RELEASE_DIGEST` and `BUNDLE_DIGEST`, and the verified manifest values from the [release checks](../../docs/operations/testnet/NEXT-NETWORK.md). The shell's `$RELEASE` still names the staging directory. Copy the completed verification table into the [announcement](../../docs/operations/testnet/ANNOUNCEMENT.md) and date it on publication.

The launch does not wait for SDK 4.0.0. If it has shipped, replace the paragraph about the pending release on the release page with “SDK 4.0.0 is available. Use the released version or the browser demo.” The demo keeps its pinned candidate.

With owner approval, switch routes together. Run `sudo nginx -t && sudo nginx -s reload`. Repeat the checks against the public host without the preview mapping. Publish the release page and authenticated announcement after these checks pass.

```bash
python3 deploy/testnet/public_routes.py verify-release "$RELEASE" "$ORIGIN/release"
curl -fsS "$ORIGIN/release/validator-container/announcement.json" | cmp - "$BUNDLE/announcement.json"
curl -fsS "$ORIGIN/release/checkpoints/index.json" | jq -e '.checkpoints | length > 0'
curl -fsS "$ORIGIN/api/network" | jq -e --argjson id "$CHAIN" --arg hash "$(jq -er .genesis_hash "$RELEASE/manifest.json")" '.chain_id == $id and .genesis_hash == $hash'
python3 deploy/testnet/tester-check.py --rpc "$ORIGIN/rpc/$CHAIN" --manifest "$RELEASE/manifest.json" --wait 60
curl -fsS "$ORIGIN/demo/" >/dev/null
```

**Rollback.** Close new ingress. Restore and reload the old routes. Stop the new signer and snapshots. Never restart authorities.

```bash
sudo python3 deploy/testnet/compose_guard.py --public --require-root "$GEN" -- stop signer
sudo python3 deploy/testnet/publish_checkpoints.py --generation "$GEN" --public --stop
```

**7. Retire.** Confirm duties ended. While the old gateway and roots still run, save the final history in a fresh `FINAL` directory. Stop on any missing epoch. Keep the release and retired records. Stop old services by name, authorities last. Rollback ends when authorities stop. After the stop, move the old `tn-public*` directory out of `/srv/testnet`, for example to `/srv/testnet/.retained/`. The generator queries the live roots of every `tn-public*` directory there and refuses if they do not answer.

```bash
sudo python3 deploy/testnet/root_keys.py "$OLD" --public --ubft "$BFT/build/ubft" --utb-genesis-id "$OLD_PIN" --out "$FINAL"
sudo python3 deploy/testnet/compose_guard.py --public --require-root "$OLD" -- stop signer
sudo python3 deploy/testnet/publish_checkpoints.py --generation "$OLD" --public --stop
```

**Foundation operations.** On the owner's machine, use the verified release files `manifest.json` and `deployment.json` in the same directory. Check the RPC and genesis first. Set `VERIFIED` to the checked directory and `RPC` to its scoped endpoint. The script reads the chain ID, registry and multisig from these files. Compare the live signers with `signers.txt`. A signer needs gas for submission.

```bash
foundation() {
  python3 deploy/testnet/foundation.py --dir "$FOUNDATION" --rpc "$RPC" --manifest "$VERIFIED/manifest.json" "$@"
}
foundation show
foundation change reward-rate --rate "$RATE" --dry-run
```

Set `RATE` in UCT per 1,000 certified seconds, from 0 to 10. Only for an approved change, repeat without `--dry-run` and review the preview before answering yes. The script saves the proposal and collects three approvals. Record the printed ID, including the `reward-` prefix for a rate change. Use `foundation finish "$ID" --once` for one pass, which can execute a due proposal, or `foundation finish "$ID"` to wait for both delays, execute when due and check activation. Use `foundation cancel "$ID" --dry-run` to preview cancellation of a queued or scheduled change. Preserve the directory and use `show` after interruptions. See the [timing procedure](../../docs/operations/foundation-handbook.md#changing-network-timings) for changing the four values together. See `foundation change --help` for committee limits, fees, removals and activation.

**Before launch, confirm these decisions and inputs.**

- The owner supplies the five Foundation addresses and confirms the offline backup. Agree on the number of initial validators, their stake units and the testnet profile. Review the starting voting limit, minimum bond, cadence, pool allocation, fee settings and both issuer calibrations against the expected load.
- The operator supplies pinned build paths, a fresh generation name and directories, host and public P2P address, port offset, free subnets, TLS and preview mapping, hCaptcha site key and private configuration, and the checkpoint size budget. Confirm faucet funding and limits.
- Authenticate the prior genesis pin. Save and verify the prior history and retired identities. Prepare a route rollback and keep the old authorities serving.
- Confirm the reviewed package and demo revisions, the SDK release status, the two inventory digests and the trusted announcement channel. Test the preview in both browsers. The owner chooses the cutover time and authorizes the switch. Confirm the end of old duties and verify final history before retirement.
