# Next network

Owner supplies five Foundation addresses and decides when to go live. Operators do the rest. Use Bash with `set -euo pipefail` from the package checkout. Keep the old network live. Stop on any failure. The five-validator rehearsal took about 62 minutes through retirement, including a rebuild and a second generation. Reserve separate time for approval and public cutover.

**1. Prepare.** Follow [build checks](README.md#build-artifacts-on-linux) and [governed genesis](../../docs/operations/testnet/OPERATOR.md#5a-governed-proof-of-stake). Set `umask 022` **before checkout**. Set `CONTRACTS` to a new checkout path. Update the submodules again after checking out the pin. Use clean pinned sources, free ports and subnets, fresh public `GEN`, private `PRE` and `KEYS`. Check that Docker still has address pools for the automatically assigned networks. With public P2P it needs three in addition to the edge and faucet subnets. Keep Go, Forge and Cast on the host PATH. Check the compiler and test the same PATH under sudo before the pre-pass. Set `OLD` and the authenticated `OLD_PIN`. Verify [prior history and retired keys](README.md#retired-root-keys-1297) into a fresh `PRIOR` directory. Record the printed chain ID as `CHAIN`.

```bash
umask 022
git clone --recurse-submodules https://github.com/ristik/unicity-pos-contracts.git "$CONTRACTS"
git -C "$CONTRACTS" checkout --detach "$(jq -er .contracts deploy/testnet/bridge/pins.json)"
git -C "$CONTRACTS" submodule update --init --recursive
sudo env PATH="$PATH" bash -c 'command -v go forge cast'
test -r deploy/testnet/faucet/relay.py
test -r deploy/testnet/faucet/gateway.py
go build -o build/tn-keygen ./deploy/testnet/keygen
go build -C "$BFT" -o build/b1genesis ./scripts/b1genesis
make -C "$BFT" build
sudo python3 deploy/testnet/root_keys.py "$OLD" --public --ubft "$BFT/build/ubft" --utb-genesis-id "$OLD_PIN" --out "$PRIOR"
HISTORY="$PRIOR/history-keys.json"
RETIRED="$PRIOR/retired-root-keys.json"
ARGS=(--vr-pos --utb --bridge-receipt-rule --governed-genesis --quality-profile 1 --validators "$N" --quality-genesis-units "$UNITS" --governor-signers "$ADDRESSES" --governor-threshold 3 --public-rpc-url "$ORIGIN" --public-p2p-ip "$P2P" --port-offset "$OFFSET" --edge-subnet "$EDGE" --faucet-subnet "$FAUCET" --captcha-sitekey "$SITEKEY" --captcha-secret-file "$CAPTCHA" --prior-generation "$HISTORY" --prior-generation "$RETIRED" --pos-contracts "$CONTRACTS" --vr-fresh-measurement deploy/testnet/measurements/vr-hook-pos16-standing-independent.json --ubft "$BFT/build/ubft" --keygen "build/tn-keygen" --b1genesis "$BFT/build/b1genesis" --keys-dir "$KEYS")
sudo -E env PATH="$PATH" python3 deploy/testnet/generate.py "${ARGS[@]}" --prepare-only --prepare-for "$GEN" --out "$PRE" --chain-id random
PIN=$(sudo jq -er .utb_genesis_id "$PRE/utb-pin.json")
```

**2. Start.** On newer Linux hosts build in the [Bookworm container in section 3b](../../docs/operations/testnet/OPERATOR.md#3-build-images-from-exact-revisions) with the same allowlist argument. Check the image allowlist and manifest against `PIN` and `CHAIN`. Verify [genesis and advancing certified heights](../../docs/operations/testnet/OPERATOR.md#5-verify-before-opening-to-the-public). Wait for the first certified parent on every shard before timing the two reads. While the parent is unavailable, retry the read for up to three minutes. Keep authorities running. A failed final pass consumes the pre-pass. Check for running authorities before cleanup. Use fresh keys and a new pre-pass and rebuild for the new pin. First run `make -C "$BFT" build` again without the old allowlist. Check `"$BFT/build/ubft" build-info --json | jq -e '.checkpointVotingGenerations | length == 0'` before repeating the pre-pass.

```bash
python3 deploy/testnet/build-images.py --bft-source "$BFT" --ureth-source "$URETH" --aggregator-go-source "$AGG" --checkpoint-voting-generation "$PIN"
python3 deploy/testnet/check_release_cpu.py "$BFT" "$URETH"
IMAGES=deploy/testnet/artifacts/images.json
docker run --rm --network none --user 10001:10001 --entrypoint python3 "$(jq -er .images.guard "$IMAGES")" -c 'from pathlib import Path; [Path(f).read_bytes() for f in ("/app/faucet/relay.py","/app/faucet/gateway.py","/app/faucet/index.html")]'
docker run --rm --network none --user 10001:10001 --entrypoint /bin/sh "$(jq -er .images.signer "$IMAGES")" -c 'test -r /app/backend-entrypoint.sh'
sudo -E env PATH="$PATH" python3 deploy/testnet/generate.py "${ARGS[@]}" --out "$GEN" --public-project-name --chain-id "$CHAIN" --checkpoint-voting-generation "$PIN"
sudo python3 deploy/testnet/start_generation.py "$GEN" --public
for i in $(seq 1 "$N"); do
  timeout 180 bash -c 'until sudo python3 deploy/testnet/compose_guard.py --public --require-root "$1" -- exec -T "shard$2" ubft shard-node certified-parent --url http://localhost:9101; do sleep 5; done' bash "$GEN" "$i"
done
```

**3. Bridge.** Check [finalized deployment](bridge/README.md). Check both issuer profiles against the reviewed package pins.

```bash
python3 deploy/testnet/bridge/build-bridge-image.py --bft-source "$BFT" --contracts-source "$CONTRACTS" --nbp-source "$PLUGINS"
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

**4. Stage.** Export in epoch one. Check both inventories. Stage [routes](README.md#one-public-host-name-staging) in an isolated TLS preview. Use fresh `EXPORT` and `WEB`.

```bash
sudo -E env PATH="$PATH" python3 deploy/testnet/vr_release.py "$GEN" --public --out "$EXPORT" --ubft "$BFT/build/ubft" --ureth "$URETH/target/release/unicity-reth" --wallet-dir "$GEN/bridge/nb2/public" --validator-bundle-url "$ORIGIN/release" --validator-foundry-archive "$FOUNDRY_ARCHIVE"
sudo python3 deploy/testnet/public_routes.py "$GEN" --hostname "$HOST" --out "$WEB" --web-root "$WEB" --release-source "$EXPORT"
RELEASE="$WEB/release"
DIGEST=$(sha256sum "$RELEASE/SHA256SUMS" | cut -d' ' -f1)
BUNDLE="$RELEASE/validator-container"
BUNDLE_DIGEST=$(sha256sum "$BUNDLE/SHA256SUMS" | cut -d' ' -f1)
jq --arg sha "$BUNDLE_DIGEST" '{bundleSha256:$sha,imageId,handoffUbftRevision,sourceReleaseSha256,chainId,genesisHash,utbGenesisId}' "$BUNDLE/manifest.json" | sudo tee "$BUNDLE/announcement.json" >/dev/null
(cd "$RELEASE" && sha256sum -c SHA256SUMS && cd validator-container && sha256sum -c SHA256SUMS)
npm --prefix "$DEMO/wallet" ci
npm --prefix "$DEMO/wallet" run build:release -- "$RELEASE" "$DIGEST"
sudo cp -R "$DEMO/wallet/dist" "$WEB/demo"
```

**5. Preview.** Include the staged zones in the preview HTTP block and the routes in its TLS server block. Set `RESOLVE` to `hostname:port:address` for that listener. Start the isolated preview before verifying the served release. The first checkpoint needs 72 finalized blocks. Check the [catalog](../../docs/operations/sync-seed.md#publishing-execution-checkpoints) and [restore a checkpoint](../../docs/operations/validator-handbook.md#start-a-candidate-from-a-checkpoint). Use a certificate trusted by both browsers for the preview. Test the faucet, gateway and demo in Firefox and Chromium. Connect, fund, burn, save the return backup, reload, redeem and reload again. Check that the paid result persists and Redeem is disabled.

```bash
sudo nginx -t
# Start or reload the isolated preview here.
python3 deploy/testnet/public_routes.py verify-release "$RELEASE" "$ORIGIN/release" --resolve "$RESOLVE"
sudo python3 deploy/testnet/publish_checkpoints.py --generation "$GEN" --public --release "$RELEASE" --release-sha256 "$DIGEST" --max-checkpoint-bytes "$BUDGET"
# If the first attempt failed before the replica was ready, wait for a certified
# parent and restart only the publisher. Otherwise the next attempt is six hours away.
docker logs --tail 10 "${GEN##*/}-snapshot-publisher-1"
if docker logs --tail 10 "${GEN##*/}-snapshot-publisher-1" 2>&1 | grep 'checkpoint publication failed:.*connection refused' >/dev/null; then
  docker exec "${GEN##*/}-snapshot-shard-1" ubft shard-node certified-parent --url http://127.0.0.1:29352
  sudo python3 - "$GEN" <<'PYCODE'
import sys
from pathlib import Path
sys.path.insert(0, "deploy/testnet")
import compose_guard
gen = Path(sys.argv[1])
compose_guard.run(gen, "restart", "snapshot-publisher", public=True, require_root=True,
                  extra_files=[gen / "snapshot-replica/compose.json"], timeout=120, check=True)
PYCODE
fi
timeout 480 bash -c 'until curl -fsS --resolve "$1" "$2/release/checkpoints/index.json" | jq -e ".checkpoints | length > 0"; do sleep 5; done' bash "$RESOLVE" "$ORIGIN"
sudo python3 deploy/testnet/compose_guard.py --public --require-root "$GEN" -- up -d --no-deps signer
curl -fsS --resolve "$RESOLVE" "$ORIGIN/api/network" | jq -e --argjson id "$CHAIN" --arg hash "$(jq -er .genesis_hash "$RELEASE/manifest.json")" '.chain_id == $id and .genesis_hash == $hash'
curl -fsS --resolve "$RESOLVE" "$ORIGIN/demo/" >/dev/null
```

**6. Switch.** With owner approval, publish the [release pages and authenticated announcement](../../docs/operations/testnet/NEXT-NETWORK.md). Switch routes together. Run `sudo nginx -t && sudo nginx -s reload`. Repeat the checks against the public host without the preview mapping.

```bash
python3 deploy/testnet/public_routes.py verify-release "$RELEASE" "$ORIGIN/release"
curl -fsS "$ORIGIN/release/validator-container/announcement.json" | cmp - "$BUNDLE/announcement.json"
curl -fsS "$ORIGIN/release/checkpoints/index.json" | jq -e '.checkpoints | length > 0'
curl -fsS "$ORIGIN/api/network" | jq -e --argjson id "$CHAIN" --arg hash "$(jq -er .genesis_hash "$RELEASE/manifest.json")" '.chain_id == $id and .genesis_hash == $hash'
python3 deploy/testnet/tester-check.py --rpc "$ORIGIN/rpc/$CHAIN" --manifest "$RELEASE/manifest.json" --wait 60
curl -fsS "$ORIGIN/demo/" >/dev/null
```

**Stop.** Close new ingress. Restore and reload the old routes. Stop the new signer and snapshots. Never restart authorities.

```bash
sudo python3 deploy/testnet/compose_guard.py --public --require-root "$GEN" -- stop signer
sudo python3 deploy/testnet/publish_checkpoints.py --generation "$GEN" --public --stop
```

**7. Retire.** Confirm duties ended. While the old gateway and roots still run, save the final history in a fresh `FINAL` directory. Stop on any missing epoch. Keep the release and retired records. Stop old services by name, authorities last. Rollback ends when authorities stop.

```bash
sudo python3 deploy/testnet/root_keys.py "$OLD" --public --ubft "$BFT/build/ubft" --utb-genesis-id "$OLD_PIN" --out "$FINAL"
sudo python3 deploy/testnet/compose_guard.py --public --require-root "$OLD" -- stop signer
sudo python3 deploy/testnet/publish_checkpoints.py --generation "$OLD" --public --stop
```
