# Next network

Use the operator's authenticated announcement for the release URL and the SHA-256 digests of the two inventories. Use a fresh account and test UCT only.

## Release values

Start Bash in an empty directory. Install curl, jq and GNU coreutils. Enter the HTTPS release URL ending in `/release` and the two 64-digit digests. Keep this shell open for the next steps. Stop on any error.

```bash
set -euo pipefail
umask 077
read -rp 'Release URL: ' RELEASE
read -rp 'Release inventory SHA-256: ' RELEASE_DIGEST
read -rp 'Validator inventory SHA-256: ' BUNDLE_DIGEST
[[ $RELEASE == https://*/release && $RELEASE_DIGEST =~ ^[0-9a-f]{64}$ && $BUNDLE_DIGEST =~ ^[0-9a-f]{64}$ ]]
BUNDLE="$RELEASE/validator-container"
curl -fsS "$RELEASE/SHA256SUMS" -o release.sums
curl -fsS "$BUNDLE/SHA256SUMS" -o bundle.sums
printf '%s  release.sums\n%s  bundle.sums\n' "$RELEASE_DIGEST" "$BUNDLE_DIGEST" | sha256sum -c -
fetch_checked() {
  local url=$1 file=$2 sums=$3
  curl -fsS "$url/$file" -o "$file"
  awk -v file="$file" '$2 == file { print; count++ } END { if (count != 1) exit 1 }' "$sums" | sha256sum -c -
}
fetch_checked "$RELEASE" utb-genesis.id release.sums
fetch_checked "$BUNDLE" manifest.json bundle.sums
mv manifest.json validator.json
fetch_checked "$RELEASE" manifest.json release.sums
CHAIN_ID=$(jq -er .chain_id manifest.json)
GENESIS_HASH=$(jq -er .genesis_hash manifest.json)
PIN=$(jq -er .utb.genesis_id manifest.json)
RPC=$(jq -er .rpc_url manifest.json)
jq -e '{network_id, evm_block, registry: .pos.registry, election: .pos.election,
        custody: .pos.custody, rewardPool: .pos.rewardPool,
        rounds: .pos.cadence_rounds, seconds: .pos.cadence_seconds}' manifest.json
IMAGE_ID=$(jq -er .imageId validator.json)
HANDOFF_REVISION=$(jq -er .handoffUbftRevision validator.json)
test "$PIN" = "$(cat utb-genesis.id)"
jq -e --argjson chain "$CHAIN_ID" --arg hash "$GENESIS_HASH" --arg pin "$PIN" --arg digest "$RELEASE_DIGEST" \
  '.format == "unicity.validator-container.v1" and .platform == "linux/amd64" and .chainId == $chain and .genesisHash == $hash and .utbGenesisId == $pin and .sourceReleaseSha256 == $digest' validator.json
test "$RPC" = "${RELEASE%/release}/rpc/$CHAIN_ID"
if jq -e 'has("nodeRevision")' validator.json >/dev/null; then
  # A renewed bundle pins both executables in the separately authenticated inventory.
  jq -e '.nodeRevision == .handoffUbftRevision and .nodeSha256 == .handoffUbftSha256
         and (.nodeRevision | test("^[0-9a-f]{40}$")) and (.nodeSha256 | test("^[0-9a-f]{64}$"))' validator.json
else
  test "$HANDOFF_REVISION" = "$(jq -er .artifacts.sources.bft manifest.json)"
fi
printf 'Chain %s\nGenesis %s\nEntryID %s\nRPC %s\nImage %s\nNode revision %s\n' \
  "$CHAIN_ID" "$GENESIS_HASH" "$PIN" "$RPC" "$IMAGE_ID" "$HANDOFF_REVISION"
rpc_result() {
  curl -fsS --max-time 10 -H 'Content-Type: application/json' --data \
    "$(jq -nc --arg method "$1" --argjson params "$2" '{jsonrpc:"2.0",id:1,method:$method,params:$params}')" "$RPC" |
    jq -er 'select(.id == 1 and .error == null) | .result'
}
test "$(rpc_result eth_chainId '[]')" = "$(printf '0x%x' "$CHAIN_ID")"
test "$(rpc_result net_version '[]')" = "$CHAIN_ID"
test "$(rpc_result eth_getBlockByNumber '["0x0",false]' | jq -er .hash)" = "$GENESIS_HASH"
```

The checked manifest gives the root network ID, election intervals and contract addresses. Read the bridge and issuer digests from `release.sums`. Check the bridge release and starting seed before use.

```bash
fetch_checked "$RELEASE" nb2-release.json release.sums
fetch_checked "$RELEASE" deployment.json release.sums
fetch_checked "$RELEASE" vr-deployment.json release.sums
SEAL_REGISTRY=$(jq -er .sealRegistry vr-deployment.json)
test "$(jq -er .registry vr-deployment.json)" = "$(jq -er .pos.registry manifest.json)"
printf 'Seal registry %s\n' "$SEAL_REGISTRY"
jq -e --arg rpc "$RPC" --argjson chain "$CHAIN_ID" --arg hash "$GENESIS_HASH" --arg pin "$PIN" '
  .package.rpcUrl == $rpc and .package.chainId == $chain and .package.genesisHash == $hash and
  .trust.genesisEntryId == $pin
' nb2-release.json
jq -e --slurpfile release manifest.json '
  . as $deployment | $release[0].pos as $pos |
  ["registry","custody","election","rewardPool"] |
  all(. as $key | $pos[$key] != null and ($pos[$key] | ascii_downcase) == ($deployment[$key] | ascii_downcase))
' deployment.json
mkdir seed
fetch_checked "$RELEASE" seed/manifest.json release.sums
```

Compare the printed values with the [release page](RELEASE.md). The fixed starting seed is under `$RELEASE/seed/`. Use the live catalog at `$RELEASE/checkpoints/index.json` for a checkpoint. Verify the selected checkpoint against `$PIN`.

## Demo

Open the wallet at `${RELEASE%/release}/demo/` in Firefox or Chromium. Get test UCT from `${RELEASE%/release}/faucet/`. The wallet fills in return limits at connection. Check the fee budget before burning. The validator page is at `${RELEASE%/release}/demo/pos.html`.

For a new validator, continue with [install and join](UPGRADE.md#validator-operators). For proof verification, see [SDK revisions](TESTER.md#7-integrate-with-the-wallet-or-nb2).
