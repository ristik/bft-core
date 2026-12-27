# Next network

The operator announces the launch date, the release URL and the SHA-256 digests of the two inventories. Wait for that announcement. Use a fresh account and test UCT only.

## Release values

Use the authenticated announcement for `RELEASE`, `RELEASE_DIGEST` and `BUNDLE_DIGEST`. The two inventories cover different files. In an empty directory, use Bash, curl, jq and GNU coreutils. Stop if a check fails.

```bash
set -euo pipefail
BUNDLE="$RELEASE/validator-container"
curl -fsS "$RELEASE/SHA256SUMS" -o release.sums
curl -fsS "$BUNDLE/SHA256SUMS" -o bundle.sums
printf '%s  release.sums\n%s  bundle.sums\n' "$RELEASE_DIGEST" "$BUNDLE_DIGEST" | sha256sum -c -
fetch_checked() {
  local url=$1 file=$2 sums=$3
  curl -fsS "$url/$file" -o "$file"
  awk -v file="$file" '$2 == file' "$sums" | sha256sum -c -
}
fetch_checked "$RELEASE" utb-genesis.id release.sums
fetch_checked "$BUNDLE" manifest.json bundle.sums
mv manifest.json validator.json
fetch_checked "$RELEASE" manifest.json release.sums
CHAIN_ID=$(jq -er .chain_id manifest.json)
GENESIS_HASH=$(jq -er .genesis_hash manifest.json)
PIN=$(jq -er .utb.genesis_id manifest.json)
RPC=$(jq -er .rpc_url manifest.json)
jq -e '{network_id, election: .pos.election, custody: .pos.custody, rounds: .pos.cadence_rounds, seconds: .pos.cadence_seconds}' manifest.json
IMAGE_ID=$(jq -er .imageId validator.json)
HANDOFF_REVISION=$(jq -er .handoffUbftRevision validator.json)
test "$PIN" = "$(cat utb-genesis.id)"
jq -e --argjson chain "$CHAIN_ID" --arg hash "$GENESIS_HASH" --arg pin "$PIN" --arg digest "$RELEASE_DIGEST" \
  '.format == "unicity.validator-container.v1" and .platform == "linux/amd64" and .chainId == $chain and .genesisHash == $hash and .utbGenesisId == $pin and .sourceReleaseSha256 == $digest' validator.json
test "$RPC" = "${RELEASE%/release}/rpc/$CHAIN_ID"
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
mkdir seed
fetch_checked "$RELEASE" seed/manifest.json release.sums
```

The fixed starting seed is under `$RELEASE/seed/`. Use the live catalog at `$RELEASE/checkpoints/index.json` for a checkpoint. Verify the selected checkpoint against `$PIN`.

## Demo

Open the wallet at `${RELEASE%/release}/demo/` in Firefox or Chromium. Get test UCT from `${RELEASE%/release}/faucet/`. The wallet fills in return limits at connection. Check the fee budget before burning. The validator page is at `${RELEASE%/release}/demo/pos.html`.

For validators, continue with [moving to the next network](UPGRADE.md). For proof verification, see [SDK revisions](TESTER.md#7-integrate-with-the-wallet-or-nb2).
