#!/usr/bin/env bash
set -euo pipefail
rpc=$1 agg=$2 chain=$3 history=$4
here=$PWD/scripts/nb2-t7
scratch=$(mktemp -d "$NB2_OUT/.driver.XXXXXX")
driver_pid=
archive_pid=
cleanup() {
  trap '' TERM HUP INT
  if [[ -n "$driver_pid" ]]; then kill -TERM "$driver_pid" 2>/dev/null || true; wait "$driver_pid" || true; fi
  stop_archive
  rm -rf -- "$scratch"
}
stop_archive() {
  if [[ -n "$archive_pid" ]]; then
    kill -TERM "$archive_pid" 2>/dev/null || true
    wait "$archive_pid" || true
    archive_pid=
  fi
}
trap cleanup EXIT
trap 'exit 143' HUP INT TERM
run_driver() {
  "$@" &
  driver_pid=$!
  local rc=0
  wait "$driver_pid" || rc=$?
  driver_pid=
  return "$rc"
}
umask 077
# The paired lane funds this well-known development account in its disposable genesis.
printf '%s\n' 'test test test test test test test test test test test junk' >"$scratch/mnemonic"
openssl rand -hex 24 >"$scratch/password"
if [[ "${BRIDGE_RULE:-0}" = 1 ]]; then
  # bft-core#1355: the graph is created by the dedicated deployer whose planned nonces the genesis emitter table pins
  printf '%s\n' "$BRIDGE_DEPLOYER_KEY" >"$scratch/deployer-key"
  CAST_UNSAFE_PASSWORD=$(<"$scratch/password") cast wallet import sender --keystore-dir "$scratch" --private-key "$(<"$scratch/deployer-key")" >/dev/null
  export NB2_DEPLOYER NB2_PINNED_EMITTERS
  NB2_DEPLOYER=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["deployer"])' "${BRIDGE_DIR:-test-nodes/bridge-receipts}/plan.json")
  NB2_PINNED_EMITTERS=$(python3 -c 'import json,sys;p=json.load(open(sys.argv[1]));print(json.dumps(p["native"]))' "${BRIDGE_DIR:-test-nodes/bridge-receipts}/plan.json")
else
  CAST_UNSAFE_PASSWORD=$(<"$scratch/password") cast wallet import sender --keystore-dir "$scratch" --mnemonic "$scratch/mnemonic" >/dev/null
fi
printf '%s\n' '{"type":"module"}' >"$scratch/package.json"
cp "$here/driver.ts" "$here/receipt.ts" "$scratch/"
sed -n 's/^const testKeyHex = "\([0-9a-f]*\)"$/\1/p' scripts/evmtx/main.go >"$scratch/send-key"
test -s "$scratch/send-key"
ln -s "$NB2_PLUGIN/packages/native-bridge-plugin/lib" "$scratch/sdk"
ln -s "$NB2_PLUGIN/wallet" "$scratch/wallet"
cp test-nodes/utb-genesis.id "$NB2_OUT/trust.pin"
cp test-nodes/execution-genesis-hash "$NB2_OUT/execution.pin"
cp test-nodes/utb/utb-manifest.json "$NB2_OUT/utb-manifest.json"
"$UTB_VERIFIER" fetch --url "$history" --out "$NB2_OUT/trust.cbor"
"$UTB_VERIFIER" verify --bundle "$NB2_OUT/trust.cbor" --pin "$(cat "$NB2_OUT/trust.pin")"
cp -R testvectors/nb2-continuation-v1.1-supplement/descriptors "$NB2_OUT/"
jq -n --arg commit "$(jq -r .ureth "$NB2_OUT/pins.json")" --arg digest "$(sha256sum "$URETH_BIN" | cut -d' ' -f1)" \
  '{ureth:$commit,binaries:{"unicity-reth":$digest}}' >"$NB2_OUT/descriptors/build-index.json"
{
  git rev-parse HEAD
  sha256sum build/ubft "$UTB_VERIFIER" "$AGG_BIN" "$URETH_BIN" "$NB2_PLUGIN/package-lock.json" "$NB2_OUT/plugin-lib.sha256"
  go version -m "$AGG_BIN"
} >"$NB2_OUT/builds.txt"
driver=( "$NB2_PLUGIN/node_modules/.bin/tsx" "$scratch/driver.ts" "$NB2_OUT" "$rpc" "$agg" "$chain"
  "${NB2_ARTIFACTS:-$NB2_CONTRACTS/out}" "$here/create.py" "$scratch" )
if [[ "${NB2_QUALIFY_OFFLINE:-0}" = 1 ]]; then
  openssl rand -hex 32 >"$scratch/relayer-key"
  python3 "$here/probe-qualification.py" archive "$rpc" "$chain" "$(cat "$NB2_OUT/execution.pin")" \
    "$scratch/archive-url" >"$NB2_OUT/preferred-archive.log" 2>&1 &
  archive_pid=$!
  for ((i = 0; i < 50; ++i)); do [[ -s "$scratch/archive-url" ]] && break; sleep .1; done
  export NB2_RECEIPT_PRIMARY_RPC="$(<"$scratch/archive-url")"
  export NB2_RECEIPT_ALT_RPC="http://127.0.0.1:$(("${rpc##*:}" + 1))"
  NB2_QUALIFY_COSTS=1 run_driver "${driver[@]}"
  [[ -s "$scratch/offline-burn.private.json" ]]
  NB2_RESUME_STAGE=checkpoint run_driver "${driver[@]}"
  stop_archive
  NB2_RESUME_STAGE=load run_driver "${driver[@]}"
  NB2_RESUME_STAGE=settle run_driver "${driver[@]}"
else
  run_driver "${driver[@]}"
fi

if [[ -n "${NB2_SCENARIO_DRIVER:-}" ]]; then
  rm -rf -- "$scratch"
  run_driver "$NB2_SCENARIO_DRIVER" "$NB2_OUT" "$rpc" "$agg"
fi
