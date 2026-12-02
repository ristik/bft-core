#!/usr/bin/env bash
set -euo pipefail
rpc=$1 agg=$2 chain=$3 history=$4
export NB2_HISTORY_URL="$history"
here=$PWD/scripts/nb2-t7
source "$here/shutdown.sh"
scratch=$(mktemp -d "$NB2_OUT/.driver.XXXXXX")
driver_pid=
archive_pid=
load_pid=
cleanup() {
  trap '' TERM HUP INT
  local pids=()
  [[ -z "$driver_pid" ]] || pids+=("$driver_pid")
  [[ -z "$load_pid" ]] || pids+=("$load_pid")
  [[ -z "$archive_pid" ]] || pids+=("$archive_pid")
  pids+=($(jobs -p))
  nb2_stop_targets 10 ${pids[@]+"${pids[@]}"} || exit 1
  rm -rf -- "$scratch"
}
stop_archive() {
  if [[ -n "$archive_pid" ]]; then
    nb2_stop_targets 10 "$archive_pid" || return 1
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
python3 "$here/descriptors.py" --pins "$NB2_OUT/pins.json" --plugin-source "$NB2_PLUGIN_SOURCE" \
  "$PWD" "$NB2_URETH_SOURCE" "$NB2_PLUGIN" "$URETH_BIN" "$NB2_OUT/descriptors" "$NB2_OUT/plugin-lib.sha256"
{
  git -C "$PWD" rev-parse HEAD
  sha256sum build/ubft "$UTB_VERIFIER" "$AGG_BIN" "$URETH_BIN" "$NB2_PLUGIN/package-lock.json" "$NB2_OUT/plugin-lib.sha256"
  go version -m "$AGG_BIN"
} >"$NB2_OUT/builds.txt"
# Only the paced artifact set has constructor support for the spacing override.
if jq -e '.sealSpacingAbi == true' "$NB2_OUT/pins.json" >/dev/null; then
  if [[ -z "${NB2_SEAL_SPACING:-}" ]]; then
    NB2_SEAL_SPACING=$(python3 "$here/seal_spacing.py" "test-nodes/shard-conf-8_0.json")
  fi
else
  if [[ "${NB2_SEAL_SPACING:-0}" != 0 ]]; then
    echo "NB2_SEAL_SPACING requires the paced contract pins" >&2
    exit 2
  fi
  NB2_SEAL_SPACING=0
fi
export NB2_SEAL_SPACING
printf '%s\n' "$NB2_SEAL_SPACING" >"$NB2_OUT/seal-spacing.txt"
driver=( "$NB2_PLUGIN/node_modules/.bin/tsx" "$scratch/driver.ts" "$NB2_OUT" "$rpc" "$agg" "$chain"
  "${NB2_ARTIFACTS:-$NB2_CONTRACTS/out}" "$here/create.py" "$scratch" )
if [[ "${NB2_QUALIFY_ERC20:-0}" = 1 ]]; then
  NB2_SCENARIO_DRIVER= NB2_QUALIFY_OFFLINE=0 NB2_QUALIFY_COSTS=0 NB2_QUALIFY_CUSTODY=0 \
    NB2_ROUTE=both NB2_SPLIT_DEPTH=1 run_driver "${driver[@]}"
elif [[ "${NB2_QUALIFY_OFFLINE:-0}" = 1 ]]; then
  openssl rand -hex 32 >"$scratch/relayer-key"
  openssl rand -hex 32 >"$scratch/load-key"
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
  if [[ "${NB2_OFFLINE_EXTERNAL:-0}" = 1 ]]; then
    # The run directory is private. Keep this pointer out of the evidence index.
    printf '%s\n' "$scratch" >"$NB2_OUT/.offline-handoff"
    if [[ "${NB2_OFFLINE_PEAK:-0}" = 1 ]]; then
      NB2_RESUME_STAGE=load "${driver[@]}" &
      load_pid=$!
    else
      NB2_RESUME_STAGE=load run_driver "${driver[@]}"
    fi
    for ((i = 0; i < 900; ++i)); do
      [[ ! -e "$NB2_OUT/.offline-handoff" ]] && break
      if [[ -n "$load_pid" ]] && ! kill -0 "$load_pid" 2>/dev/null; then
        wait "$load_pid"
        load_pid=
      fi
      sleep 1
    done
    [[ ! -e "$NB2_OUT/.offline-handoff" ]]
    [[ -s "$NB2_OUT/$NB2_QUALIFY_CASE/offline-result.json" ]]
    if [[ -n "$load_pid" ]]; then wait "$load_pid"; load_pid=; fi
  elif [[ "${NB2_OFFLINE_PEAK:-0}" = 1 ]]; then
    NB2_RESUME_STAGE=load "${driver[@]}" &
    load_pid=$!
    NB2_RESUME_STAGE=settle run_driver "${driver[@]}"
    wait "$load_pid"
    load_pid=
  else
    NB2_RESUME_STAGE=load run_driver "${driver[@]}"
    NB2_RESUME_STAGE=settle run_driver "${driver[@]}"
  fi
else
  run_driver "${driver[@]}"
fi

if [[ -e "$NB2_OUT/FlatReceipts.receipt.json" ]]; then
  python3 "$here/probe-qualification.py" "$NB2_OUT" "$PWD" FlatReceipts.receipt.json
fi

if [[ "${NB2_QUALIFY_ERC20:-0}" = 1 ]]; then
  source "$here/erc20-drive.sh"
fi

if [[ -n "${NB2_SCENARIO_DRIVER:-}" ]]; then
  rm -rf -- "$scratch"
  run_driver "$NB2_SCENARIO_DRIVER" "$NB2_OUT" "$rpc" "$agg"
fi
