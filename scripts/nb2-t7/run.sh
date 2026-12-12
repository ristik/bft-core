#!/usr/bin/env bash
# Run from a fresh, dedicated bft-core checkout on the dev server.
set -euo pipefail
cd "$(dirname "$0")/../.."
source scripts/nb2-t7/shutdown.sh
mongo_timeout=timeout
if command -v gtimeout >/dev/null; then mongo_timeout=gtimeout; fi
if [[ "${NB2_ERC20_ADMISSION:-0}" = 1 && "${NB2_QUALIFY_ERC20:-0}" != 1 ]]; then
  echo 'NB2_ERC20_ADMISSION=1 requires NB2_QUALIFY_ERC20=1' >&2
  exit 2
fi
: "${NB2_OUT:?absolute path to a new evidence directory}"
: "${NB2_CONTRACTS:?pinned contracts checkout with full build}"
: "${NB2_PLUGIN:?pinned plug-in source checkout}"
: "${AGG_BIN:?pinned aggregator executable}"
: "${URETH_BIN:?pinned ureth executable}"
: "${NB2_URETH_SOURCE:?checkout containing the pinned Ureth source}"
NB2_LANE_SLOT=${NB2_LANE_SLOT:-2}
case "$NB2_LANE_SLOT" in
  0|2|wait) ;;
  3)
    : "${NB2_HOST_NETNS:?host namespace identity required for slot 3}"
    : "${NB2_MONGO_BIN_DIR:?local MongoDB binaries required for slot 3}"
    [[ "$(readlink /proc/self/ns/net)" != "$NB2_HOST_NETNS" &&
       "$(ip -o link show | wc -l)" -eq 1 ]] && ip -o link show dev lo up | grep -q . ||
      { echo "NB2 slot 3 requires a separate loopback-only namespace" >&2; exit 2; }
    ;;
  *) echo "NB2 T7 requires private slot 0, 2 or isolated slot 3" >&2; exit 2 ;;
esac
[[ "$NB2_OUT" = /* && ! -e "$NB2_OUT" && ! -e test-nodes ]] ||
  { echo "T7 requires a new absolute evidence path and a fresh checkout" >&2; exit 2; }
if [[ -n "${NB2_SCENARIO_DRIVER:-}" ]]; then
  [[ "$NB2_SCENARIO_DRIVER" = /* && -f "$NB2_SCENARIO_DRIVER" && -x "$NB2_SCENARIO_DRIVER" ]] ||
    { echo "NB2_SCENARIO_DRIVER must be an absolute path to a local executable" >&2; exit 2; }
fi
pin_set=${NB2_PINS:-scripts/nb2-t7/qualification-pins.json}
selected_pins=$(jq -e 'select(type == "object")' "$pin_set")
for component in contracts plugin ureth; do
  case "$component" in
    contracts) checkout=$NB2_CONTRACTS ;;
    plugin) checkout=$NB2_PLUGIN ;;
    ureth) checkout=$NB2_URETH_SOURCE ;;
  esac
  revision=$(jq -er ".$component" <<<"$selected_pins")
  [[ "$(git -C "$checkout" rev-parse HEAD)" = "$revision" &&
     -z "$(git -C "$checkout" status --porcelain --untracked-files=no)" ]] ||
    { echo "T7 needs a clean $component checkout at $revision" >&2; exit 2; }
done
aggregator_commit=$(jq -er .aggregator <<<"$selected_pins")
aggregator_info=$(go version -m "$AGG_BIN")
[[ "$(sed -n 's/.*vcs.revision=//p' <<<"$aggregator_info")" = "$aggregator_commit" &&
   "$(sed -n 's/.*vcs.modified=//p' <<<"$aggregator_info")" = false ]] ||
  { echo "T7 needs an aggregator built from clean revision $aggregator_commit" >&2; exit 2; }
[[ "$("$URETH_BIN" --version | awk '/Commit SHA/ {print $3}')" = "$revision" ]] ||
  { echo "T7 needs a Ureth binary at $revision" >&2; exit 2; }
harness_commit=$(git -C . rev-parse HEAD)
bft_commit=$(jq -r '.bft // empty' <<<"$selected_pins")
if [[ -n "$bft_commit" ]]; then
  git merge-base --is-ancestor "$bft_commit" "$harness_commit" ||
    { echo "T7 harness must contain the selected BFT release $bft_commit" >&2; exit 2; }
else
  bft_commit=$harness_commit
fi
git -C . rev-parse --verify "$bft_commit^2" >/dev/null 2>&1 ||
  { echo "T7 requires a BFT merge commit, got $bft_commit" >&2; exit 2; }
for binary in build/ubft build/utb-evidence; do
  [[ -x "$binary" ]]
  build_info=$(go version -m "$binary")
  [[ "$(sed -n 's/.*vcs.revision=//p' <<<"$build_info")" = "$bft_commit" ]]
  [[ "$(sed -n 's/.*vcs.modified=//p' <<<"$build_info")" = false ]]
done
mkdir -m 700 "$NB2_OUT"
pins=$NB2_OUT/pins.json
jq --arg bft "$bft_commit" '. + {bft: $bft}' <<<"$selected_pins" >"$pins"
cp build/utb-evidence "$NB2_OUT/utb-evidence"
export BFT_SOURCE_COMMIT="$bft_commit"
export POST_M2A_URETH_BIN="$URETH_BIN" POST_M2A_URETH_COMMIT="$revision"
export UTB_COMPONENTS="contracts=$(jq -r .contracts "$pins") aggregator-commit=$aggregator_commit aggregator-binary=sha256:$(sha256sum "$AGG_BIN" | cut -d' ' -f1) ureth=$POST_M2A_URETH_COMMIT"
export NB2_T7_LANE=1 M2_PROFILE2=1 Q3_B1=1 SIGNING=authority DNB_AGG_SHARDS=1
if [[ "${VR_LANE:-0}" = 1 ]]; then
  # The paired VR entry point enables UTB after checking for conflicting lanes.
  export UTB_LANE=0 VR_CONTRACTS="$NB2_CONTRACTS"
else
  export UTB_LANE=1
fi
export M2_RUN_LOG_DIR="$NB2_OUT/paired" UTB_VERIFIER="$NB2_OUT/utb-evidence"
lane_owner=${NB2_LANE_OWNER:-nb2-t7}
lane_token=
claim=
lane_pid=
mongo_started=
mongo_pid=
mongo_data=
plugin_build=$(mktemp -d "$NB2_OUT/.plugin.XXXXXX")
cleanup() {
  trap '' TERM HUP INT
  local pid remaining release_status=0 slot=${claim%% *} groups=()
  [[ -z "$lane_pid" ]] || groups+=("-$lane_pid")
  # Include a job started just before a signal arrived, even before $! was saved.
  for pid in $(jobs -p); do
    [[ "$pid" = "$mongo_pid" ]] || groups+=("-$pid")
  done
  if ! nb2_stop_targets 60 ${groups[@]+"${groups[@]}"}; then
    echo 'NB2 retained the slot claim because its process groups are still running' >&2
    exit 1
  fi
  if [[ -n "$mongo_pid" ]]; then
    if ! nb2_stop_targets 60 "-$mongo_pid"; then
      echo 'NB2 retained the slot claim because its local MongoDB is still running' >&2
      exit 1
    fi
  elif [[ -n "$mongo_started" ]]; then
    "$mongo_timeout" -k 5s 30s bash scripts/ci/mongo-up.sh down "$NB2_OUT/mongo" || true
    # the container's reading goes through deploy/testnet/docker_guard.py (bft-core#1623): present, unreadable and refused all leave it
    # unconfirmed; only "absent" (exit 3) lets the slot claim go
    mongo_state=0   # present unless the guard says otherwise
    "$mongo_timeout" -k 5s 15s python3 deploy/testnet/docker_guard.py exists container "$CI_MONGO_NAME" >/dev/null || mongo_state=$?
    if [[ "$mongo_state" -ne 3 ]]; then
      echo "NB2 retained the slot claim because it could not confirm MongoDB stopped ($CI_MONGO_NAME, exit $mongo_state)" >&2
      exit 1
    fi
  fi
  if [[ -n "$mongo_data" ]]; then rm -rf -- "$mongo_data"; fi
  if [[ -n "$lane_token" ]]; then
    (unset LANE_SLOT; scripts/lane-slot.sh release --owner "$lane_owner" --token "$lane_token") || release_status=$?
  fi
  rm -rf -- "$plugin_build"
  # A token-only lookup returns 2 if acquisition never published a claim.
  if [[ "$release_status" -ne 0 && ( -n "$claim" || "$release_status" -ne 2 ) ]]; then
    printf 'NB2 could not release slot %s claim (owner %s, token %s). The claim may still be held.\n' \
      "${slot:-unknown}" "$lane_owner" "$lane_token" >&2
    exit "$release_status"
  fi
}
trap cleanup EXIT
trap 'exit 143' HUP INT TERM
export NB2_PLUGIN_SOURCE="$NB2_PLUGIN"
bash scripts/nb2-t7/build-plugin.sh "$NB2_PLUGIN_SOURCE" "$(jq -r .plugin "$pins")" "$plugin_build/source"
export NB2_PLUGIN="$plugin_build/source"
(
  cd "$NB2_PLUGIN"
  find packages/native-bridge-plugin/lib -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
) >"$NB2_OUT/plugin-lib.sha256"
if [[ "${NB2_QUALIFY_ERC20:-0}" = 1 ]]; then
  source scripts/nb2-t7/erc20-build.sh
fi
lane_token=$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen)
# the lane's Mongo container belongs to this lane's claim, not to its log directory: one id, passed to `up` and `down` (bft-core#1623)
export CLAIM_ID=$(scripts/lane-slot.sh claim-id)
[ -z "${RESUME:-}" ] || export CLAIM_ID=$RESUME   # a resumed claim keeps its own id, so the teardown names what it tore down
# Bash defers the launcher's signal trap until this foreground acquisition finishes.
# Let the helper finish even when the terminal signals the whole process group.
acquire() (
  trap '' TERM HUP INT
  scripts/lane-slot.sh acquire --owner "$lane_owner" --profile paired-default --token "$lane_token" --slot "$1"
)
if [[ "$NB2_LANE_SLOT" = wait ]]; then
  while :; do
    for slot in 0 2; do
      if claim=$(acquire "$slot" 2>"$plugin_build/acquire.log"); then
        break 2
      else
        rc=$?
      fi
      if [[ "$rc" != 75 ]]; then
        cat "$plugin_build/acquire.log" >&2
        exit "$rc"
      fi
    done
    sleep 10
  done
else
  claim=$(acquire "$NB2_LANE_SLOT")
fi
read -r LANE_SLOT _ <<<"$claim"
export LANE_SLOT
# Each launcher job owns its process group, including descendants of the paired lane.
set -m
printf '%s\n' "$LANE_SLOT" >"$NB2_OUT/slot.txt"
if [[ "$LANE_SLOT" = 3 ]]; then
  readlink /proc/self/ns/net >"$NB2_OUT/network-namespace.txt"
  cat /proc/sys/net/ipv4/ip_local_port_range >"$NB2_OUT/namespace-port-range.txt"
  ip -o addr show >"$NB2_OUT/namespace-addresses.txt"
  ip route show table main >"$NB2_OUT/namespace-routes.txt"
  source scripts/lib/lane-slot.sh
  port=$((27117 + LANE_PORT_OFFSET))
  mkdir "$NB2_OUT/mongo"
  mongo_data=$(mktemp -d "$NB2_OUT/.mongo-data.XXXXXX")
  cp "$NB2_MONGO_BIN_DIR/image.txt" "$NB2_OUT/mongo/mongo-image.txt"
  sha256sum "$NB2_MONGO_BIN_DIR/"{mongod,mongosh} >"$NB2_OUT/mongo/binaries.sha256"
  "$NB2_MONGO_BIN_DIR/mongod" --dbpath "$mongo_data" --replSet rs0 \
    --bind_ip 127.0.0.1 --port "$port" >"$NB2_OUT/mongo/mongo.log" 2>&1 &
  mongo_pid=$!
  mongo_shell=("$NB2_MONGO_BIN_DIR/mongosh" --quiet --port "$port")
  for _ in $(seq 1 60); do
    kill -0 "$mongo_pid"
    if "${mongo_shell[@]}" --eval 'db.adminCommand({ping:1}).ok' 2>/dev/null | grep -qx 1; then break; fi
    sleep 1
  done
  "${mongo_shell[@]}" --eval "rs.initiate({_id:'rs0',members:[{_id:0,host:'127.0.0.1:$port'}]})" \
    >"$NB2_OUT/mongo/rs-initiate.txt" 2>&1
  for _ in $(seq 1 60); do
    kill -0 "$mongo_pid"
    if "${mongo_shell[@]}" --eval 'db.hello().isWritablePrimary' 2>/dev/null | grep -qx true; then break; fi
    sleep 1
  done
  "${mongo_shell[@]}" --eval 'db.hello().isWritablePrimary' | grep -qx true
  ss -lnt >"$NB2_OUT/loopback-listeners.txt"
else
  export CI_MONGO_NAME="nb2-t7-$lane_token"
  mongo_started=1
  bash scripts/ci/mongo-up.sh up "$NB2_OUT/mongo" &
  lane_pid=$!
  wait "$lane_pid"
  nb2_stop_targets 60 "-$lane_pid"
fi
bash scripts/reth-paired-devnet.sh 4 10 &
lane_pid=$!
set +m
rc=0
wait "$lane_pid" || rc=$?
exit "$rc"
