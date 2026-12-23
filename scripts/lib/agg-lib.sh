# Aggregator-go shard(s) for a paired devnet (scripts/reth-paired-devnet.sh, the any-age final lane, ANYAGE_LANE=1). The protocol 6/7 bridge
# deploy (bridge_deploy_vault, bridge_write_config) was removed with that bridge (bft-core#1106). Definitions only: sourcing this file starts nothing, reads nothing and takes no port.
#
# The caller defines (before calling a function): info, rpc, root_alive, boot_node (helper.sh), stop_pidfile (helper.sh), and the variables
# validators, partitionID, chainID, rethEthBase, rootRpcPort, rootPortStart (helper.sh). Optional: aggPartition (7), DNB_AGG_SHARDS (1).

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lane-slot.sh"   # LANE_SLOT: ports below are shifted into the lane's slot
aggPartition=${aggPartition:-7}
# DNB_AGG_SHARDS=2 runs the aggregator partition as the depth-1 topology of the B3 profile: two aggregator-go shards, 0x40 and 0xc0 (the
# top bit of a state ID picks the shard), each its own BFT shard of the one root chain. 1 (default) is the single full-range shard 0x80.
aggShards=${DNB_AGG_SHARDS:-1}
case "$aggShards" in 1) aggShardIDs=(0x80) ;; 2) aggShardIDs=(0x40 0xc0) ;; *) echo "DNB_AGG_SHARDS must be 1 or 2" >&2; aggShards=1; aggShardIDs=(0x80) ;; esac
# agg_dir K (1-based) is test-nodes/agg for one shard (the layout of the single-shard lane) and test-nodes/agg1, agg2 for two.
agg_dir() { if [ "$aggShards" = 1 ]; then echo test-nodes/agg; else echo "test-nodes/agg$1"; fi; }
agg_conf() { if [ "$aggShards" = 1 ]; then echo "test-nodes/shard-conf-${aggPartition}_0.json"; else echo "test-nodes/shard-conf-${aggPartition}_0-s$1.json"; fi; }
ANYAGE_SHARD_CONF_FN=agg_conf   # the callback scripts/lib/m2-handoff-lib.sh m2_start_root uses under ANYAGE_LANE
# aggregator-go (internal/config/config.go Validate): a shard conf with a non-empty shard ID REQUIRES SHARDING_MODE=bft-shard (with BFT_ENABLED,
# the shard's own conf/PDR and signing key, and SHARDING_CHILD_SHARD_ID unset); the empty shard 0x80 of a one-shard partition REQUIRES standalone.
agg_mode() { if [ "$aggShards" = 1 ]; then echo standalone; else echo bft-shard; fi; }
# The aggregator ports are slot-derived and nothing else: an absolute AGG_PORT would escape the slot reservation (and could meet another slot's aggregator).
[ -z "${AGG_PORT:-}" ] || [ "$AGG_PORT" = "$((3001+LANE_PORT_OFFSET))" ] || { echo "AGG_PORT=$AGG_PORT is not the slot-derived $((3001+LANE_PORT_OFFSET)) (LANE_SLOT=$LANE_SLOT): unset it; the slot sets the aggregator's port" >&2; return 1 2>/dev/null || exit 1; }
agg_port() { echo $((3001+LANE_PORT_OFFSET + $1 - 1)); }

# The aggregator shard configurations, written under test-nodes/ BEFORE the roots start (the roots register every test-nodes/shard-conf-* file).
# The root's aggregator_rsmt_v1 verifier demands an SMT consistency proof with every non-empty certification request; aggregator-go ae08165
# produces none, so by default the aggregator partition runs on m-of-n signature verification only (DNB_AGG_PROOF_TYPE=aggregator_rsmt_v1 for rugregator).
agg_prepare_confs() {
  local k d
  for k in $(seq 1 "$aggShards"); do
    d=$(agg_dir "$k")
    info "aggregator shard configuration (partition $aggPartition, shard ${aggShardIDs[$((k - 1))]})"
    build/ubft shard-node init --home "$d" -g >/dev/null
    build/ubft shard-conf generate --home "$d.conf" --network-id 3 --partition-id "$aggPartition" --partition-type-id "$aggPartition" \
      --shard-id "${aggShardIDs[$((k - 1))]}" --epoch 0 --epoch-start 1 --t2-timeout 5000 ${DNB_AGG_PROOF_TYPE:+--partition-params proof_type=$DNB_AGG_PROOF_TYPE} \
      --node-info "$d/node-info.json" >/dev/null
    cp "$d.conf/shard-conf-${aggPartition}_0.json" "$(agg_conf "$k")"
  done
}

# aggregator-go (SDK3 leaf protocol) as a BFT shard of the live root chain. Needs AGG_BIN, and MongoDB with a replica set at AGG_MONGO.
start_agg() { # K (1-based): one aggregator-go shard
  local k=${1:-1} d port
  d=$(agg_dir "$k"); port=$(agg_port "$k")
  lane_port_preflight "$port" "aggregator $k" && lane_port_preflight "$((29100+LANE_PORT_OFFSET + k))" "aggregator $k bft p2p" || return 1
  : "${AGG_BIN:?set AGG_BIN to the pinned aggregator-go binary}"
  : "${AGG_MONGO:=mongodb://127.0.0.1:$((27117+LANE_PORT_OFFSET))/aggregator?replicaSet=rs0&directConnection=true}"
  local boot
  boot=$(boot_node test-nodes/root1 "$rootPortStart")
  mkdir -p "$d/logs"
  # the UTB lane's patched aggregator takes its genesis history by environment (UTB_AGG_ENV_FN, scripts/lib/utb-lib.sh); no other lane sets it
  local -a utbEnv=()
  if [ -n "${UTB_AGG_ENV_FN:-}" ]; then
    # the callback's status is checked BEFORE its output is split: an incomplete UTB environment is refused, never run without the UTB settings
    local utbOut line
    utbOut=$("$UTB_AGG_ENV_FN" "$k") || { echo "start_agg: the UTB environment of aggregator $k could not be built; not starting it without" >&2; return 1; }
    [ -n "$utbOut" ] || { echo "start_agg: the UTB environment callback printed nothing" >&2; return 1; }
    while IFS= read -r line; do utbEnv+=("$line"); done <<<"$utbOut"   # one assignment per line: paths with spaces stay whole
  fi
  lane_start "$d/pid" "$d/stdout.log" w env PORT=$port HOST=127.0.0.1 ENABLE_DOCS=false ENABLE_CORS=true \
    MONGODB_URI="$AGG_MONGO" MONGODB_DATABASE="$(cat "$d/dbname" 2>/dev/null || { n=dnb_agg${k}_$(date +%s); echo $n | tee "$d/dbname"; })" DISABLE_HIGH_AVAILABILITY=true USE_REDIS_FOR_COMMITMENTS=false \
    SMT_BACKEND=memory SHARDING_MODE=$(agg_mode) LOG_LEVEL=info LOG_FORMAT=text LOG_ENABLE_JSON=false LOG_FILE_PATH="$PWD/$d/logs/aggregator.log" \
    SIGNING_KEY_FILE="$PWD/$d/keys.json" BFT_ENABLED=true BFT_ADDRESS=/ip4/127.0.0.1/tcp/$(((29100+LANE_PORT_OFFSET) + k)) BFT_RPC_ADDRESS=http://127.0.0.1:$rootRpcPort \
    BFT_SHARD_CONF_FILE="$PWD/$(agg_conf "$k")" BFT_TRUST_BASE_FILES="$PWD/test-nodes/trust-base.json" \
    BFT_SHARD_CONF_CHECKPOINT_FILE="$PWD/$d/shard-conf-checkpoint.json" \
    BFT_BOOTSTRAP_ADDRESSES="$boot" \
    ${utbEnv[@]+"${utbEnv[@]}"} "$AGG_BIN" || return 1
  for _ in $(seq 1 60); do curl -fsS "http://127.0.0.1:$port/health" >/dev/null 2>&1 && { info "aggregator-go shard $k up on $port"; return; }; sleep 1; done
  tail -20 "$d/stdout.log" >&2; echo "aggregator shard $k did not become healthy" >&2; return 1
}
start_aggs() { local k; for k in $(seq 1 "$aggShards"); do start_agg "$k" || return 1; done; }
# Stops this run's aggregators by their own pid files, never by a name pattern.
stop_aggs() { local k; for k in $(seq 1 "$aggShards"); do [ -f "$(agg_dir "$k")/pid" ] && stop_pidfile "$(agg_dir "$k")/pid" 'aggregator' || true; done; }
restart_agg() { # [K]: one aggregator shard, or all of them
  local ks=${1:-$(seq 1 "$aggShards")} k
  for k in $ks; do [ -f "$(agg_dir "$k")/pid" ] && stop_pidfile "$(agg_dir "$k")/pid" 'aggregator' || true; done
  sleep 2
  for k in $ks; do start_agg "$k"; done
}

# Fails fast when the root chain is not advancing (the stall that otherwise leaves a deploy waiting for a first block forever).
root_alive() {
  local a b
  a=$(curl -fsS http://127.0.0.1:$rootRpcPort/api/v1/roundInfo | python3 -c "import sys,json;print(json.load(sys.stdin)['roundNumber'])") || return 1
  sleep 8
  b=$(curl -fsS http://127.0.0.1:$rootRpcPort/api/v1/roundInfo | python3 -c "import sys,json;print(json.load(sys.stdin)['roundNumber'])") || return 1
  [ "$b" -gt "$a" ] || { echo "root chain stalled at round $b (see root*/debug.log: 'voter clock skew' / 'in recovery'); a loaded host (concurrent builds) is the known trigger" >&2; return 1; }
}
