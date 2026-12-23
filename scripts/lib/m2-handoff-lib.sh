#!/usr/bin/env bash
# Functions of the M2 profile-2 handoff lane, shared with the H3 assignment lane.
# Definitions only: sourcing starts nothing. Needs reth-paired-devnet.sh context (rpc, pyget, validators, ...).

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/portable.sh"
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lane-slot.sh"   # LANE_SLOT: ports below are shifted into the lane's slot
m2_rpc_port() { echo $(((25866+LANE_PORT_OFFSET) + $1 - 1)); }
m2_p2p_port() { echo $((rootPortStart + $1 - 1)); }
m2_root_addr() { boot_node "test-nodes/root$1" "$(m2_p2p_port "$1")"; }
m2_online_validators() {
  if [ "${M2A_VALIDATOR1_WIPED:-0}" = 1 ] && [ "${M2A_VALIDATOR1_RESTORED:-0}" != 1 ]; then
    echo "2 3 4"
  else
    echo "1 2 3 4"
  fi
}

m2_wait_root_epoch() {
  local node=$1 epoch=$2 i seen
  for i in $(seq 1 120); do
    seen=$(curl -fsS "http://127.0.0.1:$(m2_rpc_port "$node")/api/v1/roundInfo" 2>/dev/null |
      python3 -c 'import json,sys; print(json.load(sys.stdin).get("epochNumber",""))' 2>/dev/null) || seen=
    [ "$seen" = "$epoch" ] && return 0
    sleep 1
  done
  return 1
}

m2_start_root() { # node installEpoch bootnode  (an empty install epoch starts a root that is not yet a member: a follower of the committee, as a joiner does before its Commit)
  local node=$1 epoch=$2 boot=$3 port pid i conf
  local -a shardConfArgs=(--shard-conf "$fullShardConf")
  local -a bootArgs=() installArgs=()
  [ "$epoch" -lt 2 ] || installArgs=(--install-handoff-epoch "$epoch")   # the flag is refused below epoch 2: a root started at the genesis epoch (the joiner's follower) takes none
  [ -z "$boot" ] || bootArgs=(--bootnodes "$boot")   # the first root of a cold network has no bootnode, as at genesis
  if [ "${Q3_B1:-0}" = 1 ] && [ "${P85_LANE:-0}" != 1 ] && [ "${VR_LANE:-0}" != 1 ]; then shardConfArgs+=(--q3-lane --genesis-identities test-nodes/genesis-identities.json); fi   # Q3 #50: the coupled runtime (verified history, install journal, V3 handoffs)
  if [ "${VR_LANE:-0}" = 1 ]; then   # a restarted root of a VR generation keeps VR mode: the VR identities, --vr-deployment and its ureth (scripts/lib/vr-lib.sh)
    # the flags come from the VR library through the name it exports (VR_ROOT_FLAGS_FN), as P85's do through M2_ROOT_FLAGS_FN: the other lanes
    # that source this file (the Q4 dry run resolves every command by name) need not carry the VR library
    declare -F "${VR_ROOT_FLAGS_FN:-}" >/dev/null || source scripts/lib/vr-lib.sh || { echo "m2_start_root: VR_LANE needs scripts/lib/vr-lib.sh" >&2; return 1; }
    declare -F "${VR_ROOT_FLAGS_FN:-}" >/dev/null || { echo "m2_start_root: the VR lane's VR_ROOT_FLAGS_FN is not a defined function" >&2; return 1; }
    [ -s "${VR_DIR:-test-nodes/vr}/vr-deployment.json" ] && [ -s "${VR_DIR:-test-nodes/vr}/genesis-identities.json" ] ||
      { echo "m2_start_root: the VR generation's deployment or identities are missing: refusing to restart root $node outside VR mode" >&2; return 1; }
    shardConfArgs+=(--q3-lane $("$VR_ROOT_FLAGS_FN" "$node" "http://127.0.0.1:$(( ${rethEthBase:-(18545+LANE_PORT_OFFSET)} + node - 1 ))"))
  fi
  if [ "${P85_LANE:-0}" = 1 ]; then   # a restarted root of the proof-of-stake lane runs the same coupled runtime and P85 executor
    # the flags come from the P85 library (its steps file sources it), called through a name the lane exports: the other lanes that source this
    # file (the Q4 dry run resolves every command by name) need not carry the P85 library
    declare -F "${M2_ROOT_FLAGS_FN:-}" >/dev/null || { echo "m2_start_root: the P85 lane's M2_ROOT_FLAGS_FN is not a defined function" >&2; return 1; }
    shardConfArgs+=(--q3-lane $("$M2_ROOT_FLAGS_FN" "$node" "http://127.0.0.1:${rethEthBase:-$((18545+LANE_PORT_OFFSET))}"))
  fi
  # a root of a deployment whose EVM shards carry the B1 registry (--b1-profile) refuses a handoff above the registry's 16 members at admission, as
  # the shards do (owner §49: the generic limit is 256, the B1 member ceiling stays 16)
  if [ -n "${EVM_B1_PROFILE:-}" ]; then
    case " ${shardConfArgs[*]} " in *" --q3-lane "*) shardConfArgs+=(--b1-registry) ;; esac
  fi
  port=$(m2_rpc_port "$node")
  if [ "${F8_MIXED_LANE:-0}" = 1 ]; then
    for conf in test-nodes/shard-conf-f8-a-left.json test-nodes/shard-conf-f8-a-right.json test-nodes/shard-conf-f8-b-left.json; do
      shardConfArgs+=(--shard-conf "$conf")
    done
  fi
  if [ "${ANYAGE_LANE:-0}" = 1 ]; then   # the any-age lane's aggregator partition: a restarted root must list its shard(s), or the first block it recovers that contains them is refused
    # the callback is set by scripts/lib/agg-lib.sh (ANYAGE_SHARD_CONF_FN=agg_conf); other lanes never load it, so the name is not a static dependency of this library
    [ -n "${ANYAGE_SHARD_CONF_FN:-}" ] && declare -F "$ANYAGE_SHARD_CONF_FN" >/dev/null || { echo "m2_start_root: ANYAGE_LANE needs scripts/lib/agg-lib.sh (ANYAGE_SHARD_CONF_FN)" >&2; return 1; }
    local k; for k in $(seq 1 "${aggShards:-1}"); do shardConfArgs+=(--shard-conf "$("$ANYAGE_SHARD_CONF_FN" "$k")"); done
  fi
  if [ "${UTB_LANE:-0}" = 1 ]; then   # a restarted root of the UTB lane keeps the profile: the flags come from the UTB library through a name the lane exports
    declare -F "${UTB_ROOT_FLAGS_FN:-}" >/dev/null || source scripts/lib/utb-lib.sh || return 1
    declare -F "${UTB_ROOT_FLAGS_FN:-}" >/dev/null || { echo "m2_start_root: the UTB lane's UTB_ROOT_FLAGS_FN is not a defined function" >&2; return 1; }
    shardConfArgs+=($("$UTB_ROOT_FLAGS_FN" "$node")) || return 1
  fi
  lane_port_preflight "$(m2_p2p_port "$node")" "root$node p2p" && lane_port_preflight "$port" "root$node rpc" || return 1
  mkdir -p "test-nodes/root$node"
  for i in $(seq 1 90); do
    UBFT_Q4_SHIM_DIR="${Q4_SHIM_DIR:+$Q4_SHIM_DIR/root$node}" lane_start "test-nodes/root$node/pid" "test-nodes/root$node/debug.log" a ${Q4_ROOT_BIN:-build/ubft} root-node run --home "test-nodes/root$node" \
      --address "/ip4/127.0.0.1/tcp/$(m2_p2p_port "$node")" \
      ${bootArgs[@]+"${bootArgs[@]}"} --trust-base test-nodes/trust-base.json \
      "${shardConfArgs[@]}" --profile-3 ${installArgs[@]+"${installArgs[@]}"} \
      ${M2_IN_PROCESS_SWITCH:+--in-process-epoch-switch="$M2_IN_PROCESS_SWITCH"} \
      --rpc-server-address "127.0.0.1:$port" --log-format text --log-level debug || return 1
    pid=$(cat "test-nodes/root$node/pid")
    sleep 2
    if kill -0 "$pid" 2>/dev/null; then
      local ready
      for ready in $(seq 1 30); do
        lsof -nP -t -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | grep -qx "$pid" && return 0
        local state
        state=$(ps -o stat= -p "$pid" 2>/dev/null | tr -d ' ')
        [ -n "$state" ] && [[ "$state" != Z* ]] || break
        sleep 1
      done
      state=$(ps -o stat= -p "$pid" 2>/dev/null | tr -d ' ')
      if [ -n "$state" ] && [[ "$state" != Z* ]]; then return 1; fi
    fi
    # Only this failed startup attempt is retried. A root that reached
    # readiness already returned above and must never get this exemption.
    if [ -n "${LANE_LIFECYCLE_DIR:-}" ] && [ "$i" -lt 90 ]; then echo "$pid retry" >>"$LANE_LIFECYCLE_DIR/stops"; fi
    wait "$pid" 2>/dev/null || true
    sleep 1
  done
  return 1
}

m2_next_trust_base() {
  local epoch=$1 replace=$2 new=$3 previous=$4 out=$5 i infos=()
  for i in $previous; do
    if [ "$i" != "$replace" ]; then infos+=(--node-info "test-nodes/root$i/node-info.json"); fi
  done
  infos+=(--node-info "test-nodes/root$new/node-info.json")
  build/ubft trust-base generate --home test-nodes --network-id 3 --epoch "$epoch" \
    --epoch-start "$((epoch * 100000))" --previous-trust-base "test-nodes/trust-base-epoch$((epoch-1)).json" \
    --output-file-name "$out" "${infos[@]}" >/dev/null
  for i in $previous; do
    if [ "$i" != "$replace" ]; then
      build/ubft trust-base sign --home "test-nodes/root$i" --trust-base "test-nodes/$out" >/dev/null
    fi
  done
  build/ubft trust-base sign --home "test-nodes/root$new" --trust-base "test-nodes/$out" >/dev/null
}

m2_archive_root_state() {
  local node=$1 epoch=$2 file
  local archive="test-nodes/root${node}/pre-epoch-${epoch}-state"
  mkdir -p "$archive"
  for file in rootchain.db trustbase.db root-trust-history.db orchestration.db; do
    if [ -e "test-nodes/root${node}/$file" ]; then
      # Every store is archived as a COPY and stays in place: they are one consistent set. rootchain.db holds the committed blocks, the durable control cuts and
      # the root-record log (#488); orchestration.db holds the configurations derived from the committed handoffs, which the block store is checked against at
      # start (a block's stored shard configuration must be the one the derived history gives for its round); the two trust stores hold the installed epochs.
      # Moving any of them aside leaves the others describing a root that is at another epoch, and the restart is refused ("shard ... stores configuration X,
      # committed history derives Y"; "the root does not hold it"). An operator's restart keeps them all. M2_ARCHIVE_MOVE_STATE=1 restores the old behaviour
      # (every store moved, a root that starts from genesis state and fetches the epochs again), for a test that wants exactly that.
      if [ "${M2_ARCHIVE_MOVE_STATE:-0}" != 1 ]; then
        cp -R "test-nodes/root${node}/$file" "$archive/$file" || return 1
      else
        mv "test-nodes/root${node}/$file" "$archive/$file" || return 1
      fi
    fi
  done
}

m2_send_paid() {
  local epoch=$1 nonce=${M2_NEXT_NONCE:-$2} expected='' sent='' i receipt block hash status log j rpcPort logValidator targets
  # The transaction goes to every online validator (their pools do not gossip on an older ureth), or, with LANE_TX_FANOUT=one (ureth with transaction gossip, ristik/ureth#34), to
  # the first one only: the others must receive it from it.
  targets=$(m2_online_validators); [ "${LANE_TX_FANOUT:-all}" != one ] || targets=${targets%% *}
  for i in $targets; do
    sent=$(lane_go_run evmtx -send -eth-url "http://127.0.0.1:$((rethEthBase+i-1))" \
      -chain-id "${M2_CHAIN_ID:-31337}" -nonce "$nonce" 2>&1) || { echo "m2_send_paid: evmtx failed on validator $i (nonce $nonce): $sent" >&2; return 1; }
    [[ "$sent" = 0x* ]] || { echo "m2_send_paid: validator $i returned no transaction hash (nonce $nonce): $sent" >&2; return 1; }
    [ -z "$expected" ] || [ "$expected" = "$sent" ] || { echo "m2_send_paid: validators disagree on the transaction hash: $expected vs $sent" >&2; return 1; }
    expected=$sent
  done
  for j in $(seq 1 180); do
    rpcPort=$((rethEthBase + $(m2_online_validators | awk '{print $1}') - 1))
    receipt=$(rpc "http://127.0.0.1:$rpcPort" eth_getTransactionReceipt "[\"$expected\"]")
    status=$(echo "$receipt" | pyget "['result']['status']")
    hash=$(echo "$receipt" | pyget "['result']['blockHash']")
    if [ "$status" = 0x1 ] && [ -n "$hash" ] && [ "$hash" != None ]; then
      block=${hash#0x}
      logValidator=$(m2_online_validators | awk '{print $1}')
      log="test-nodes/evm$logValidator/debug.log"
      if grep -Eq "msg=\"certificate admitted\" block=$block .*rootEpoch=$epoch([[:space:]]|$)" "$log"; then
        if [ "${M2_PAID_REGISTRY_CHECK:-1}" = 0 ]; then
          # a lane with its own registry layout (H3, layout 2) checks the registry itself
          echo "paid epoch $epoch nonce $nonce hash=$expected"
          if [ -n "${M2_NEXT_NONCE:-}" ]; then M2_NEXT_NONCE=$((nonce + 1)); fi
          return 0
        fi
        local registry=0xff00000000000000000000000000000000000002 assignment cursor
        assignment=$(rpc "http://127.0.0.1:$rpcPort" eth_getStorageAt "[\"$registry\",\"$m2_epoch_slot\",\"latest\"]" | pyget "['result']")
        cursor=$(rpc "http://127.0.0.1:$rpcPort" eth_getStorageAt "[\"$registry\",\"$m2_cursor_slot\",\"latest\"]" | pyget "['result']")
        local registryOk=false shardEpoch=
        if [ "$(registry_layout)" = 2 ]; then
          # Layout 2 separates the root epoch (m2_epoch_slot) from the shard assignment epoch, which a coupled
          # configuration-only advance leaves unchanged.
          shardEpoch=$(rpc "http://127.0.0.1:$rpcPort" eth_getStorageAt "[\"$registry\",\"$m2_shard_epoch_slot\",\"latest\"]" | pyget "['result']")
          if [ "$(python3 -c "print(int('$assignment',16))" 2>/dev/null)" = "$epoch" ] &&
             [ "$(python3 -c "print(int('$shardEpoch',16))" 2>/dev/null)" = "${M2_EXPECT_SHARD_EPOCH:-0}" ]; then registryOk=true; fi
        elif [ "$(python3 -c "print(int('$assignment',16))" 2>/dev/null)" = "$epoch" ] &&
             [ "$(python3 -c "print(int('$cursor',16))" 2>/dev/null)" = "$((epoch-1))" ]; then
          registryOk=true
        fi
        if $registryOk; then
          echo "paid epoch $epoch nonce $nonce hash=$expected registryRootEpoch=$epoch transitionCursor=$((epoch-1)) layout=$(registry_layout)"
          if [ -n "${M2_NEXT_NONCE:-}" ]; then M2_NEXT_NONCE=$((nonce + 1)); fi
          return 0
        fi
      fi
    fi
    sleep 2
  done
  return 1
}

m2_measure_pause() {
  local old=$1 new=$2
  local logValidator
  logValidator=$(m2_online_validators | awk '{print $1}')
  python3 - "test-nodes/evm$logValidator/debug.log" "$old" "$new" <<'PY' | tee -a test-nodes/m2-pauses.log
from datetime import datetime
from pathlib import Path
import re,sys
path,old,new=sys.argv[1],sys.argv[2],sys.argv[3]
last=None; first=None
for line in Path(path).read_text(errors='replace').splitlines():
    if 'msg="certificate admitted"' not in line: continue
    epoch=re.search(r'rootEpoch=(\d+)',line)
    stamp=re.search(r'time=(\S+)',line)
    if not epoch or not stamp: continue
    time=datetime.strptime(stamp.group(1),'%Y-%m-%dT%H:%M:%S.%f%z')
    if epoch.group(1)==old: last=time
    if epoch.group(1)==new and first is None: first=time
if last is None or first is None or first < last:
    print(f'handoff {old}->{new} certification pause=unmeasured: missing ordered epoch certificates in {path}')
    raise SystemExit(0)
print(f'handoff {old}->{new} certification pause={(first-last).total_seconds():.3f}s')
PY
}

# The authority survives each shard restart. Advance one key at a time and wait for
# a durable replica acknowledgement before moving to the next configured peer.
# A validator is somebody's archive replica only if another validator names it (helper.sh archive_replicas_of). One nobody names has no peer that ever logs an
# acknowledgement for it, so waiting for one cannot succeed. The wait reads the other validators' operator status (the publishers that name the restarted one) and the restarted validator's own.
m2_is_archive_replica() { # validator
  local k
  # Replication exists only where the devnet enabled the archive (EVM_ARCHIVE_ROOT: the H3 lane and the Q3 lane built on it, the M2a restore, the F7 mode). A lane
  # without it (the F8 mixed lane) names no replicas at all, the nodes' operator status lists none, and there is no catch-up to wait for.
  [ -n "${EVM_ARCHIVE_ROOT:-}" ] || return 1
  for k in $(seq 1 "$validators"); do
    [ "$k" = "$1" ] && continue
    case " $(archive_replicas_of "$k" "$validators") " in *" $1 "*) return 0 ;; esac
  done
  return 1
}

# The newest certified block (by root round) any online validator has admitted: the head a restarted replica must acknowledge.
m2_latest_certified_hash() {
  python3 - $(m2_online_validators) <<'PY'
from pathlib import Path
import re,sys
best=(-1,'')
for node in sys.argv[1:]:
    path=Path(f'test-nodes/evm{node}/debug.log')
    if not path.exists(): continue
    for line in path.read_text(errors='replace').splitlines():
        if 'msg="certificate admitted"' not in line: continue
        block=re.search(r'\bblock=([0-9a-f]{64})\b',line)
        round_=re.search(r'\brootRound=(\d+)',line)
        if block and round_ and int(round_.group(1)) > best[0]:
            best=(int(round_.group(1)),block.group(1))
print(best[1])
PY
}

# The number of a certified block, read from any online validator's execution client.
m2_block_number() { # hash
  local k n
  for k in $(m2_online_validators); do
    n=$(rpc "http://127.0.0.1:$((rethEthBase + k - 1))" eth_getBlockByHash "[\"0x$1\",false]" | pyget "['result']['number']") || continue
    if [ -n "$n" ] && [ "$n" != None ]; then echo $((n)); return 0; fi
  done
  return 1
}

# m2_replica_brief <validator>: what the validator's operator status endpoint answers, one line (each replica's acknowledged height and error, or the HTTP
# code and body of a refusal), for the wait's progress output.
m2_replica_brief() {
  local out code body
  out=$(curl -sS -m 8 -w '\n%{http_code}' "http://$(evm_validator_rpc_addr "$1")/api/v1/operator/status" 2>&1) || { printf 'v%s: curl failed: %s\n' "$1" "$(echo "$out" | tr '\n' ' ' | cut -c1-200)"; return 0; }
  code=${out##*$'\n'}; body=${out%$'\n'*}
  if [ "$code" = 200 ]; then
    printf 'v%s: %s\n' "$1" "$(printf '%s' "$body" | jq -c '[.replicas[]? | {r: .replica[-6:], h: .lastAcknowledgedHeight, e: (.error // "")}]' 2>&1 | cut -c1-240)"
  else
    printf 'v%s: HTTP %s %s\n' "$1" "$code" "$(printf '%s' "$body" | tr '\n' ' ' | cut -c1-200)"
  fi
}

# m2_replica_acked <publisher> <replica peer id> <height>: succeeds when the publisher's operator status shows that replica durably acknowledged a block at or above
# <height> (archivewiring.OperatorStatus.Replicas: the heights come from the durable frontier acknowledgements). The replica's "error" field is NOT gated on: it is the
# publisher's latest process-local transfer diagnostic, not state, and it stays non-empty (archive stream resets, verifier refusals) in a busy lane while the acknowledged
# height keeps advancing (Q3 run 59: heights 74-75 against a head of 14, with a refusal text on most replicas). It is printed by m2_replica_brief while the wait is pending.
m2_replica_acked() {
  curl -fsS -m 8 "http://$(evm_validator_rpc_addr "$1")/api/v1/operator/status" 2>/dev/null |
    jq -e --arg r "$2" --argjson h "$3" '[.replicas[] | select(.replica == $r)] | (length > 0) and all(.lastAcknowledgedHeight >= $h)' >/dev/null 2>&1
}

# m2_wait_archive_replica_catchup <validator> <unused> [head]: waits until the restarted validator is caught up as an archive replica through a certified head. The head
# is the newest certified block when the validator was restarted (computed now if omitted). Caught up means two things, both read from the nodes' durable operator
# status (not from a log line, which is emitted only when a publisher had to retry records a replica was behind on, so a replica that never fell behind never logs it):
#   peer: every online validator that names this one as a replica reports that replica's last acknowledged height at or above the head's height;
#   node: this validator's own two replicas have acknowledged that height too, i.e. it resumed replicating.
# The second argument is kept for callers that still pass the log position of the restart.
m2_wait_archive_replica_catchup() {
  local target=$1 latestHash=${3:-} source i targetId peerAck nodeAck publishers r headNumber
  targetId=$(evm_validator_id "$target") || return 1
  [ -n "$latestHash" ] || latestHash=$(m2_latest_certified_hash)
  [ -n "$latestHash" ] || { echo "cannot find a certified archive head before restarting validator $target" >&2; return 1; }
  headNumber=$(m2_block_number "$latestHash") || { echo "cannot read the height of certified head $latestHash" >&2; return 1; }
  echo "waiting for archive replica $target ($targetId) to acknowledge certified head $latestHash (height $headNumber)"
  for i in $(seq 1 120); do
    peerAck=true; nodeAck=true; publishers=0
    for source in $(m2_online_validators); do
      [ "$source" = "$target" ] && continue
      case " $(archive_replicas_of "$source" "$validators") " in
        *" $target "*) publishers=$((publishers + 1)); m2_replica_acked "$source" "$targetId" "$headNumber" || peerAck=false ;;
      esac
    done
    [ "$publishers" -gt 0 ] || peerAck=false
    for r in $(archive_replicas_of "$target" "$validators"); do
      m2_replica_acked "$target" "$(evm_validator_id "$r")" "$headNumber" || nodeAck=false
    done
    if $peerAck && $nodeAck; then
      echo "archive replica $target caught up through $latestHash (height $headNumber) and resumed replication"
      return 0
    fi
    if [ $((i % 15)) -eq 0 ]; then
      echo "still waiting for archive replica $target after ${i}s (peer_ack=$peerAck over $publishers publishers, node_ack=$nodeAck)"
      for source in $(m2_online_validators); do m2_replica_brief "$source"; done
    fi
    sleep 1
  done
  echo "archive replica $target did not catch up through certified head $headNumber within 120s" >&2
  return 1
}

# Advance the authorities (default 1..4) to the successor scope: root trust `trustFile` and shard configuration `$3` (default the genesis
# full configuration: a root-only advance). `$4` lists the validators to advance. M2_ADVANCE_TOLERATE_STOPPED=1 lets a validator whose node
# is already stopped be advanced and restarted (the H3 lane holds validators down on purpose). Unless M2_ADVANCE_NO_REPLICA_WAIT=1, once EVERY listed authority
# has advanced it waits for each restarted archive replica to catch up through the certified head taken at its restart (m2_wait_archive_replica_catchup); a
# lane that holds validators down on purpose skips it (replicas that are down cannot acknowledge).
m2_advance_authorities() {
  local epoch=$1 trustFile=$2 conf=${3:-$fullShardConf} ids=${4:-1 2 3 4} i offline rootBoot onlineValidators bootnodes startLine addr
  local -a catchups=()
  [ "${SIGNING:-local}" = authority ] || return 0
  rootBoot=$(m2_root_addr 1) || return 1
  onlineValidators=$(m2_online_validators)
  for i in $ids; do
    offline=false
    if [ "$i" = 1 ] && [ "${M2A_VALIDATOR1_WIPED:-0}" = 1 ] && [ "${M2A_VALIDATOR1_RESTORED:-0}" != 1 ]; then
      offline=true
    else
      # Observers (the T6 finality monitor) treat a planned restart as an expected outage, not a failure.
      mkdir -p test-nodes/post-m2a-evidence/restarting && : >"test-nodes/post-m2a-evidence/restarting/$i"
      stop_one_evm_validator "$i" || [ "${M2_ADVANCE_TOLERATE_STOPPED:-0}" = 1 ] || return 1
    fi
    source helper.sh
    authority_advance_scope "$i" "$epoch" "test-nodes/$trustFile" "$conf" || return 1
    build/ubft signing-authority replace-session \
      --operator-socket "test-nodes/auth$i/operator.sock" \
      --operator-credential "test-nodes/auth$i/operator.cred" \
      --out "test-nodes/auth$i/client.cred" || return 1
    if ! $offline; then
      bootnodes=$(evm_bootnodes_for_peers "$rootBoot" "$i" $onlineValidators) || return 1
      startLine=$(wc -l < "test-nodes/evm$i/debug.log")
      start_one_evm_validator "$i" "$validators" "$partitionID" "$rootBoot" engine-api rpc "$bootnodes" || return 1
      # The planned-restart marker covers the whole outage, so it is removed only once the validator's RPC endpoint accepts connections again: the process is up well
      # before its listener is, and a fast machine (a CI runner) completes stop, advance and start between two samples of an observer that reads the marker.
      addr=$(evm_validator_rpc_addr "$i")
      for _ in $(seq 1 120); do (exec 3<>"/dev/tcp/${addr%:*}/${addr##*:}") 2>/dev/null && break; sleep 0.5; done
      [ "${M2_ADVANCE_NO_REPLICA_WAIT:-0}" = 1 ] || ! m2_is_archive_replica "$i" || catchups+=("$i:$startLine:$(m2_latest_certified_hash)")
    fi
    rm -f "test-nodes/post-m2a-evidence/restarting/$i"
    echo "authority $i advanced to root epoch $epoch"
  done
  # The replica catch-up is waited for after EVERY authority has advanced, not after each restart: until the other validators' authorities are at the
  # new root epoch they refuse to sign in it ("signing-context-mismatch"), so with the EVM certifying a restarted validator cannot catch up while the
  # rest are still on the old scope, and waiting for it before advancing them would wait for itself.
  local entry rest
  for entry in ${catchups[@]+"${catchups[@]}"}; do
    i=${entry%%:*}; rest=${entry#*:}
    m2_wait_archive_replica_catchup "$i" "${rest%%:*}" "${rest#*:}" || return 1
  done
}

# Use the latest common canonical EVM head only after each validator has logged
# its positive-height certificate admission. A log line from one root node is
# not a freshness or quorum check, and its subscription may have zero receivers.
m2_latest_certified_parent() {
  local i url head block hash blockNumber expectedHead= expectedHash= hashLower
  for i in $(m2_online_validators); do
    url="http://127.0.0.1:$((rethEthBase+i-1))"
    head=$(rpc "$url" eth_blockNumber '[]' | pyget "['result']") || return 1
    [[ "$head" = 0x* ]] || return 1
    block=$(rpc "$url" eth_getBlockByNumber "[\"$head\",false]") || return 1
    hash=$(printf '%s' "$block" | pyget "['result']['hash']") || return 1
    blockNumber=$(printf '%s' "$block" | pyget "['result']['number']") || return 1
    [ -n "$hash" ] && [ "$hash" != None ] && [ "$blockNumber" = "$head" ] || return 1
    hashLower=$(printf '%s' "$hash" | tr '[:upper:]' '[:lower:]')
    grep -Eq "msg=\"certificate admitted\" block=${hashLower#0x} .*height=[1-9][0-9]* round=[0-9]+ rootRound=[0-9]+" \
      "test-nodes/evm$i/debug.log" || return 1
    if [ -z "$expectedHead" ]; then
      expectedHead=$head
      expectedHash=$hashLower
    elif [ "$head" != "$expectedHead" ] || [ "$hashLower" != "$expectedHash" ]; then
      return 1
    fi
  done
  printf '%s\n' "$expectedHash"
}

# The fresh-B1 layout has one handoff flow, the Q3 flow (scripts/lib/q3-flow-lib.sh): the root's V3 candidate for the next committee, one readiness receipt
# from every successor entity (its root key, after checking its BFT node, shard service and paired Ureth), then the proposal that carries the receipts. A
# same-members handoff changes the root epoch and nothing else: no EVM assignment is built or named (Q3_NO_ASSIGNMENT). The unit weights keep scheme 2's
# arithmetic at W=4, root quorum 3.
m2_b1_prepare() { # roots
  local roots=$1 n
  n=$(echo "$roots" | wc -w | tr -d ' ')
  if [ -z "${M2_B1_READY:-}" ]; then
    source scripts/lib/h3-lib.sh
    source scripts/lib/q3-lib.sh
    source scripts/lib/q3-flow-lib.sh
    Q3_DIR=${Q3_DIR:-test-nodes/q3}
    H3_DIR=$Q3_DIR
    H3_LOOP_MARK=$H3_DIR/loop-mark
    H3_REGISTRY=0xff00000000000000000000000000000000000002
    mkdir -p "$Q3_DIR"; : >>"$Q3_DIR/commands.log"; : >>"$Q3_DIR/pins.txt"
    q3_execution_pins || return 1
    M2_B1_READY=1
  fi
  H3_ROOTS=$roots; H3_ONLINE=$roots; Q3_ENTITIES=$roots
  Q3_WEIGHTS=; for _ in $roots; do Q3_WEIGHTS+="${Q3_WEIGHTS:+ }1"; done
  Q3_TOTAL_WEIGHT=$n; Q3_ROOT_QUORUM=$((2 * n / 3 + 1)); Q3_EVM_TOTAL_WEIGHT=$n; Q3_EVM_QUORUM=$((n / 2 + 1))
}

m2_config_only_handoff() { # epoch roots oldRpcs (the roots' RPC endpoints are the flow's own, h3_root_rpcs)
  local epoch=$1 roots=$2 oldEpoch=$(($1-1))
  m2_b1_prepare "$roots" || return 1
  Q3_NEXT_EPOCH=$epoch Q3_SUFFIX=-m2e$epoch Q3_NO_ASSIGNMENT=1 q3_trust_base_v3 "$epoch" || return 1
  Q3_NEXT_EPOCH=$epoch Q3_SUFFIX=-m2e$epoch Q3_NO_ASSIGNMENT=1 h3_retry_handoff "$oldEpoch" q3_attempt || { echo "same-members handoff to epoch $epoch did not commit" >&2; return 1; }
  m2_install_epoch "$epoch" "$roots"
}

m2_restart_roots_for_install() { # epoch roots
  local epoch=$1 roots=$2 i waitStep first boot prev
  first=$(echo "$roots" | awk '{print $1}')
  # Every root restarts on the install epoch; each fetches and verifies the committed bundle.
  for i in $roots; do
    prev=$(echo "$roots" | tr ' ' '\n' | grep -vx "$i" | head -1)
    boot=$(m2_root_addr "$prev")
    stop_pidfile "test-nodes/root$i/pid" 'ubft root-node' || return
    for waitStep in $(seq 1 50); do
      lsof -nP -iTCP:"$(m2_rpc_port "$i")" -sTCP:LISTEN >/dev/null 2>&1 || break
      sleep 0.2
    done
    m2_archive_root_state "$i" "$epoch" || return
    m2_start_root "$i" "$epoch" "$boot" || return
  done
  m2_wait_root_epoch "$first" "$epoch"
}

m2_install_epoch() { # epoch roots: after the handoff to this epoch committed, the roots restart into it, the validators activate it, the authorities advance and a paid transaction certifies
  local epoch=$1 roots=$2 oldEpoch=$(($1-1)) nextFile="trust-base-epoch$1.json"
  local i waitStep activated
  lane_with_root_watch_paused m2_restart_roots_for_install "$epoch" "$roots" || return
  for i in $(m2_online_validators); do
    activated=false
    for waitStep in $(seq 1 90); do
      if grep -Eq "msg=\"handoff activated\" rootEpoch=$epoch([[:space:]]|$)" "test-nodes/evm$i/debug.log"; then activated=true; break; fi
      sleep 1
    done
    $activated || { echo "EVM validator $i did not activate root epoch $epoch" >&2; return 1; }
  done
  m2_advance_authorities "$epoch" "$nextFile" || return 1
  m2_send_paid "$epoch" "${M2_NEXT_NONCE:-$((epoch+1))}" || return 1
  m2_measure_pause "$oldEpoch" "$epoch"
}

# The #261 comparison needs both paid and idle certified blocks on each side of
# the handoff. Do not infer idleness from an empty mempool or a short interval:
# require a zero-transaction EL block that the active BFT node admitted in this
# root epoch.
m2_wait_certified_idle() {
  local epoch=$1 source port head block hash count log
  source=$(m2_online_validators | awk '{print $1}')
  port=$((rethEthBase + source - 1))
  log="test-nodes/evm$source/debug.log"
  for attempt in $(seq 1 90); do
    head=$(rpc "http://127.0.0.1:$port" eth_blockNumber '[]' | pyget "['result']") || head=
    if [ -n "$head" ] && [ "$head" != None ]; then
      block=$(rpc "http://127.0.0.1:$port" eth_getBlockByNumber "[\"$head\",true]") || block=
      hash=$(printf '%s' "$block" | pyget "['result']['hash']" || true)
      count=$(printf '%s' "$block" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["result"]["transactions"]))' 2>/dev/null) || count=-1
      if [ "$count" = 0 ] && [ -n "$hash" ] && [ "$hash" != None ] &&
        grep -Eq "msg=\"certificate admitted\" block=${hash#0x} .*rootEpoch=$epoch([[:space:]]|$)" "$log"; then
        echo "certified idle root-epoch=$epoch block=$hash height=$((head)) source-validator=$source"
        return 0
      fi
    fi
    if [ $((attempt % 15)) -eq 0 ]; then
      echo "waiting for a zero-transaction certificate in root epoch $epoch ($attempt/90)"
    fi
    sleep 1
  done
  echo "no certified zero-transaction block appeared in root epoch $epoch" >&2
  return 1
}
