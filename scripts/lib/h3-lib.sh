# Sourced by scripts/h3-assignment-steps.sh (the H3 acceptance lane) and by the T6 rehearsal's coupled-rotation step: the H3 lane helpers.
# Definitions and defaults only: sourcing starts nothing. They need the paired-devnet context (rpc, pyget, evm_validator_id, m2_* helpers) and the
# variables the caller sets (H3_DIR, H3_ROOTS, H3_ONLINE, H3_REGISTRY, h3_slot_*, M2_NEXT_NONCE, M2_CHAIN_ID; optionally H3_ARCHIVES, H3_RESTORE_RESTART).
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/portable.sh"
H3_ARCHIVES=${H3_ARCHIVES:-test-nodes/h3-archives}
H3_LOOP_MARK=${H3_LOOP_MARK:-${H3_DIR:-test-nodes/h3}/loop-mark}

h3_paid() { M2_PAID_REGISTRY_CHECK=0 m2_send_paid "$1" "$M2_NEXT_NONCE"; }

h3_mark() { local r; for r in $H3_ROOTS; do wc -l <"test-nodes/root$r/debug.log" >"$H3_DIR/mark-$r"; done; }

h3_since_mark() { local r; for r in $H3_ROOTS; do tail -n +"$(( $(cat "$H3_DIR/mark-$r") + 1 ))" "test-nodes/root$r/debug.log"; done; }

h3_rpc_url() { echo "http://127.0.0.1:$(m2_rpc_port "$1")"; }

h3_first_root() { echo "$H3_ROOTS" | awk '{print $1}'; }

h3_root_rpcs() { local r out=; for r in $H3_ROOTS; do out+="${out:+,}$(h3_rpc_url "$r")"; done; echo "$out"; }

h3_slot() { python3 -c "print(int('$(rpc "http://127.0.0.1:$rethEthBase" eth_getStorageAt "[\"$H3_REGISTRY\",\"$1\",\"latest\"]" | pyget "['result']")',16))"; }

h3_registry_is() { [ "$(h3_slot "$h3_slot_shard")" = "$1" ] && [ "$(h3_slot "$h3_slot_root")" = "$2" ]; }

h3_root_info() { curl -fsS "$(h3_rpc_url "$(h3_first_root)")/api/v1/roundInfo"; }

h3_evm_row() { h3_root_info | jq -c '.partitionShards[] | select(.partitionId==8)'; }

h3_validators_json() { # ids -> sorted JSON array of successor node infos
  local out=$1 id files=; shift
  for id in "$@"; do files+=" test-nodes/auth$id/node-info.json"; done
  # shellcheck disable=SC2086
  jq -s 'map({nodeId, sigKey, stake: 1}) | sort_by(.nodeId)' $files >"$out"
}

h3_spare_identity() {
  local i=$1
  [ -f "test-nodes/evm$i/node-info.json" ] || build/ubft shard-node init --home "test-nodes/evm$i" -g >/dev/null || return 1
  mkdir -p "test-nodes/reth$i"
}

# A joining validator's signing authority, started pending at the successor scope it will operate in (shard epoch, root epoch, that
# root epoch's trust base). Its key is what the successor assignment names; it is enrolled against the activated configuration later
# (h3_enroll_authority). Idempotent.
h3_spare_authority() { # id shardEpoch rootEpoch trustFile
  local i=$1
  if [ -f "test-nodes/auth$i/pid" ] && kill -0 "$(cat "test-nodes/auth$i/pid")" 2>/dev/null; then return 0; fi
  source helper.sh
  init_evm_authorities "$i" "$partitionID" "$i" "$2" "$3" "test-nodes/$4" || return 1
}

# The activated configuration of the EVM shard at a shard epoch, from the derived index of the first root (after the handoff activated).
h3_pdr_file() { # shard epoch -> path
  local out="$H3_DIR/pdr-$1.json"
  if [ "${Q3_B1:-0}" = 1 ]; then
    # the root serves it to a local operator (the Q3 runtime: q3/shard-conf), as an operator of a container package must obtain it: no store file is read
    build/ubft q3 shard-conf --root-rpc "$(h3_rpc_url "$(h3_first_root)")" --epoch "$1" --out "$out" || return 1
  else
    lane_go_run h3-pdr --orchestration "test-nodes/root$(h3_first_root)/orchestration.db" --epoch "$1" >"$out" || return 1   # roots without the Q3 runtime serve no such endpoint
  fi
  echo "$out"
}

# Enroll a joiner's pending authority against the activated configuration and issue its session.
h3_enroll_authority() { # id shard epoch
  local pdr
  pdr=$(h3_pdr_file "$2") || return 1
  source helper.sh
  enroll_evm_authorities "$1" "$partitionID" "$1" "$pdr" || return 1
}

# Advance the retained validators' authorities to the activated scope (root epoch, shard epoch) and restart their nodes with the new
# sessions: the M2 lane's advance-epoch pattern, for the given validators only.
h3_advance_authorities() { # root epoch, shard epoch, ids...
  local rootEpoch=$1 shardEpoch=$2 pdr; shift 2
  pdr=$(h3_pdr_file "$shardEpoch") || return 1
  local retained=() joiners=() i
  for i in "$@"; do if [ "$i" -gt "${VR_INCUMBENTS:-4}" ] || [[ " ${H3_RESTORE_RESTART:-} " == *" $i "* ]]; then joiners+=("$i"); else retained+=("$i"); fi; done
  if [ "${#retained[@]}" -gt 0 ]; then
    # The archive-replica catch-up wait (m2_advance_authorities) is the rule for every lane, and this helper serves the lanes that hold validators down on
    # purpose (the H3 lane; the T6 coupled rotation, where the retired validator is stopped and the joiner has not started): their replicas cannot
    # acknowledge, so it skips unless the caller asks for the wait. A lane that keeps every validator online asks with M2_ADVANCE_NO_REPLICA_WAIT=0 (Q3).
    M2_ADVANCE_TOLERATE_STOPPED=1 M2_ADVANCE_NO_REPLICA_WAIT=${M2_ADVANCE_NO_REPLICA_WAIT:-1} \
      m2_advance_authorities "$rootEpoch" "trust-base-epoch${rootEpoch}.json" "$pdr" "${retained[*]}" || return 1
  fi
  # A joiner's genesis configuration does not name it, so a plain start of its node is refused: it comes back by RESTORING (its signing key
  # is bound from the verified handoff history), under its advanced authority.
  for i in ${joiners[@]+"${joiners[@]}"}; do
    stop_one_evm_validator "$i" 2>/dev/null || true
    source helper.sh
    authority_advance_scope "$i" "$rootEpoch" "test-nodes/trust-base-epoch${rootEpoch}.json" "$pdr" || return 1
    h3_restore_validator "$i" 2 || return 1
    echo "joiner $i advanced to root epoch $rootEpoch and restored"
  done
}

# Same root keys at the next epoch (a configuration-only boundary advances the root epoch with unchanged members).
h3_same_members_trust_base() {
  local epoch=$1 i infos=()
  for i in $H3_ROOTS; do infos+=(--node-info "test-nodes/root$i/node-info.json"); done
  build/ubft trust-base generate --home test-nodes --network-id 3 --epoch "$epoch" --epoch-start "$((epoch * 100000))" \
    --previous-trust-base "test-nodes/trust-base-epoch$((epoch-1)).json" \
    --output-file-name "trust-base-epoch${epoch}.json" "${infos[@]}" >/dev/null || return 1
  for i in $H3_ROOTS; do build/ubft trust-base sign --home "test-nodes/root$i" --trust-base "test-nodes/trust-base-epoch${epoch}.json" >/dev/null || return 1; done
}

h3_root_id() { build/ubft node-id --home "test-nodes/root$1" | tail -n1; }

h3_bindings_json() { # out evm-ids...  (uses H3_BIND_ROOTS)
  local out=$1 k=0 root; shift
  local roots=($H3_BIND_ROOTS) items=()
  for id in "$@"; do
    items+=("{\"rootNodeId\":\"$(h3_root_id "${roots[$k]}")\",\"evmNodeId\":\"$(evm_validator_id "$id")\"}")
    k=$((k+1))
  done
  printf '[%s]\n' "$(IFS=,; echo "${items[*]}")" >"$out"
}

# A new root entity and the next trust base with it replacing one current member (signed by the old committee).
h3_prepare_coupled() { # epoch replaced new
  local epoch=$1 replace=$2 new=$3
  if [ ! -f "test-nodes/root$new/node-info.json" ]; then
    build/ubft root-node init --home "test-nodes/root$new" -g >/dev/null || return 1
    generate_log_configuration "test-nodes/root$new/"
  fi
  m2_next_trust_base "$epoch" "$replace" "$new" "$H3_ROOTS" "trust-base-epoch${epoch}.json" || return 1
}

# After H: the new root starts first (it proves H committed), the retained roots restart on the install epoch, the replaced one stops.
h3_activate_coupled() { # epoch replaced new
  lane_with_root_watch_paused h3_restart_coupled_roots "$@"
}

h3_restart_coupled_roots() { # epoch replaced new
  local epoch=$1 replace=$2 new=$3 i oldBoot
  oldBoot=$(m2_root_addr "$replace")
  m2_start_root "$new" "$epoch" "$oldBoot" || return 1
  for i in $H3_ROOTS; do
    [ "$i" = "$replace" ] && continue
    stop_pidfile "test-nodes/root$i/pid" 'ubft root-node' || return 1
    for _ in $(seq 1 50); do lsof -nP -iTCP:"$(m2_rpc_port "$i")" -sTCP:LISTEN >/dev/null 2>&1 || break; sleep 0.2; done
    m2_archive_root_state "$i" "$epoch" || return 1
    m2_start_root "$i" "$epoch" "$oldBoot" || return 1
  done
  stop_pidfile "test-nodes/root$replace/pid" 'ubft root-node' || return 1
  H3_ROOTS=$(for i in $H3_ROOTS; do [ "$i" = "$replace" ] && echo "$new" || echo "$i"; done | tr '\n' ' ' | sed 's/ $//')
  m2_wait_root_epoch "$(h3_first_root)" "$epoch"
}

# The successor committee's identity records (the #85 lifecycle): deterministic from each root node id, one per root entity bound to its delegated EVM
# validator. They are what every possession proof signs and what the next handoff names as its incumbent K once this one is acknowledged.
h3_successor_identities() { # out epoch validators.json bindings.json
  local out=$1 epoch=$2 vals=$3 binds=$4 conf="${1%.json}-conf.json"
  jq --slurpfile v "$vals" '.validators = $v[0]' "$fullShardConf" >"$conf" || return 1
  build/ubft genesis-identities generate --trust-base "test-nodes/trust-base-epoch${epoch}.json" --shard-conf "$conf" --bindings "$binds" --out "$out" >/dev/null
}

# h3_build_assignment <tag> <successor ids...>: context, the successor identity records, the recovery authorization over the incumbent K (H3_INCUMBENT: the
# identity records of the last ACKNOWLEDGED assignment; the genesis records before any rotation), one proof per successor key over those records, assemble.
# H3_NEXT_EPOCH names the root epoch of the successor trust base. No EVM parent is named anywhere: the root binds it when it orders the Prepare, after the
# proofs. Writes $H3_DIR/<tag>-assignment.json and $H3_DIR/<tag>-identities.json.
H3_INCUMBENT=${H3_INCUMBENT:-test-nodes/genesis-identities.json}
h3_build_assignment() {
  local tag=$1 id; shift
  h3_validators_json "$H3_DIR/$tag-validators.json" "$@" || return 1
  h3_bindings_json "$H3_DIR/$tag-bindings.json" "$@" || return 1
  h3_successor_identities "$H3_DIR/$tag-identities.json" "${H3_NEXT_EPOCH:?H3_NEXT_EPOCH names the successor root epoch}" "$H3_DIR/$tag-validators.json" "$H3_DIR/$tag-bindings.json" || return 1
  build/ubft root handoff evm-context --root-rpc "$(h3_rpc_url "$(h3_first_root)")" --out "$H3_DIR/$tag-context.json" || return 1
  build/ubft root handoff evm-authorization --context "$H3_DIR/$tag-context.json" --incumbent "$H3_INCUMBENT" --chain "${M2_CHAIN_ID:-31337}" \
    --out "$H3_DIR/$tag-authorization.json" || return 1
  local pops=
  for id in "$@"; do
    build/ubft root handoff evm-pop --context "$H3_DIR/$tag-context.json" --validators "$H3_DIR/$tag-validators.json" \
      --identities "$H3_DIR/$tag-identities.json" \
      --node-id "$(evm_validator_id "$id")" --authority-socket "test-nodes/auth$id/operator.sock" \
      --authority-credential "test-nodes/auth$id/operator.cred" >"$H3_DIR/$tag-pop-$id.json" || return 1
    pops+="${pops:+,}$H3_DIR/$tag-pop-$id.json"
  done
  build/ubft root handoff evm-assemble --context "$H3_DIR/$tag-context.json" --validators "$H3_DIR/$tag-validators.json" \
    --identities "$H3_DIR/$tag-identities.json" --authorization "$H3_DIR/$tag-authorization.json" \
    --pops "$pops" --bindings "$H3_DIR/$tag-bindings.json" --out "$H3_DIR/$tag-assignment.json" || return 1
}

# A supersession is the derived recovery of the pending primary: exactly K, the committee of the last acknowledged assignment, on the same frozen parent. It
# carries no validators, bindings, proofs, identities or authorization (a primary over a pending primary is refused).
h3_build_recovery() { # tag
  local tag=$1
  build/ubft root handoff evm-context --root-rpc "$(h3_rpc_url "$(h3_first_root)")" --out "$H3_DIR/$tag-context.json" || return 1
  build/ubft root handoff evm-assemble --context "$H3_DIR/$tag-context.json" --recovery --supersede --out "$H3_DIR/$tag-assignment.json" || return 1
}

h3_propose() { # tag epoch: plans, waits for the Prepare, endorses the Prepare-bound state
  local tag=$1 epoch=$2
  build/ubft root handoff propose --next-trust-base "test-nodes/trust-base-epoch${epoch}.json" \
    --next-evm-assignment "$H3_DIR/$tag-assignment.json" --root-rpc "$(h3_root_rpcs)"
}

h3_loop_mark() { local r; for r in $H3_ROOTS; do wc -l <"test-nodes/root$r/debug.log" >"$H3_LOOP_MARK-$r"; done; }

h3_committed_since_loop() { # old epoch
  local r
  for r in $H3_ROOTS; do
    tail -n +"$(( $(cat "$H3_LOOP_MARK-$r") + 1 ))" "test-nodes/root$r/debug.log"
  done | grep -E "msg=\"root handoff outcome\" .*phase=committed .*rootEpoch=$1([[:space:]]|$)" | grep -q .
}

# A lapsed Prepare (no Freeze in time) is reported by the roots as `phase=lapsed`; the attempt is dead, so the caller re-plans at once
# instead of waiting out the window.
h3_lapsed_since_loop() { # old epoch
  local r
  for r in $H3_ROOTS; do
    tail -n +"$(( $(cat "$H3_LOOP_MARK-$r") + 1 ))" "test-nodes/root$r/debug.log"
  done | grep -E "msg=\"root handoff outcome\" .*phase=lapsed .*rootEpoch=$1([[:space:]]|$)" | grep -q .
}

h3_wait_committed() { # old epoch: up to 90 s for a commit of this or an earlier attempt; a lapse ends the wait early
  local i
  for i in $(seq 1 90); do
    h3_committed_since_loop "$1" && return 0
    h3_lapsed_since_loop "$1" && { echo "attempt lapsed: re-planning" >&2; h3_loop_mark; return 1; }
    sleep 1
  done
  return 1
}

# An attempt that is refused (a Prepare that lapsed, an aborted attempt) is rebuilt for the next attempt number: the proofs of
# possession bind the attempt. The root binds the frozen parent at the Prepare, so nothing here samples or names a parent.
h3_retry_handoff() { # old epoch, attempt function (builds the assignment and proposes)
  local old=$1 fn=$2 i
  h3_loop_mark
  for i in $(seq 1 60); do
    h3_committed_since_loop "$old" && return 0
    h3_mark
    if "$fn"; then h3_wait_committed "$old" && return 0; fi
    sleep 1
  done
  echo "handoff at old epoch $old did not commit in 60 attempts" >&2
  return 1
}

# Restart every root of the quorum with the install epoch; each fetches and verifies the bundle, derives and installs the configuration.
#
# H3_RESTART_TOGETHER=1 (the P85 / any-age / UTB lanes, scripts/p85-lane.sh): stop every root first, archive every root's state, then start them in one tight loop. The rolling
# restart below leaves the roots already restarted to form the quorum and execute the install epoch's first block (the EVM shard-configuration switch) while the last root
# is still stopped and archiving; on a slow host that root, the joiner's, started rounds after the switch, recovered by state and never logged the switch, so
# p85_epoch_switches (every running root must have logged one) failed (ci-lane run 39396698292 and 39433678003). Together, no root can run the switch without the others.
h3_restart_roots() {
  lane_with_root_watch_paused h3_restart_roots_into_epoch "$@"
}

h3_restart_roots_into_epoch() {
  local epoch=$1 i prev boot
  if [ "${H3_RESTART_TOGETHER:-0}" = 1 ]; then
    for i in $H3_ROOTS; do
      stop_pidfile "test-nodes/root$i/pid" 'ubft root-node' || return 1
    done
    for i in $H3_ROOTS; do
      for _ in $(seq 1 50); do lsof -nP -iTCP:"$(m2_rpc_port "$i")" -sTCP:LISTEN >/dev/null 2>&1 || break; sleep 0.2; done
      m2_archive_root_state "$i" "$epoch" || return 1
    done
    # a root that bootstraps to a stopped root refuses to start ("failed to bootstrap"): the first root has no bootnode, as at a cold network's genesis, and once it listens
    # the others start CONCURRENTLY (m2_start_root waits 2-3 s per root for its listener, so one after the other the roots before the last could form the quorum and run the
    # switch while the last one is still starting). Any four of five can make a quorum, so the start of the last root is within the same few hundred milliseconds as the others'.
    local first pids=() rc=0 p; first=$(h3_first_root)
    # H3_BOOT_ROOT: a running root the restarted ones bootstrap to (roots that switched into the epoch in process, bft-core#1086)
    m2_start_root "$first" "$epoch" "${H3_BOOT_ROOT:+$(m2_root_addr "$H3_BOOT_ROOT")}" || return 1
    for i in $H3_ROOTS; do
      [ "$i" != "$first" ] || continue
      ( m2_start_root "$i" "$epoch" "$(m2_root_addr "$first")" ) & pids+=($!)
    done
    for p in "${pids[@]}"; do wait "$p" || rc=1; done
    [ "$rc" = 0 ] || return 1
    m2_wait_root_epoch "${H3_WAIT_ROOT:-$(h3_first_root)}" "$epoch"
    return
  fi
  for i in $H3_ROOTS; do
    prev=${H3_BOOT_ROOT:-$(echo "$H3_ROOTS" | tr ' ' '\n' | grep -vx "$i" | head -1)}
    boot=$(m2_root_addr "$prev")
    stop_pidfile "test-nodes/root$i/pid" 'ubft root-node' || return 1
    for _ in $(seq 1 50); do lsof -nP -iTCP:"$(m2_rpc_port "$i")" -sTCP:LISTEN >/dev/null 2>&1 || break; sleep 0.2; done
    m2_archive_root_state "$i" "$epoch" || return 1
    m2_start_root "$i" "$epoch" "$boot" || return 1
  done
  m2_wait_root_epoch "${H3_WAIT_ROOT:-$(h3_first_root)}" "$epoch"   # H3_WAIT_ROOT: a member of the epoch when only some roots restart (bft-core#1086)
}

# reth_trust / reth_untrust (definitions only): every lane that reaches h3_start_reth needs them, not only the paired devnet that sources them first
declare -F reth_trust >/dev/null || source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/reth-peers.sh"

h3_start_reth() { # spare execution client i, peered with the running ones
  local i=$1 j enode
  openssl rand -hex 32 >"test-nodes/evm$i/jwt.hex"
  mkdir -p "test-nodes/reth$i"
  lane_preflight_ports "reth$i" $((rethEngineBase + i - 1)) $((rethEthBase + i - 1)) "$((rethP2PBase + i - 1))@0.0.0.0" || return 1
  "$URETH_BIN" node --chain "$chainSpec" --datadir "test-nodes/reth$i/dd" \
    --authrpc.jwtsecret "test-nodes/evm$i/jwt.hex" --authrpc.addr 127.0.0.1 --authrpc.port $((rethEngineBase + i - 1)) \
    --http --http.addr 127.0.0.1 --http.port $((rethEthBase + i - 1)) --http.api eth,net,web3,admin,debug \
    $(urethPinStateProofFlags) --port $((rethP2PBase + i - 1)) --disable-discovery --ipcdisable \
    --engine.persistence-threshold "$d2cPersistenceThreshold" --builder.gaslimit "${URETH_BUILDER_GASLIMIT:-30000000}" \
    $(urethPinUnicityFlags) >"test-nodes/reth$i/reth.log" 2>&1 &
  echo $! >"test-nodes/reth$i/pid"
  for _ in $(seq 1 120); do
    rpc "http://127.0.0.1:$((rethEthBase+i-1))" eth_blockNumber '[]' | grep -q '"result"' && break
    sleep 1
  done
  # a member that joins is trusted by the others and trusts them (transaction gossip, scripts/lib/reth-peers.sh)
  for j in $H3_ONLINE; do
    [ "$j" = "$i" ] && continue
    reth_trust "$i" "$j" || echo "WARN h3_start_reth: validator $i could not trust validator $j (transaction gossip needs the peering)" >&2
    reth_trust "$j" "$i" || echo "WARN h3_start_reth: validator $j could not trust validator $i (transaction gossip needs the peering)" >&2
  done
}

# Restore validator i (fresh home and execution client, identity kept) from a surviving replica's archive, through its surviving authority.
h3_restore_validator() {
  local i=$1 replica=$2; shift 2
  # No default: an empty trust base would restore against the wrong anchor. The caller sets it before any path that can restore
  # (h3_advance_authorities restores the H3_RESTORE_RESTART validators too).
  [ -n "${H3_RESTORE_TRUST_BASE:-}" ] || { echo "h3_restore_validator $i: H3_RESTORE_TRUST_BASE is not set" >&2; return 1; }
  # Journal metadata pins these limits. Forward the same overrides as the ordinary start, without its other extra flags.
  local -a journalOverrides=()
  # Use the same word splitting as start_one_evm_validator.
  set -- ${EVM_EXTRA_ARGS:-}
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --) break ;;
      --journal-candidates|--journal-observations|--journal-bytes)
        [ "$#" -ge 2 ] || { echo "h3_restore_validator $i: $1 needs a value" >&2; return 1; }
        journalOverrides+=("$1" "$2")
        shift ;;
      --journal-candidates=*|--journal-observations=*|--journal-bytes=*)
        journalOverrides+=("$1") ;;
    esac
    shift
  done
  # The restored node lives in the validator's own home, with the paths a plain start uses (journal, archive store, debug.log), so the
  # lane's later authority-advance restarts (start_one_evm_validator) find it where they expect it. Its stale state is cleared first.
  local evidence="test-nodes/evm$i" bodyID rootBoot bootnodes peers=() p
  # a lane that keeps its execution journals elsewhere (the post-M2a lanes) names the root; the H3 lane keeps it in the home
  local journal="$evidence/execution-journal.db"
  [ -z "${EVM_EXECUTION_JOURNAL_ROOT:-}" ] || journal="$EVM_EXECUTION_JOURNAL_ROOT/evm$i.db"
  # VT-11 preflight: a restore from a seed is checked BEFORE anything of the validator is stopped or cleared. The seed is verified, the BodyID of the
  # checkpoint's root epoch is resolved from authenticated history (the genesis trust base and the activation bundles H3_RESTORE_SEED_BUNDLES names, in epoch
  # order, for epochs 2 and later), and the exact UC and TR files the restore will read are staged and loaded back with the restore's own loader.
  local seedPin= pinOut b protocol
  local -a bundleArgs=()
  if [ -n "${H3_RESTORE_SEED_DIR:-}" ]; then
    mkdir -p test-nodes
    seedPin=$(mktemp -d "test-nodes/seed-pin-XXXXXX")/pin
    for b in ${H3_RESTORE_SEED_BUNDLES:-}; do bundleArgs+=(--bundle "$b"); done
    protocol=$(utb_protocol_pin) || return 1
    pinOut=$(build/ubft seed restore-pin --utb-protocol-config-id "$protocol" --dir "$H3_RESTORE_SEED_DIR" --utb-genesis-id "$(tr -d '[:space:]' <test-nodes/utb-genesis.id)" \
      --trust-base "$H3_RESTORE_TRUST_BASE" --full-shard-conf "$EVM_FULL_SHARD_CONF" ${bundleArgs[@]+"${bundleArgs[@]}"} --out "$seedPin" 2>&1) \
      || { echo "h3_restore_validator $i: the seed's restore pin is refused; nothing of the validator was touched: $pinOut" >&2; return 1; }
    bodyID=${pinOut##*bodyID=}
  fi
  stop_one_evm_validator "$i" 2>/dev/null || true
  stop_pidfile "test-nodes/reth$i/pid" 'reth.* node' 2>/dev/null || true
  # Clearing state under a live node can corrupt it (and the evidence): every process that owns this validator's node home or its
  # execution client's data directory must be GONE first, or the lane fails. Found by pattern, not only by pid file (a pid file names the
  # last process started, not one that is still shutting down).
  local waited=0 alive
  while :; do
    alive=$(owned_pids "--home test-nodes/evm$i( |\$)|test-nodes/reth$i/dd" | tr '\n' ' ')   # this checkout's only: another lane's trees use the same relative paths
    [ -z "$alive" ] && break
    waited=$((waited + 1))
    if [ "$waited" -ge 120 ]; then echo "validator $i: process(es) $alive still running after 60s: refusing to clear its state" >&2; return 1; fi
    sleep 0.5
  done
  find "$evidence" -mindepth 1 ! -name keys.json ! -name node-info.json ! -name jwt.hex ! -name logger-config.yaml -exec rm -rf {} + 2>/dev/null
  rm -rf "$H3_ARCHIVES/evm$i" "$journal" "$journal"-*
  mkdir -p "$evidence"
  # the authority (not the node) holds the signing key: a fresh session for the restored node, the old client being gone
  # A staging-only joiner (H3_STAGING_JOINER=1, #520) or a restore before the Commit (H3_RESTORE_NO_SESSION=1) takes no session: its authority is
  # pending and issues none, and the node reads the credential lazily, when a verified install binds its key. The restore after the Commit enrolls
  # the authority and takes the session.
  if [ "${SIGNING:-local}" = authority ] && [ "${H3_STAGING_JOINER:-0}" != 1 ] && [ -z "${H3_RESTORE_NO_SESSION:-}" ]; then
    build/ubft signing-authority replace-session --operator-socket "test-nodes/auth$i/operator.sock" \
      --operator-credential "test-nodes/auth$i/operator.cred" --out "test-nodes/auth$i/client.cred" || return 1
  fi
  cp "test-nodes/evm$i/jwt.hex" "$evidence/jwt.hex" 2>/dev/null || openssl rand -hex 32 >"$evidence/jwt.hex"
  stop_one_evm_validator "$i" 2>/dev/null || true
  stop_pidfile "test-nodes/reth$i/pid" 'reth.* node' 2>/dev/null || true
  rm -rf "test-nodes/reth$i/dd"
  cp "$evidence/jwt.hex" "test-nodes/evm$i/jwt.hex"
  h3_start_reth "$i" || return 1
  cp "test-nodes/evm$i/jwt.hex" "$evidence/jwt.hex"   # h3_start_reth drew a new secret for the new execution client
  if [ -n "$seedPin" ]; then
    # VT-11: the pin is the preflight's staged files (the verified seed's checkpoint), never the replica's files
    cp "$seedPin.uc.cbor" "$evidence/tip.uc.cbor" && cp "$seedPin.tr.cbor" "$evidence/tip.tr.cbor" || return 1
    echo "seed pin: $H3_RESTORE_SEED_DIR bodyID=$bodyID" >"$evidence/pin.txt"
  else
  lane_go_run h4-restore-pin "$H3_ARCHIVES/evm$replica" "$H3_RESTORE_TRUST_BASE" "$evidence/tip" >"$evidence/pin.txt" || return 1
  bodyID=$(tr ' ' '\n' <"$evidence/pin.txt" | sed -n 's/^bodyID=//p')
  fi
  rootBoot=$(m2_root_addr "$(h3_first_root)")
  bootnodes=$(evm_bootnodes_for_peers "$rootBoot" "$i" $H3_ONLINE) || return 1
  # exactly two replicas: each is two array elements (the flag and the node id)
  for p in $H3_ONLINE; do [ "$p" = "$i" ] || [ "${#peers[@]}" -ge 4 ] || peers+=(--archive-replica "$(evm_validator_id "$p")"); done
  local -a signingArgs=()   # a local-signing lane (the VR lane) has no authority: the node signs with its own key
  if [ "${SIGNING:-local}" = authority ]; then signingArgs=(--signing-authority-socket "test-nodes/auth$i/client.sock" --signing-authority-credential "test-nodes/auth$i/client.cred"); fi
  local -a layoutArgs=(--registry-layout "$(registry_layout)")
  [ -z "${EVM_B1_PROFILE:-}" ] || layoutArgs=(--b1-profile "$EVM_B1_PROFILE")   # a fresh-B1 deployment: the profile selects registry layout 3
  local -a utbArgs=()
  if [ "${UTB_LANE:-0}" = 1 ]; then   # a shard node restored by the UTB lane keeps the signed trust-base entry profile (the library is the lane's, not every lane's)
    source scripts/lib/utb-lib.sh
    utbArgs=($(utb_shard_flags)) || return 1
  fi
  build/ubft shard-node restore --home "$evidence" --executor engine-api \
    --address "/ip4/127.0.0.1/tcp/$((evmValidatorPortStart + i - 1))" --bootnodes "$bootnodes" \
    --trust-base "$H3_RESTORE_TRUST_BASE" --full-shard-conf "$EVM_FULL_SHARD_CONF" "${layoutArgs[@]}" \
    --genesis "$EVM_GENESIS_FILE" --engine-url "http://127.0.0.1:$((rethEngineBase+i-1))" \
    --eth-url "http://127.0.0.1:$((rethEthBase+i-1))" --jwt-secret "$evidence/jwt.hex" \
    --engine-fee-collector "$EVM_ENGINE_FEE_COLLECTOR" --execution-journal "$journal" \
    --archive-store "$H3_ARCHIVES/evm$i" --archive-prune --trust-history-profile-2 --journal-candidates "${EVM_JOURNAL_CANDIDATES:-32}" \
    ${journalOverrides[@]+"${journalOverrides[@]}"} \
    ${signingArgs[@]+"${signingArgs[@]}"} \
    "${peers[@]}" --tip-uc "$evidence/tip.uc.cbor" --tip-tr "$evidence/tip.tr.cbor" --trust-body-id "$bodyID" \
    $([ "${Q3_B1:-0}" != 1 ] || echo --q3-lane --rpc-server-address "$(evm_validator_rpc_addr "$i")") \
    ${utbArgs[@]+"${utbArgs[@]}"} \
    --log-format text --log-level "${H3_RESTORE_LOG_LEVEL:-info}" >>"$evidence/debug.log" 2>&1 &
  echo $! >"$evidence/pid"
}

# Send one transaction to every online validator and wait for a certified receipt at the given root epoch.
h3_send_certified() { # epoch args...
  local epoch=$1 id sent expected= first i receipt status block; shift
  for id in $H3_ONLINE; do
    sent=$(lane_go_run evmtx -send -eth-url "http://127.0.0.1:$((rethEthBase+id-1))" -chain-id "${M2_CHAIN_ID:-31337}" -nonce "$M2_NEXT_NONCE" "$@" 2>&1) || { echo "$sent" >&2; return 1; }
    [ -z "$expected" ] || [ "$expected" = "$sent" ] || return 1
    expected=$sent
  done
  first=${H3_ONLINE%% *}
  for i in $(seq 1 180); do
    receipt=$(rpc "http://127.0.0.1:$((rethEthBase+first-1))" eth_getTransactionReceipt "[\"$expected\"]")
    status=$(echo "$receipt" | pyget "['result']['status']"); block=$(echo "$receipt" | pyget "['result']['blockHash']")
    if [ "$status" = 0x1 ] && [ -n "$block" ] && [ "$block" != None ] &&
       grep -Eq "msg=\"certificate admitted\" block=${block#0x} .*rootEpoch=$epoch([[:space:]]|$)" "test-nodes/evm$first/debug.log"; then
      H3_RECEIPT=$receipt; M2_NEXT_NONCE=$((M2_NEXT_NONCE + 1)); return 0
    fi
    sleep 1
  done
  return 1
}

# F7: deploy the lock contract and lock 42 wei; extract the inclusion bundle (absence proofs are not required); verify offline with the trust base of the UC's root epoch.
h3_mint() { # root epoch of the certificate
  local epoch=$1 initcode contract topic block txIndex logIndex first=${H3_ONLINE%% *}
  initcode=$(lane_go_run evmtx -lock-initcode) || return 1
  h3_send_certified "$epoch" -create -data "$initcode" -gas-limit 200000 -value 0 || return 1
  contract=$(lane_go_run evmtx -create-address -nonce "$((M2_NEXT_NONCE - 1))") || return 1
  topic=$(lane_go_run evmtx -event-topic 'Locked(uint256)') || return 1
  h3_send_certified "$epoch" -to "$contract" -value 42 -gas-limit 100000 || return 1
  block=$(echo "$H3_RECEIPT" | pyget "['result']['blockHash']")
  txIndex=$(python3 -c "print(int('$(echo "$H3_RECEIPT" | pyget "['result']['transactionIndex']")',16))")
  logIndex=$(python3 -c "print(int('$(echo "$H3_RECEIPT" | pyget "['result']['logs'][0]['logIndex']")',16))")
  H3_MINT="$block $txIndex $logIndex $contract $topic"
  echo "locked 42 wei: block=$block tx=$txIndex log=$logIndex contract=$contract"
}

h3_verify_mint() { # root epoch (trust base) shard epoch (PDR)
  local trustEpoch=$1 shardEpoch=$2 block txIndex logIndex contract topic first=${H3_ONLINE%% *} tmp=$H3_DIR/f7-$1-$2
  read -r block txIndex logIndex contract topic <<<"$H3_MINT"
  mkdir -p "$tmp"
  go build -o "$tmp/extract" ./scripts/f7-mintproof-extract || return 1
  go build -o "$tmp/verify" ./scripts/f7-mintproof-verify || return 1
  go build -o "$tmp/pdr" ./scripts/h3-pdr || return 1
  "$tmp/pdr" --orchestration "test-nodes/root$(h3_first_root)/orchestration.db" --epoch "$shardEpoch" >"$tmp/config-pdr.json" || return 1
  for _ in $(seq 1 60); do [ -d "$H3_ARCHIVES/evm$first" ] && break; sleep 1; done
  "$tmp/extract" extract --archive "$H3_ARCHIVES/evm$first" --block-hash "$block" --tx-index "$txIndex" --log-index "$logIndex" \
    --emitter "$contract" --topic "$topic" --config-pdr "$tmp/config-pdr.json" --out "$tmp/locked.cbor" || return 1
  # offline: no network, only the bundle, the genesis pin and the trust base for the certificate's root epoch
  # (macOS sandbox-exec, or a Linux network namespace; with neither there is no offline verification to claim)
  [ -n "$(lane_net_deny_mechanism)" ] || { echo "h3_verify_mint: no network-denial mechanism on this host: the offline verification cannot be shown" >&2; return 1; }
  lane_net_deny_run "$tmp/verify" --bundle "$tmp/locked.cbor" --trust-base "test-nodes/trust-base-epoch$trustEpoch.json" \
    --genesis-conf "$fullShardConf" --lock-contract "$contract" --mode locked >"$tmp/verify-locked.json" || return 1
  cat "$tmp/verify-locked.json"
}

# ---- progress across the root, the EVM shard and the three aggregator shards (shared by the H3 and Q3 lanes; needs f8_trace) ----
# Both the EVM shard and the three aggregator shards must advance: certified IR round for each, root round, aggregator height.
# Polls until every shard has advanced (an aggregator shard's authorized TR round moves with its T2 timeout, up to 7.5 s, so a fixed
# short window is not a fair measure): up to ${2:-10}+25 s, then it reports which shard did not.
# Per-shard progress of the root's authorized TR round between the two traces: the shards that advanced.
h3_progress_shards() {
  python3 - "$H3_DIR/progress-before.jsonl" "$H3_DIR/progress-after.jsonl" <<'PY'
import json,sys
b={}; a={}
for path,d in ((sys.argv[1],b),(sys.argv[2],a)):
    for line in open(path):
        if line.strip():
            r=json.loads(line); d[r['shard']]=r
print(" ".join(s for s in ('a-left','a-right','b-left') if int(a[s]['authorizedTRRound'])>int(b[s]['authorizedTRRound'])))
PY
}

# h3_progress <label> [seconds before the first look] [window seconds]. The window defaults to the pause plus 25 s; the steps right after a
# ROOT restart pass a longer one (about 3 minutes): an aggregator shard whose subscription the restart dropped is covered again only after
# its own inactivity re-handshake, which takes tens of seconds to minutes. H3_POST_RESTART_WINDOW (seconds) widens those steps (unset: the
# default window, which is what the lane asserts once the root recovers promptly). That lag is MEASURED, not hidden: the time to the first TR progress
# of each shard is written to the lane output.
h3_progress() {
  local label=$1 waited=0 pause=${2:-10} limit start now shard seen
  limit=${3:-$(( pause + 25 ))}
  local first_a=- first_r=- first_b=-
  f8_trace >"$H3_DIR/progress-before.jsonl" || return 1
  start=$(date +%s)
  sleep "$pause"
  while :; do
    f8_trace >"$H3_DIR/progress-after.jsonl" || return 1
    now=$(( $(date +%s) - start ))
    seen=$(h3_progress_shards 2>/dev/null)
    case " $seen " in *" a-left "*) [ "$first_a" = - ] && first_a=$now;; esac
    case " $seen " in *" a-right "*) [ "$first_r" = - ] && first_r=$now;; esac
    case " $seen " in *" b-left "*) [ "$first_b" = - ] && first_b=$now;; esac
    if h3_progress_check "$label"; then
      echo "progress lag [$label]: time to first TR progress a-left=${first_a}s a-right=${first_r}s b-left=${first_b}s (window ${limit}s)"
      return 0
    fi
    waited=$((waited + 3))
    if [ "$waited" -ge "$limit" ]; then
      echo "progress lag [$label]: time to first TR progress a-left=${first_a}s a-right=${first_r}s b-left=${first_b}s (window ${limit}s; '-' = none)" >&2
      return 1
    fi
    sleep 3
  done
}
h3_progress_check() {
  local label=$1
  python3 - "$H3_DIR/progress-before.jsonl" "$H3_DIR/progress-after.jsonl" "$label" <<'PY'
import json,sys
b={}; a={}
for path,d in ((sys.argv[1],b),(sys.argv[2],a)):
    for line in open(path):
        if line.strip():
            r=json.loads(line); d[r['shard']]=r
# An idle aggregator shard produces no block, so its certified IR round only moves under load (F8's own probe
# drives that once). What must hold continuously is the root's authorized TR round for each shard (the shard is
# covered and certified), the root round, and the EVM certifying; aggregator /health is checked by f8_trace itself.
for shard in ('a-left','a-right','b-left'):
    if int(a[shard]['authorizedTRRound'])<=int(b[shard]['authorizedTRRound']):
        raise SystemExit(f"{sys.argv[3]}: aggregator {shard}: root made no TR progress for it")
    if int(a[shard]['certifiedIRRound'])<int(b[shard]['certifiedIRRound']) or int(a[shard]['aggregatorBlockHeight'])<int(b[shard]['aggregatorBlockHeight']):
        raise SystemExit(f"{sys.argv[3]}: aggregator {shard} went backwards")
# While a successor assignment's acknowledgement is held (or its set is unavailable) the EVM must NOT certify: the lane then asserts
# the roots and aggregators only (H3_EVM_STALLED=1), and the stall itself is asserted by its own step.
import os
if os.environ.get('H3_EVM_STALLED')!='1' and int(a['evm']['certifiedIRRound'])<=int(b['evm']['certifiedIRRound']):
    raise SystemExit(f"{sys.argv[3]}: EVM certified no new round")
if int(a['a-left']['rootRound'])<=int(b['a-left']['rootRound']):
    raise SystemExit(f"{sys.argv[3]}: root round did not advance")
print(f"{sys.argv[3]}: root round {b['a-left']['rootRound']}->{a['a-left']['rootRound']}; aggregators " +
      ", ".join(f"{s} IR {b[s]['certifiedIRRound']}->{a[s]['certifiedIRRound']} height {b[s]['aggregatorBlockHeight']}->{a[s]['aggregatorBlockHeight']}" for s in ('a-left','a-right','b-left')))
PY
}
