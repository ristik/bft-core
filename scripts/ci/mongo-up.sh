#!/usr/bin/env bash
# A digest-pinned MongoDB replica set rs0 on 127.0.0.1:27117 (+1000 per lane slot) for the aggregator (scripts/lib/agg-lib.sh needs a replica set, not just an open port).
#   scripts/ci/mongo-up.sh up LOG_DIR      start (fresh storage, this job's container and volume), initiate rs0, wait for a writable primary
#   scripts/ci/mongo-up.sh down LOG_DIR    save the logs, remove only this job's container and volume
# The container and volume are named from the job (CI_MONGO_NAME, default lane-mongo-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT); nothing else is touched.
# Every create and every removal goes through deploy/testnet/docker_guard.py (bft-core#1623): a name of the public testnet's is refused, and the
# container and volume carry this RUN's owner label, so a name that belongs to another run is refused rather than removed or reused.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$here/../lib/lane-slot.sh"   # LANE_SLOT shifts the port: one replica set per slot
guard=$here/../../deploy/testnet/docker_guard.py
pins=$here/lane-pins.json
image=$(jq -r '.images.mongo.image' "$pins"); digest=$(jq -r '.images.mongo.digest' "$pins")
ref=${image%%:*}@$digest
name=${CI_MONGO_NAME:-lane-mongo${LANE_RUN_TAG}-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}}
vol=$name-data
port=$((27117 + LANE_PORT_OFFSET))   # slot 0: 27117
log=${2:?usage: mongo-up.sh up|down|forget LOG_DIR}
mkdir -p "$log"
# Ownership is a claim (scripts/lib/claim.sh): this run's, minted once by the launcher (CLAIM_ID) and passed to `up` and `down`, published atomically
# with its owner token, and refused when the directory holds another run's claim (RESUME=<id> takes one over deliberately). `down` validates the claim
# before it removes anything, and a teardown that succeeds retires it so the next run starts clean. A directory left by an earlier version of this
# script (an `owner` file and no claim) is never adopted: `forget` removes it when nothing of the name runs.
source "$here/../lib/claim.sh"
object_present() {   # anything but the guard's "absent" (exit 3) counts as present: unreadable is not absent, and neither is refused
  local rc=0
  python3 "$guard" exists "$1" "$2" >/dev/null 2>&1 || rc=$?
  [ "$rc" -ne 3 ]
}
mongo_state() {
  docker inspect --type=container --format '{{.Id}} {{.State.StartedAt}} {{.RestartCount}} {{.State.Status}} {{.State.ExitCode}}' "$name"
}
case "${1:-}" in
  up)
    claim_open "$log" mongo-up up   # validates and holds the directory's lock until the objects exist (released on exit)
    owner=$CLAIM_TOKEN
    ref=$(python3 "$here/../../deploy/testnet/ci_images.py" --pull "$ref")   # the digest-pinned pull, retried (bft-core#1630)
    got=$(docker image inspect "$ref" --format '{{index .RepoDigests 0}}'); echo "mongo image $got" | tee "$log/mongo-image.txt"
    python3 "$guard" --owner "$owner" create volume "$vol" >/dev/null
    # Host networking, loopback only: mongod listens on 127.0.0.1:27117 and the replica set member is advertised as 127.0.0.1:27117, the address the aggregator (and
    # mongod itself, to recognise its own member) uses. A port mapping would leave the member unreachable from inside the container.
    mapfile -t owner_label < <(python3 "$guard" --owner "$owner" label-args)
    created=$(docker run --pull=never -d --name "$name" "${owner_label[@]}" --network host -v "$vol:/data/db" "$ref" --replSet rs0 --bind_ip 127.0.0.1 --port "$port")
    if [ -n "${LANE_LIFECYCLE_DIR:-}" ]; then
      initial=$(mongo_state)
      [[ "$initial" == "$created "*" 0 running 0" ]] || { echo "$name: unexpected initial Mongo state" >&2; exit 1; }
      echo "$initial" >"$LANE_LIFECYCLE_DIR/mongo"
    fi
    for _ in $(seq 1 60); do docker exec "$name" mongosh --quiet --port $port --eval 'db.adminCommand({ping:1}).ok' 2>/dev/null | grep -q 1 && break; sleep 1; done
    docker exec "$name" mongosh --quiet --port "$port" --eval "rs.initiate({_id:'rs0',members:[{_id:0,host:'127.0.0.1:$port'}]})" >"$log/rs-initiate.txt" 2>&1 || { cat "$log/rs-initiate.txt" >&2; exit 1; }
    for _ in $(seq 1 60); do
      docker exec "$name" mongosh --quiet --port $port --eval 'db.hello().isWritablePrimary' 2>/dev/null | grep -q true && { echo "mongo primary writable"; exit 0; }
      sleep 1
    done
    docker logs "$name" >"$log/mongo.log" 2>&1 || true; echo "mongo: no writable primary within 60 s" >&2; exit 1 ;;
  down)
    rc=0; claim_open "$log" mongo-up act || rc=$?
    if [ "$rc" -ne 0 ]; then
      if [ -n "${LANE_LIFECYCLE_DIR:-}" ] && [ -f "$LANE_LIFECYCLE_DIR/mongo" ]; then
        printf '%s: MongoDB lifecycle cannot be verified without its original claim; exit code unavailable\n' "$name" | tee -a "$LANE_LIFECYCLE_DIR/mongo-failure.log" >&2
        exit 1
      fi
      [ "$rc" -eq 1 ] || exit "$rc"   # 1: no claim here at all; anything else already said why
      # nothing this invocation can prove its own. An object of the name is reported, never touched: the run that made it may be another one.
      if object_present container "$name" || object_present volume "$vol"; then
        echo "mongo-up: $name or $vol exists and there is no claim for it in $log/claim: leaving it alone (see docs/lane-slots.md)" >&2
        exit 2
      fi
      echo "mongo-up: no claim in $log/claim and no object of the name: nothing to tear down" >&2
      exit 0
    fi
    owner=$CLAIM_TOKEN
    target=$name
    if [ -n "${LANE_LIFECYCLE_DIR:-}" ]; then
      before=$(cat "$LANE_LIFECYCLE_DIR/mongo" 2>/dev/null || true)
      target=${before%% *}
      if ! after=$(mongo_state) || [ "$after" != "$before" ]; then
        echo "$name: Mongo changed (id start restarts state exit code): $before -> ${after:-unavailable}" >&2
        rc=1
      fi
    fi
    [ -z "$target" ] || docker logs "$target" >"$log/mongo.log" 2>&1 || true
    # a container or volume of this name that is not this claim's is refused here (exit 2) instead of removed
    python3 "$guard" --owner "$owner" rm container "$name" >/dev/null
    python3 "$guard" --owner "$owner" rm volume "$vol" >/dev/null
    claim_retire "$log"; claim_close
    echo "mongo-up: removed $name and $vol; the claim in $log is retired"
    exit "$rc" ;;
  forget)   # the recovery command for a claim left by an earlier version, or for one whose objects are already gone
    claim_hold "$log"   # holding the lock, so a start cannot slip in between the check and the removal
    for kind in container volume; do
      [ "$kind" = container ] && what=$name || what=$vol
      code=0; python3 "$guard" exists "$kind" "$what" >/dev/null 2>&1 || code=$?
      case "$code" in
        0) echo "mongo-up: $what still exists: remove it through deploy/testnet/docker_guard.py with the owner named in $log (or restore that claim), then forget" >&2
           claim_close; exit 2 ;;
        3) ;;   # the only answer that proves absence
        *) echo "mongo-up: cannot tell whether $what exists (docker_guard exit $code): keeping the claim in $log; check docker and retry" >&2
           claim_close; exit 2 ;;
      esac
    done
    claim_retire "$log"; claim_close
    echo "mongo-up: removed the stale claim files in $log; nothing of $name or $vol remains" ;;
  *) echo "usage: $0 up|down|forget LOG_DIR" >&2; exit 2 ;;
esac
