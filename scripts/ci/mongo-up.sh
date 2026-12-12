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
log=${2:?usage: mongo-up.sh up|down LOG_DIR}
mkdir -p "$log"
# This run's ownership token, not this tool's (bft-core#1623 review, P1): two jobs whose effective container name collides must not agree on
# ownership, or the second would reuse the first's data volume. The token names the CI run and attempt plus a random suffix, is written before
# anything is created, and is read back by `down`, so a teardown acts on exactly what `up` made.
# The token is written once and never adopted (round 2 of the same review): a log directory is reused across runs (`lane-slot.sh mongo` defaults
# to one per slot), so a file left by another run's up would otherwise hand this run that run's ownership — and its volume. A file that names
# another run or attempt is refused unless this run asks for it by name (MONGO_UP_RESUME=1), and then only as the same token.
# The run identity is stored with the claim (round 3): a local run has no id of its own, and every local run sharing a directory and the identity
# "local-0" would have made the second one think the first one's claim was its own. A local `up` mints a fresh identity; `down` reads the one the
# claim holds, and a GitHub run whose id is not the claim's refuses.
run_id() {
  if [ -n "${GITHUB_RUN_ID:-}" ]; then printf '%s-%s' "$GITHUB_RUN_ID" "${GITHUB_RUN_ATTEMPT:-0}"
  else printf 'local-%s' "$(python3 -c 'import secrets; print(secrets.token_hex(4))')"; fi
}
claim_id() { [ -s "$log/run-id" ] && cat "$log/run-id"; }
owner_token() {
  local stored mine; mine=$(run_id)   # once per invocation: a local identity is minted, so calling it twice would disagree with itself
  stored=$(claim_id) || true
  if [ "${1:-}" = up ] && [ -z "$stored" ]; then
    stored=$mine; printf '%s\n' "$stored" >"$log/run-id"
  fi
  if [ -z "$stored" ]; then return 1; fi
  if [ "${1:-}" = up ] || [ -n "${GITHUB_RUN_ID:-}" ]; then
    if [ "$stored" != "$mine" ]; then
      if [ "${MONGO_UP_RESUME:-}" = 1 ]; then
        echo "mongo-up: resuming the claim of run $stored in $log (MONGO_UP_RESUME=1)" >&2
      else
        echo "mongo-up: $log/run-id holds run $stored, not this run's ($mine): refusing to take over its ownership. Give this run its own LOG_DIR, remove $log/run-id and owner if that run is finished, or set MONGO_UP_RESUME=1 to resume that run's objects." >&2
        exit 2
      fi
    fi
  fi
  if [ -s "$log/owner" ]; then
    local token; token=$(cat "$log/owner")
    case "$token" in
      "mongo-up-$stored-"*) printf '%s\n' "$token"; return 0 ;;
    esac
    echo "mongo-up: $log/owner holds $token, which does not name the claim in $log/run-id ($stored): refusing to act on it" >&2
    exit 2
  fi
  if [ "${1:-}" = up ]; then
    local token="mongo-up-$stored-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
    printf '%s\n' "$token" >"$log/owner"
    printf '%s\n' "$token"
    return 0
  fi
  return 1
}
object_present() {   # anything but the guard's "absent" (exit 3) counts as present: unreadable is not absent, and neither is refused
  local rc=0
  python3 "$guard" exists "$1" "$2" >/dev/null 2>&1 || rc=$?
  [ "$rc" -ne 3 ]
}
case "${1:-}" in
  up)
    owner=$(owner_token up)
    ref=$(python3 "$here/../../deploy/testnet/ci_images.py" --pull "$ref")   # the digest-pinned pull, retried (bft-core#1630)
    got=$(docker image inspect "$ref" --format '{{index .RepoDigests 0}}'); echo "mongo image $got" | tee "$log/mongo-image.txt"
    python3 "$guard" --owner "$owner" create volume "$vol" >/dev/null
    # Host networking, loopback only: mongod listens on 127.0.0.1:27117 and the replica set member is advertised as 127.0.0.1:27117, the address the aggregator (and
    # mongod itself, to recognise its own member) uses. A port mapping would leave the member unreachable from inside the container.
    mapfile -t owner_label < <(python3 "$guard" --owner "$owner" label-args)
    docker run --pull=never -d --name "$name" "${owner_label[@]}" --network host -v "$vol:/data/db" "$ref" --replSet rs0 --bind_ip 127.0.0.1 --port "$port" >/dev/null
    for _ in $(seq 1 60); do docker exec "$name" mongosh --quiet --port $port --eval 'db.adminCommand({ping:1}).ok' 2>/dev/null | grep -q 1 && break; sleep 1; done
    docker exec "$name" mongosh --quiet --port "$port" --eval "rs.initiate({_id:'rs0',members:[{_id:0,host:'127.0.0.1:$port'}]})" >"$log/rs-initiate.txt" 2>&1 || { cat "$log/rs-initiate.txt" >&2; exit 1; }
    for _ in $(seq 1 60); do
      docker exec "$name" mongosh --quiet --port $port --eval 'db.hello().isWritablePrimary' 2>/dev/null | grep -q true && { echo "mongo primary writable"; exit 0; }
      sleep 1
    done
    docker logs "$name" >"$log/mongo.log" 2>&1 || true; echo "mongo: no writable primary within 60 s" >&2; exit 1 ;;
  down)
    owner=$(owner_token) || {
      # nothing this invocation can prove its own. An object of the name is reported, never touched: the run that made it may be another one.
      if object_present container "$name" || object_present volume "$vol"; then
        echo "mongo-up: $name or $vol exists and there is no owner token in $log/owner to prove it this run's: leaving it alone" >&2
        exit 2
      fi
      echo "mongo-up: no owner token in $log/owner and no object of the name: nothing to tear down" >&2
      exit 0
    }
    docker logs "$name" >"$log/mongo.log" 2>&1 || true
    # a container or volume of this name that is not this run's is refused here (exit 2) instead of removed
    python3 "$guard" --owner "$owner" rm container "$name" >/dev/null
    python3 "$guard" --owner "$owner" rm volume "$vol" >/dev/null ;;
  *) echo "usage: $0 up|down LOG_DIR" >&2; exit 2 ;;
esac
