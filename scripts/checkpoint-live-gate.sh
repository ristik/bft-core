#!/usr/bin/env bash
# Live private qualification of checkpoint-started voting (design section 4, live gate): one private four-seat revision-4 VR/UTB generation on
# a lane slot, a qualification ubft that permits checkpoint-started signing in that generation only, and the rehearsal stages of
# deploy/testnet/checkpoint_live_gate.py. Linux dev host, as root (generate.py assigns UID 10001). Never slot 0.
#
#   TREE=<package tree: this repository at a commit whose deploy/testnet/pins.json pins bft to its own clean source>
#   ARTIFACTS=<dir with ubft, images.json (build-images.py, node image from that ubft)>  BASE=<dir with b1genesis, tn-keygen from the same source>
#   CONTRACTS=<unicity-pos-contracts checkout at the pin>  EVIDENCE=<dir>  OWNER=<lock owner>  [SLOT=3] [NAME=tn-cp-live-<time>]
#   [SRC=<the clean source the package's ubft was built from; default TREE>]
#   [STAGES=up,cp-returning,cp-twin,cp-gate-off; also cp-reference, cp-late-seat, cp-activation-crash after cp-returning; cp-returning-retry instead of cp-returning (expected to fail before the #1591 retry fix); cp-fresh-identity (a fifth entity) before cp-gate-off] [BUILDER=tn1-builder:bookworm] [RUN_SECONDS=14400: the stages' bound] [KEEP=1: leave the generation up; the slot then stays claimed and the script prints the release command]
#   scripts/checkpoint-live-gate.sh
#
# The qualification build is `go build -ldflags -X ...checkpointVotingGenerations=<this generation's UTB genesis id>`
# from the same clean source, built after the generation exists (the allowlist names it) and used only by the replacement root and its copy.
# Teardown removes this generation's containers and volumes (docker compose down for its own project) and releases the slot.
set -euo pipefail
: "${TREE:?}" "${ARTIFACTS:?}" "${BASE:?}" "${CONTRACTS:?}" "${EVIDENCE:?}" "${OWNER:?}"
SLOT=${SLOT:-3}; NAME=${NAME:-tn-cp-live-$(date -u +%m%d%H%M)}; STAGES=${STAGES:-up,cp-returning,cp-twin,cp-gate-off}
BUILDER=${BUILDER:-tn1-builder:bookworm}; SRC=${SRC:-$TREE}
[ "$SLOT" != 0 ] || { echo "slot 0 is the public testnet" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
TN=$TREE/deploy/testnet; GEN=/srv/testnet/$NAME; E=$EVIDENCE/$NAME; OFF=$((SLOT * 1000))
mkdir -p "$E"; exec > >(tee -a "$E/driver.log") 2>&1
export LC_ALL=C LANG=C

hold=cp-live-hold-$SLOT
claim=$("$here/lane-slot.sh" acquire --slot "$SLOT" --owner "$OWNER" --tmux "$hold" --tree "$TREE" --profile testnet-package)
read -r slot token <<<"$claim"
# the lock names the hold session: `lane-slot.sh status` flags a lock whose session is gone as stale. Hold it as the invoking user (the script
# runs under sudo), so that user's tmux sees it; it lives until the slot is released.
hold_user=${SUDO_USER:-$(id -un)}
as_user() { if [ "$(id -un)" = "$hold_user" ]; then "$@"; else sudo -n -u "$hold_user" "$@"; fi; }
as_user tmux has-session -t "=$hold" 2>/dev/null || as_user tmux new-session -d -s "$hold" 'sleep infinity'
echo "slot $slot token $token generation $NAME"
cleanup() {
  trap '' INT TERM HUP
  if [ -n "${KEEP:-}" ] && [ -f "$GEN/compose.yaml" ]; then
    # the generation stays up on the slot's ports, so the slot stays claimed: the next claimant would collide with it. Keep the hold
    # session named in the lock alive until this is torn down.
    echo "KEEP: generation $NAME is up and slot $slot stays claimed by $OWNER (hold session cp-live-hold-$SLOT). Tear down and release with:"
    echo "  docker rm -f $NAME-root4-replacement $NAME-root4-twin $NAME-root5-fresh $NAME-suffix-source{1,2,3}; (cd $GEN && docker compose down -v --remove-orphans)"
    echo "  sudo env HOME=$HOME $here/lane-slot.sh release $slot --owner $OWNER --token $token; tmux kill-session -t =$hold"
    return
  fi
  if [ -f "$GEN/compose.yaml" ]; then
    for c in "$NAME-root4-replacement" "$NAME-root4-twin" "$NAME-root5-fresh" "$NAME-suffix-source"{1,2,3}; do docker rm -f "$c" >/dev/null 2>&1 || true; done
    (cd "$GEN" && timeout 600 docker compose down -v --remove-orphans) || true
  fi
  "$here/lane-slot.sh" release --owner "$OWNER" --token "$token" || true
  as_user tmux kill-session -t "=$hold" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 143' INT TERM HUP

chain=$((RANDOM * 32768 + RANDOM + 1000000000))
secret=$E/captcha-secret; echo not-a-secret > "$secret"; chown 10001 "$secret"; chmod 0400 "$secret"
freeze=0x$(sha256sum "$ARTIFACTS/ubft" | cut -d' ' -f1)
date -u; echo "generate $NAME slot $SLOT chain $chain"
PYTHONPATH=$TN PYTHONDONTWRITEBYTECODE=1 python3 -B "$TN/generate.py" --out "$GEN" --validators 4 --chain-id "$chain" --port-offset "$OFF" \
  --first-generation --ubft "$ARTIFACTS/ubft" --b1genesis "$BASE/b1genesis" --keygen "$BASE/tn-keygen" --images "$ARTIFACTS/images.json" \
  --vr-pos --successor-derivation --utb --utb-aggregator integration --bridge-receipt-rule --vr-freeze-commit-release-digest "$freeze" \
  --vr-recovery-after 240 --pos-contracts "$CONTRACTS" --vr-fresh-measurement "$TN/measurements/vr-hook-pos16-standing-independent.json" \
  --faucet-subnet "172.30.$((120 + SLOT * 2)).0/24" --edge-subnet "172.30.$((121 + SLOT * 2)).0/24" \
  --captcha-sitekey rehearsal-sitekey --captcha-secret-file "$secret" \
  --block-interval-ms 1000 --min-certified-block-interval-ms 1000 --pos-cadence-rounds 400 --pos-cadence-seconds 300 </dev/null

gid=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["utb"]["genesis_id"])' "$GEN/manifest.json")
echo "generation UTB genesis id $gid"
bin=$E/bin; mkdir -p "$bin"
# the qualification build: same clean source as the package's ubft, with this generation in the allowlist
docker run --rm --network host -v "$SRC:/src:ro" -v "$bin:/out" -v "$HOME/go/pkg/mod:/root/go/pkg/mod:ro" -e GOFLAGS="-p=4 -buildvcs=false" -e GOPROXY=off \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' -w /src/cli/ubft "$BUILDER" \
  go build -ldflags "-X github.com/unicitynetwork/bft-core/core/rootchain/consensus.checkpointVotingGenerations=$gid" \
  -o /out/ubft-qual .
(cd "$SRC" && go build -o "$bin/checkpoint-evidence" ./deploy/testnet/checkpoint-evidence && go build -o "$bin/checkpoint-archive" ./deploy/testnet/checkpoint-archive)
public=127.0.0.1:$((8545 + OFF))
rc=0
TN_PUBLIC_RPC=$public PYTHONPATH=$TN PYTHONDONTWRITEBYTECODE=1 timeout "${RUN_SECONDS:-14400}" python3 -B "$TN/rehearse.py" --generation "$GEN" --evidence "$E/rehearsal" \
  --ubft "$ARTIFACTS/ubft" --qual-ubft "$bin/ubft-qual" --checkpoint-evidence "$bin/checkpoint-evidence" \
  --checkpoint-archive "$bin/checkpoint-archive" --stages "$STAGES" || rc=$?
date -u; echo "rehearse EXIT $rc"
exit "$rc"
