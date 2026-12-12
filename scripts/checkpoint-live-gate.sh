#!/usr/bin/env bash
# Live private qualification of checkpoint-started voting (design section 4, live gate): one private four-seat revision-4 VR/UTB generation on
# a lane slot, its package built for that one generation (the checkpoint-voting allowlist), and the stages of
# deploy/testnet/checkpoint_live_gate.py. Linux dev host, as root (generate.py assigns UID 10001). Never slot 0.
#
#   TREE=<package tree: this repository, its deploy/testnet/pins.json pinning bft to SRC's commit>
#   SRC=<clean bft source at that commit>  URETH=<clean ureth source at the package's ureth pin>
#   AGG=<clean aggregator-go source at the package's aggregator-go pin>  CONTRACTS=<unicity-pos-contracts checkout at the pin>
#   EVIDENCE=<dir>  OWNER=<lock owner>  [SLOT=3] [NAME=tn-cp-live-<time>] [STAGES=up,...,cp-gate-off] [BUILDER=tn1-builder:bookworm]
#   [RUN_SECONDS=14400: the stages' bound] [KEEP=1: leave the generation up; the slot then stays claimed and the script prints the release command]
#   [PRE_BACKFILL=1: the build is expected to lack --checkpoint-suffix-source (integration before the suffix-backfill work); a stage that needs
#    it then fails as the product gap, and a build that has it fails as a mislabelled run]
#   [GO_MOD=$HOME/go/pkg/mod: the module cache the builder container reuses (GOPROXY=off)]
#   [CARGO_TARGET_DIR=<dir>: a cargo target directory to reuse for the reth build (warm across runs; mounted into the builder container)]
#   scripts/checkpoint-live-gate.sh
#
# The whole build is the package's own: build-images.py --checkpoint-voting-generation <the generation's UTB genesis id> builds the allowlisted
# `ubft` and the node image that ships it, and generate.py refuses a generation the shipped ubft does not permit (or a ubft that permits
# another generation). Nothing mounts a separate qualification binary, and there is no duty stub: the duties prerequisite is the root's own
# duty reconstruction.
#
# The generation's UTB genesis id only exists after its node keys do, so the run is: a --prepare-only pass with a plain ubft of the same clean
# source (it derives the keys, the trust base and the id, and writes them to the keys directory), the package build for that id, and the real
# generation with the same keys directory. Teardown removes this generation's containers and volumes (docker compose down for its own
# project), the keys directory and the pin pre-pass output, and releases the slot.
set -euo pipefail
: "${TREE:?}" "${SRC:?}" "${URETH:?}" "${AGG:?}" "${CONTRACTS:?}" "${EVIDENCE:?}" "${OWNER:?}"
SLOT=${SLOT:-3}; NAME=${NAME:-tn-cp-live-$(date -u +%m%d%H%M)}
# run 5's order: the replacement first (every later stage runs on the root it leaves), the gate off last. cp-returning-retry replaces cp-returning
# when the backfill retry is under test, cp-returning-crossing runs instead of it when the epoch-crossing backfill is (its first jump crosses a
# boundary on purpose), and cp-fresh-identity (a fifth entity through a real election) is opt-in on its own run.
STAGES=${STAGES:-up,cp-returning,cp-reference,cp-late-seat,cp-activation-crash,cp-twin,cp-timing,cp-gate-off}
BUILDER=${BUILDER:-tn1-builder:bookworm}; GO_MOD=${GO_MOD:-$HOME/go/pkg/mod}
[ "$SLOT" != 0 ] || { echo "slot 0 is the public testnet" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
TN=$TREE/deploy/testnet; GEN=/srv/testnet/$NAME; PINOUT=/srv/testnet/$NAME-pin; KEYS=/srv/testnet/$NAME-keys
E=$EVIDENCE/$NAME; OFF=$((SLOT * 1000)); A=$TN/artifacts; bin=$E/bin
# NAME is free-form and is also the compose project teardown runs `docker compose down -v` in: it must name this gate's own generation, and that
# generation must not exist yet. Teardown is armed (gen_created) only once this run has started writing it, so a NAME that names someone else's
# generation is refused here instead of being torn down by the trap.
case "$NAME" in tn-cp-live-*) ;; *) echo "NAME '$NAME' is not tn-cp-live-*: it names a compose project, and teardown runs docker compose down -v in it" >&2; exit 2;; esac
for p in "$GEN" "$PINOUT" "$KEYS"; do
  [ ! -e "$p" ] || { echo "$p exists: this run will not adopt (or tear down) another generation" >&2; exit 2; }
done
gen_created=0
mkdir -p "$E"; exec > >(tee -a "$E/driver.log") 2>&1
export LC_ALL=C LANG=C
[ -d "$HOME/.foundry/bin" ] && export PATH=$HOME/.foundry/bin:$PATH

hold=cp-live-hold-$SLOT
claim=$("$here/lane-slot.sh" acquire --slot "$SLOT" --owner "$OWNER" --tmux "$hold" --tree "$TREE" --profile testnet-package)
read -r slot token <<<"$claim"
# the lock names the hold session: `lane-slot.sh status` flags a lock whose session is gone as stale. Hold it as the invoking user (the script
# runs under sudo), so that user's tmux sees it; it lives until the slot is released.
hold_user=${SUDO_USER:-$(id -un)}
as_user() { if [ "$(id -un)" = "$hold_user" ]; then "$@"; else sudo -n -u "$hold_user" "$@"; fi; }
cleanup() {
  trap '' INT TERM HUP
  if [ -n "${KEEP:-}" ] && [ "$gen_created" = 1 ] && [ -f "$GEN/compose.yaml" ]; then
    # the generation stays up on the slot's ports, so the slot stays claimed: the next claimant would collide with it. Keep the hold
    # session named in the lock alive until this is torn down.
    echo "KEEP: generation $NAME is up and slot $slot stays claimed by $OWNER (hold session cp-live-hold-$SLOT). Tear down and release with:"
    echo "  docker rm -f $NAME-root4-replacement $NAME-root4-twin $NAME-root5-fresh $NAME-suffix-source{1,2,3}; (cd $GEN && docker compose down -v --remove-orphans)"
    echo "  rm -rf $KEYS $PINOUT"
    echo "  sudo env HOME=$HOME $here/lane-slot.sh release $slot --owner $OWNER --token $token; tmux kill-session -t =$hold"
    return
  fi
  if [ "$gen_created" = 1 ] && [ -f "$GEN/compose.yaml" ]; then
    for c in "$NAME-root4-replacement" "$NAME-root4-twin" "$NAME-root5-fresh" "$NAME-suffix-source"{1,2,3}; do docker rm -f "$c" >/dev/null 2>&1 || true; done
    (cd "$GEN" && timeout 600 docker compose down -v --remove-orphans) || true
  fi
  rm -rf "$KEYS" "$PINOUT"   # the node keys the generation was built from (the run refused to start over existing ones)
  # the hold session goes first: releasing the slot while it still exists would let the next claimant of this slot find a session it did not
  # create and have it killed here
  as_user tmux kill-session -t "=$hold" 2>/dev/null || true
  "$here/lane-slot.sh" release --owner "$OWNER" --token "$token" || true
}
# armed before the hold session exists: a tmux or sudo failure here must release the slot, not leak it
trap cleanup EXIT
trap 'exit 143' INT TERM HUP
as_user tmux has-session -t "=$hold" 2>/dev/null || as_user tmux new-session -d -s "$hold" 'sleep infinity'
echo "slot $slot token $token generation $NAME"

chain=$((RANDOM * 32768 + RANDOM + 1000000000))
secret=$E/captcha-secret; echo not-a-secret > "$secret"; chown 10001 "$secret"; chmod 0400 "$secret"
mkdir -p "$bin"

# The builder container: the same clean sources at the same paths, the host module cache, the docker socket (build-images.py builds images).
# A source may be a git worktree whose repository lives elsewhere: go's VCS stamping and build-images.py's pin/cleanliness checks read the
# repository, so each tree's common git directory is mounted at its own path too.
# CARGO_TARGET_DIR (optional) is mounted as-is, so a warm reth target directory makes the rust build incremental across runs.
gitmount=()
for tree in "$TREE" "$SRC" "$URETH" "$AGG"; do
  g=$(git -c safe.directory='*' -C "$tree" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || continue
  [ -n "$g" ] && [ ! -d "$g" ] && g=$tree/$g
  case " ${gitmount[*]-} " in *" -v $g:$g "*) ;; *) gitmount+=(-v "$g:$g") ;; esac
done
builder() {
  local work=$1; shift
  local cargo=(); [ -n "${CARGO_TARGET_DIR:-}" ] && cargo=(-v "$CARGO_TARGET_DIR:$CARGO_TARGET_DIR" -e "CARGO_TARGET_DIR=$CARGO_TARGET_DIR")
  docker run --rm --network host -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$SRC:$SRC" -v "$URETH:$URETH" -v "$AGG:$AGG" -v "$TREE:$TREE" -v "$E:$E" -v "$GO_MOD:/root/go/pkg/mod" \
    -v "$HOME/.docker:/root/.docker:ro" "${gitmount[@]}" "${cargo[@]}" -e CARGO_BUILD_JOBS=4 -e GOFLAGS="-p=4" -e GOPROXY=off \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' -w "$work" \
    "$BUILDER" sh -c 'git config --global --add safe.directory "*"; exec nice -n 10 "$@"' sh "$@"
}

date -u; echo "generate $NAME slot $SLOT chain $chain"
echo "== tools from $SRC (plain ubft, b1genesis, tn-keygen, the checkpoint helpers)"
builder "$SRC/cli/ubft" go build -o "$bin/ubft-plain" .
for tool in "scripts/b1genesis:b1genesis" "deploy/testnet/keygen:tn-keygen" "deploy/testnet/checkpoint-evidence:checkpoint-evidence" \
            "deploy/testnet/checkpoint-archive:checkpoint-archive"; do
  builder "$SRC" go build -o "$bin/${tool#*:}" "./${tool%%:*}"
done
go version -m "$bin/ubft-plain" | grep -E "vcs\.(revision|modified)" || {
  echo "the plain ubft carries no source revision: generate.py refuses a pre-pass ubft that is not built from the pinned source" >&2; exit 1; }

# The generation arguments, shared by the pin pre-pass and the real generation.
genargs=(--validators 4 --chain-id "$chain" --port-offset "$OFF" --first-generation
  --vr-pos --successor-derivation --utb --utb-aggregator integration --bridge-receipt-rule
  --vr-recovery-after 240 --pos-contracts "$CONTRACTS" --vr-fresh-measurement "$TN/measurements/vr-hook-pos16-standing-independent.json"
  --faucet-subnet "172.30.$((120 + SLOT * 2)).0/24" --edge-subnet "172.30.$((121 + SLOT * 2)).0/24"
  --captcha-sitekey rehearsal-sitekey --captcha-secret-file "$secret"
  --block-interval-ms 1000 --min-certified-block-interval-ms 1000 --pos-cadence-rounds 400 --pos-cadence-seconds 300)
tools=(--ubft "$bin/ubft-plain" --b1genesis "$bin/b1genesis" --keygen "$bin/tn-keygen")

# 1. the pin pre-pass: the node keys, the trust base and this generation's UTB genesis id (no images exist yet).
echo "== pin pre-pass"
PYTHONPATH=$TN PYTHONDONTWRITEBYTECODE=1 python3 -B "$TN/generate.py" --out "$PINOUT" --keys-dir "$KEYS" "${tools[@]}" "${genargs[@]}" \
  --prepare-only </dev/null
gid=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["utb_genesis_id"])' "$PINOUT/utb-pin.json")
echo "generation UTB genesis id $gid"

# 2. the package for this pin: the allowlisted ubft and the node image that ships it (build-images.py reads the pin back from both).
echo "== build-images for $gid"
builder "$TN" python3 build-images.py --checkpoint-voting-generation "$gid" \
  --bft-source "$SRC" --ureth-source "$URETH" --aggregator-go-source "$AGG"
cp "$A/ubft" "$A/images.json" "$bin/"
python3 - "$A/ubft" "$A/images.json" "$gid" <<'PY'
import json, subprocess, sys
ubft, images, gid = sys.argv[1:]
recorded = json.load(open(images))['checkpoint_voting_generations']
reported = json.loads(subprocess.check_output([ubft, 'build-info', '--json'], text=True))['checkpointVotingGenerations']
assert recorded == [gid] == reported, (recorded, reported, gid)
print('allowlist', reported, 'recorded', recorded)
PY

# 3. the generation, from the same keys, with the shipped ubft (generate.py refuses a permit of another generation or a plain build). From here
# on $GEN is this run's: the trap may tear its compose project down.
gen_created=1
echo "== generate $NAME"
PYTHONPATH=$TN PYTHONDONTWRITEBYTECODE=1 python3 -B "$TN/generate.py" --out "$GEN" --keys-dir "$KEYS" --checkpoint-voting-generation "$gid" \
  --ubft "$A/ubft" --b1genesis "$bin/b1genesis" --keygen "$bin/tn-keygen" --images "$A/images.json" "${genargs[@]}" </dev/null

# 4. the stages
public=127.0.0.1:$((8545 + OFF))
rc=0
TN_PUBLIC_RPC=$public CHECKPOINT_LIVE_PRE_BACKFILL=${PRE_BACKFILL:-0} PYTHONPATH=$TN PYTHONDONTWRITEBYTECODE=1 timeout "${RUN_SECONDS:-14400}" python3 -B "$TN/rehearse.py" --generation "$GEN" \
  --evidence "$E/rehearsal" --ubft "$A/ubft" --checkpoint-evidence "$bin/checkpoint-evidence" \
  --checkpoint-archive "$bin/checkpoint-archive" --stages "$STAGES" || rc=$?
date -u
python3 - "$E/rehearsal/result.json" "$GEN/manifest.json" "$rc" "$NAME" "$gid" <<'PY'
import json, pathlib, sys
result, manifest, rc, name, gid = sys.argv[1:]
stages = json.load(open(result))['stages'] if pathlib.Path(result).exists() else []
manifest = json.load(open(manifest))
bft = manifest.get('artifacts', {}).get('sources', {}).get('bft')
line = ' '.join(f'{n}={s}' for n, s, _ in stages)
print(f'RESULT exit={rc} generation={name} bft={bft} allowlist={gid} ' + (line or 'no stages ran'))
PY
echo "rehearse EXIT $rc"
exit "$rc"
