#!/usr/bin/env bash
# Live private qualification of checkpoint-started voting (design section 4, live gate): one private four-seat revision-4 VR/UTB generation on
# a lane slot, its package built for that one generation (the checkpoint-voting allowlist), and the stages of
# deploy/testnet/checkpoint_live_gate.py. Linux dev host, as root (generate.py assigns UID 10001). Never slot 0.
#
#   TREE=<package tree: this repository, its deploy/testnet/pins.json pinning bft to SRC's commit>
#   SRC=<clean bft source at that commit>  URETH=<clean ureth source at the package's ureth pin>
#   AGG=<clean aggregator-go source at the package's aggregator-go pin>  CONTRACTS=<clean unicity-pos-contracts checkout at the pin>
#   EVIDENCE=<dir>  OWNER=<lock owner>  [SLOT=3] [NAME=tn-cp-live-<time>-<slot><pid>] [STAGES=up,...,cp-gate-off] [BUILDER=tn1-builder:bookworm]
#   [RUN_SECONDS=14400: the stages' bound] [BUILD_SECONDS=7200: the package build's bound] [GENERATE_SECONDS=3600: the generation's]
#   [KEEP=1: leave the generation up; the slot then stays claimed and the script prints the release command]
#   [PRE_BACKFILL=1: the build is expected to lack --checkpoint-suffix-source (integration before the suffix-backfill work); a stage that needs
#    it then fails as the product gap, and a build that has it fails as a mislabelled run]
#   [GO_MOD=$HOME/go/pkg/mod: the module cache the builder container reuses (GOPROXY=off)]
#   [CARGO_TARGET_DIR=<dir>: a cargo target directory to reuse for the reth build (warm across runs; mounted into the builder container)]
#   scripts/checkpoint-live-gate.sh
#
# The slot is 1, 2 or 3: slot 0 is the public testnet and is refused before any arithmetic. The Compose project is this run's own generation
# name, derived from its compose.yaml and pinned with `-p` on every `docker compose` call; an inherited COMPOSE_PROJECT_NAME (or COMPOSE_FILE,
# COMPOSE_PROFILES) is refused, and teardown derives the project from the file and verifies it before `down -v` runs in it, so no environment
# can point the run — or its teardown — at the public generation.
#
# The whole build is the package's own: build-images.py --checkpoint-voting-generation <the generation's UTB genesis id> builds the allowlisted
# `ubft` and the node image that ships it, and generate.py refuses a generation the shipped ubft does not permit (or a ubft that permits
# another generation). Nothing mounts a separate qualification binary, and there is no duty stub: the duties prerequisite is the root's own
# duty reconstruction.
#
# The generation's UTB genesis id only exists after its node keys do, so the run is: a --prepare-only pass with a plain ubft of the same clean
# source (it derives the keys, the trust base and the id, and writes them to the keys directory), the package build for that id, and the real
# generation with the same keys directory. Teardown removes this generation's containers and volumes (docker compose down in the project this
# generation names), the keys directory and the pin pre-pass output, and releases the slot; it removes nothing it did not create.
set -euo pipefail
: "${TREE:?}" "${SRC:?}" "${URETH:?}" "${AGG:?}" "${CONTRACTS:?}" "${EVIDENCE:?}" "${OWNER:?}"
# The slot is the only thing that moves this run's ports and subnets: exactly 1, 2 or 3. Slot 0 is the public testnet, and its port offset
# would be 0: refused before any arithmetic.
SLOT=${SLOT:-3}
case "$SLOT" in 1|2|3) ;; *) echo "SLOT '$SLOT' is not 1, 2 or 3: slot 0 is the public testnet" >&2; exit 2;; esac
# An inherited Compose project or file set overrides every `docker compose` call below, the generation's own top-level name included, and a
# `down -v` would then run in that project — the public testnet's, from a fresh private directory. The project is derived from this run's own
# generation here (never from the environment) and pinned with -p on every call; an environment that tries to select another one is refused.
for v in COMPOSE_PROJECT_NAME COMPOSE_FILE COMPOSE_PROFILES COMPOSE_ENV_FILES COMPOSE_PATH_SEPARATOR; do
  if [ -n "${!v:-}" ]; then
    echo "refusing an inherited $v='${!v}': it would select another Compose project than this run's generation" >&2; exit 2
  fi
done
unset COMPOSE_PROJECT_NAME COMPOSE_FILE COMPOSE_PROFILES COMPOSE_ENV_FILES COMPOSE_PATH_SEPARATOR
# run 5's order: the replacement first (every later stage runs on the root it leaves), the gate off last. cp-returning-retry replaces cp-returning
# when the backfill retry is under test, cp-returning-crossing runs instead of it when the epoch-crossing backfill is (its first jump crosses a
# boundary on purpose), and cp-fresh-identity (a fifth entity through a real election) is opt-in on its own run.
STAGES=${STAGES:-up,cp-returning,cp-reference,cp-late-seat,cp-activation-crash,cp-twin,cp-timing,cp-gate-off}
BUILDER=${BUILDER:-tn1-builder:bookworm}; GO_MOD=${GO_MOD:-$HOME/go/pkg/mod}
here=$(cd "$(dirname "$0")" && pwd)
# The project name is also the compose project teardown runs `down -v` in: unique to this run (slot and process, not a minute two runs can
# share), always tn-cp-live*, and never a public name.
NAME=${NAME:-tn-cp-live-$(date -u +%m%d%H%M%S)-${SLOT}$$}
# NAME is one path component and nothing else. A path like `tn-cp-live-x/tn-public-regen10` passes a prefix test here while generate.py resolves
# the output and uses only its basename for `-p`: the generation would start in the public project, and the checks below would only see the
# prefix. So the whole string is the name, and the generation is that name directly under /srv/testnet.
case "$NAME" in
  */* | .* | '') echo "NAME '$NAME' is not a single generation name: a path (or a hidden name) can carry a public basename past the checks below" >&2; exit 2 ;;
esac
case "$NAME" in tn-public*) echo "NAME '$NAME' is a public project name: this harness never runs or tears down the public testnet" >&2; exit 2;; esac
# a Compose project name is [a-z0-9][a-z0-9_-]*: a name Docker would refuse later is refused here, before anything is written
if [[ ! $NAME =~ ^tn-cp-live[a-z0-9_-]*$ ]]; then
  echo "NAME '$NAME' is not tn-cp-live*: it names a compose project, and teardown runs docker compose down -v in it" >&2; exit 2
fi
TN=$TREE/deploy/testnet; GEN=/srv/testnet/$NAME; PINOUT=/srv/testnet/$NAME-pin; KEYS=/srv/testnet/$NAME-keys
[ "$(dirname "$GEN")" = /srv/testnet ] && [ "$(basename "$GEN")" = "$NAME" ] ||
  { echo "generation $GEN is not /srv/testnet/$NAME: the output must be a direct child of /srv/testnet" >&2; exit 2; }
E=$EVIDENCE/$NAME; OFF=$((SLOT * 1000)); A=$TN/artifacts; bin=$E/bin
# this run's own directories and Docker resources must not exist: an existing generation of the same name would be adopted (or removed), and a
# container, network or volume of that name would be reattached or removed as this run's
for p in "$GEN" "$PINOUT" "$KEYS"; do
  [ ! -e "$p" ] || { echo "$p exists: this run will not adopt (or tear down) another generation" >&2; exit 2; }
done
# the names Docker knows that belong to this run (a container, volume or network of the generation's name), read with docker's own filters:
# a `docker ps | grep` listing is what scripts/check-no-global-kill.sh refuses
# every listing is bounded and a failed listing is not an empty one: a daemon that cannot be asked must stop the run before it writes anything,
# not convince it that the name is free
run_resources() {
  local out
  out=$(timeout 60 docker ps -a --filter "name=${NAME}" --format '{{.Names}}') || return 1
  printf '%s\n' "$out"
  # the volume and network namespace reads go through deploy/testnet/docker_guard.py (bft-core#1623), the one door for those subcommands
  out=$(timeout 60 python3 "$TN/docker_guard.py" volumes --prefix "$NAME") || return 1
  printf '%s\n' "$out"
  out=$(timeout 60 python3 "$TN/docker_guard.py" networks --prefix "$NAME") || return 1
  printf '%s\n' "$out"
}
stale=$(run_resources) ||
  { echo "could not read the docker resources of $NAME: refusing to run while its inventory is unknown" >&2; exit 2; }
[ "$(printf '%s' "$stale" | tr -d '[:space:]')" = '' ] ||
  { echo "docker resources already carry this run's name (another run is using it): $stale" >&2; exit 2; }
hold=cp-live-hold-$SLOT
hold_user=${SUDO_USER:-$(id -un)}
slot=''; token=''; gen_attempt=0; gen_started=0; hold_created=0; teardown_ok=1
# The three paths this run creates are claimed together, and the claim is the ownership evidence cleanup uses: a run whose NAME happens to be
# another run's key directory (`tn-cp-live-1` against `tn-cp-live-1-keys`) would claim a name nobody reserved, so the base name alone is not
# enough. mkdir is the atomic test-and-set; the markers live in one directory root owns beside the generations.
claims=/srv/testnet/.cp-live-claims
claimed=()
run_id="$$-${RANDOM}-$(date -u +%s)"
claim_path() {
  local marker
  marker=$claims/$(printf '%s' "$1" | tr '/' '%')
  mkdir -p "$claims" 2>/dev/null && mkdir "$marker" 2>/dev/null || return 1
  # the marker names the invocation that made it: `owns` is a claim by *this* run, not the existence of a marker of the same name (which could be
  # another run's, of a path this run also uses)
  printf '%s\n' "$run_id" >"$marker/owner" 2>/dev/null || { rmdir "$marker" 2>/dev/null; return 1; }
  claimed+=("$marker")
  [ "$(cat "$marker/owner" 2>/dev/null)" = "$run_id" ]
}
owns() {
  local marker=$claims/$(printf '%s' "$1" | tr '/' '%')
  [ -d "$marker" ] && [ "$(cat "$marker/owner" 2>/dev/null)" = "$run_id" ]
}
# The generation's project, through deploy/testnet/compose_guard.py: the one place a Compose project is decided (the directory's own name, which
# the file must declare, under the generations root). --require-root refuses a generation that is not a direct child of /srv/testnet.
# The argument is the generation DIRECTORY: compose_guard appends compose.yaml itself, and a file path makes it look for compose.yaml/compose.yaml
# (bft-core#1589 review 5: the driver could not verify its own generation and the trap then refused teardown, holding the slot).
derive_project() { timeout 120 python3 "$TN/compose_guard.py" --require-root "$1" --name; }
# The one project this script may touch: this run's own, derived from a compose file. Anything public, or another private project, is refused
# here — before a `down -v`, a container removal or a volume removal runs in it.
require_private_project() {
  case "$1" in
    tn-public*) echo "compose project '$1' is the public testnet: this harness never runs or tears down it" >&2; return 1 ;;
    tn-cp-live*) : ;;
    *) echo "compose project '$1' is not a tn-cp-live* private run: refusing" >&2; return 1 ;;
  esac
  [ "$1" = "$NAME" ] || { echo "compose project '$1' is not this run's generation '$NAME': refusing" >&2; return 1; }
}
# a project's containers, and the ones of them that are not this run's (read once, filtered in the shell: no `docker ps | grep` listing)
project_containers() { timeout 60 docker ps -a --filter "label=com.docker.compose.project=$1" --format '{{.Names}}'; }
# Removing a container by name is not evidence that it is gone: the removal is followed by a read, because a teardown that reported success and
# left a container behind would release the slot under a live service (docker removes asynchronously, and a failed `rm` was ignored before).
remove_standalone() {
  local c=$1 present n
  # the container was started with this generation's owner label: a container of the same name that another run made is refused, not removed
  timeout 180 python3 "$TN/docker_guard.py" --owner "$NAME" rm container "$c" >/dev/null || true
  present=$(timeout 60 docker ps -a --filter "name=$c" --format '{{.Names}}') ||
    { echo "WARNING: could not confirm that container $c is gone" >&2; return 1; }
  while IFS= read -r n; do
    [ -n "$n" ] && [ "$n" = "$c" ] && { echo "WARNING: container $c is still present after its removal" >&2; return 1; }
  done <<<"$present"
  return 0
}
foreign_names() {
  local name
  while IFS= read -r name; do
    case "$name" in '' | "$NAME" | "$NAME"-*) ;; *) printf '%s ' "$name" ;; esac
  done
}
as_user() { if [ "$(id -un)" = "$hold_user" ]; then "$@"; else sudo -n -u "$hold_user" "$@"; fi; }
cleanup() {
  trap '' INT TERM HUP
  if [ -n "${KEEP:-}" ] && [ "$gen_started" = 1 ] && [ -f "$GEN/compose.yaml" ]; then
    teardown_ok=1   # the claim stays by design below
    # the generation stays up on the slot's ports, so the slot stays claimed: the next claimant would collide with it. Keep the hold
    # session named in the lock alive until this is torn down.
    echo "KEEP: generation $NAME is up and slot ${slot:-?} stays claimed by $OWNER (hold session $hold). Tear down and release with:"
    echo "  python3 $TN/docker_guard.py --owner $NAME rm container $NAME-root4-replacement $NAME-root4-twin $NAME-root5-fresh $NAME-suffix-source{1,2,3}"
    echo "  python3 $TN/compose_guard.py --require-root $GEN -- down -v --remove-orphans; rm -rf $KEYS $PINOUT"
    echo "  sudo env HOME=$HOME $here/lane-slot.sh release ${slot:-?} --owner $OWNER --token ${token:-?}; tmux kill-session -t =$hold"
    echo "  (then: rm -rf $(printf '%s ' "${claimed[@]}"))"
    return
  fi
  # Teardown only ever touches this run's own project, and only after deriving the project from the file and verifying it: a compose file
  # whose name says the public testnet is never torn down here, and a container of another name in the project is left alone.
  if [ "$gen_attempt" = 1 ] && owns "$GEN" && [ -f "$GEN/compose.yaml" ]; then
    if proj=$(derive_project "$GEN" 2>/dev/null) && require_private_project "$proj"; then
      if ! containers=$(project_containers "$proj"); then
        # an inventory that could not be read is not an empty project: removing containers or volumes on a guess is how another run's services go
        echo "WARNING: could not list the containers of $proj: leaving $GEN up" >&2
        teardown_ok=0
        containers=''
      fi
      foreign=$(printf '%s\n' "$containers" | foreign_names)
      if [ -n "$foreign" ]; then
        echo "WARNING: project $proj holds containers of another name ($foreign): leaving $GEN up" >&2; teardown_ok=0
      elif [ "$teardown_ok" = 1 ]; then
        for c in "$NAME-root4-replacement" "$NAME-root4-twin" "$NAME-root5-fresh" "$NAME-suffix-source"{1,2,3}; do
          remove_standalone "$c" || teardown_ok=0
        done
        # the teardown is the same helper: the verified project, and nothing this run does not own
        timeout 900 python3 "$TN/compose_guard.py" --require-root "$GEN" -- down -v --remove-orphans >/dev/null 2>&1 ||
          { echo "WARNING: docker compose down in $proj failed: volumes may be retained" >&2; teardown_ok=0; }
        # a Compose teardown does not attest the removal of the containers this run started by name: read the project again
        if remaining=$(project_containers "$proj"); then
          if [ -n "$(printf '%s' "$remaining" | tr -d '[:space:]')" ]; then
            echo "WARNING: project $proj still has containers after the teardown ($(printf '%s ' $remaining)): slot and session stay claimed" >&2
            teardown_ok=0
          fi
        else
          echo "WARNING: could not re-read the containers of $proj after the teardown" >&2
          teardown_ok=0
        fi
      fi
    else
      echo "WARNING: not tearing down $GEN: its compose project is not a verified private project" >&2
      teardown_ok=0
    fi
  elif [ "$gen_attempt" = 1 ] && [ -f "$GEN/compose.yaml" ]; then
    echo "WARNING: not tearing down $GEN: this invocation does not hold its claim" >&2
    teardown_ok=0
  fi
  # a directory is removed only when this invocation holds its claim: the ownership evidence is the marker, not a flag set before the
  # directory was known to exist
  if owns "$KEYS"; then timeout 180 rm -rf "$KEYS" || echo "WARNING: could not remove $KEYS" >&2; fi
  if owns "$PINOUT"; then timeout 180 rm -rf "$PINOUT" || echo "WARNING: could not remove $PINOUT" >&2; fi
  # The hold session goes only when this invocation created it AND the generation is gone: an acquisition that failed (or found a session) must
  # never kill the session of the holder whose slot it did not get, and killing the session while keeping the claim would make a live claim look
  # stale to `lane-slot.sh status`. A removal that fails is reported rather than ignored.
  if [ "$hold_created" = 1 ] && [ "$teardown_ok" = 1 ]; then
    as_user timeout 60 tmux kill-session -t "=$hold" 2>/dev/null ||
      echo "WARNING: could not remove the hold session $hold (remove it by hand once the slot is released)" >&2
  fi
  if [ -n "$token" ] && [ "$teardown_ok" = 1 ]; then
    # the acquired slot, named explicitly: an inherited LANE_SLOT must not direct the release to another slot's lock
    timeout 120 "$here/lane-slot.sh" release "${slot:-}" --owner "$OWNER" --token "$token" ||
      echo "WARNING: slot ${slot:-?} is still claimed by $OWNER under token $token: release it by hand after checking its processes" >&2
  elif [ -n "$token" ]; then
    # services may still be running on the slot's ports (a failed down, a foreign container, an unreadable inventory, an unverified project):
    # releasing it would let the next claimant start on top of them, and the claim (with its live hold session) is what says the slot is in use
    echo "WARNING: slot ${slot:-?} stays claimed by $OWNER (token $token) and its generation may still be live:" >&2
    echo "  python3 $TN/compose_guard.py --require-root $GEN -- down -v --remove-orphans" >&2
    echo "  sudo env HOME=$HOME $here/lane-slot.sh release ${slot:-?} --owner $OWNER --token $token; tmux kill-session -t =$hold" >&2
  fi
  for m in "${claimed[@]}"; do
    # the marker holds this run's owner file: a bare rmdir always failed and the failure was ignored, so no claim was ever released
    if [ "$(cat "$m/owner" 2>/dev/null)" = "$run_id" ]; then
      timeout 60 rm -f "$m/owner" 2>/dev/null || echo "WARNING: could not remove $m/owner" >&2
      timeout 60 rmdir "$m" 2>/dev/null || echo "WARNING: could not release the claim $m" >&2
    else
      echo "WARNING: leaving $m: its owner file is not this run's" >&2
    fi
  done
}
# armed before anything is acquired or written: a tmux, sudo or generator failure must release the slot and the reservation, not leak them
trap cleanup EXIT
trap 'exit 143' INT TERM HUP
mkdir -p "$E" "$E/bin"
for p in "$GEN" "$PINOUT" "$KEYS"; do
  claim_path "$p" || { echo "$p is claimed by another run (or its claim is not creatable): refusing to start" >&2; exit 2; }
done
exec > >(tee -a "$E/driver.log") 2>&1
export LC_ALL=C LANG=C
[ -d "$HOME/.foundry/bin" ] && export PATH=$HOME/.foundry/bin:$PATH

claim=$(timeout 300 "$here/lane-slot.sh" acquire --slot "$SLOT" --owner "$OWNER" --tmux "$hold" --tree "$TREE" --profile testnet-package) ||
  { echo "could not acquire slot $SLOT (the slot, its holder and the generation are untouched)" >&2; exit 2; }
read -r slot token <<<"$claim"
# The lock names the hold session: `lane-slot.sh status` flags a lock whose session is gone as stale. Hold it as the invoking user (the script
# runs under sudo), so that user's tmux sees it; it lives until the slot is released. A session that already exists is not this invocation's:
# it is left alone (and not killed by the trap), whatever slot this run now holds.
if as_user timeout 60 tmux has-session -t "=$hold" 2>/dev/null; then
  echo "hold session $hold already exists: leaving it to its owner (this run does not kill it on exit)"
else
  as_user timeout 60 tmux new-session -d -s "$hold" 'sleep infinity' || { echo "could not create the hold session $hold" >&2; exit 2; }
  hold_created=1
fi
echo "slot $slot token $token generation $NAME (its compose project is checked against this name below)"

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
  timeout --foreground "${BUILD_SECONDS:-7200}" docker run --rm --network host -v /var/run/docker.sock:/var/run/docker.sock \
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
timeout 60 go version -m "$bin/ubft-plain" | grep -E "vcs\.(revision|modified)" || {
  echo "the plain ubft carries no source revision: generate.py refuses a pre-pass ubft that is not built from the pinned source" >&2; exit 1; }

# The generation arguments, shared by the pin pre-pass and the real generation.
genargs=(--validators 4 --chain-id "$chain" --port-offset "$OFF" --first-generation
  --vr-pos --utb --governed-genesis --quality-profile 1 --utb-aggregator integration --bridge-receipt-rule
  --vr-recovery-after 240 --pos-contracts "$CONTRACTS" --vr-fresh-measurement "$TN/measurements/vr-hook-pos16-standing-independent.json"
  --faucet-subnet "172.30.$((120 + SLOT * 2)).0/24" --edge-subnet "172.30.$((121 + SLOT * 2)).0/24"
  --captcha-sitekey rehearsal-sitekey --captcha-secret-file "$secret"
  --block-interval-ms 1000 --min-certified-block-interval-ms 1000 --pos-cadence-rounds 150 --pos-cadence-seconds 300)
if [[ ,$STAGES, == *,vr-weighted-roster,* ]]; then
  genargs+=(--vr-weighted-rehearsal)
fi
tools=(--ubft "$bin/ubft-plain" --b1genesis "$bin/b1genesis" --keygen "$bin/tn-keygen")

# 1. the pin pre-pass: the node keys, the trust base and this generation's UTB genesis id (no images exist yet).
echo "== pin pre-pass"
# The keys and pin directories were refused above if they existed and are claimed by this invocation: the trap removes exactly those two, and only
# while it holds their claims, so a failed pre-pass leaves nothing of another run's behind.
timeout --foreground "${GENERATE_SECONDS:-3600}" env PYTHONPATH=$TN PYTHONDONTWRITEBYTECODE=1 python3 -B "$TN/generate.py" --out "$PINOUT" --keys-dir "$KEYS" "${tools[@]}" "${genargs[@]}" \
  --prepare-only --prepare-for "$GEN" </dev/null
gid=$(timeout 120 python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["utb_genesis_id"])' "$PINOUT/utb-pin.json")
echo "generation UTB genesis id $gid"

# 2. the package for this pin: the allowlisted ubft and the node image that ships it (build-images.py reads the pin back from both).
echo "== build-images for $gid"
builder "$TN" python3 build-images.py --checkpoint-voting-generation "$gid" \
  --bft-source "$SRC" --ureth-source "$URETH" --aggregator-go-source "$AGG"
cp "$A/ubft" "$A/images.json" "$bin/"
timeout 300 python3 - "$A/ubft" "$A/images.json" "$gid" <<'PY'
import json, subprocess, sys
ubft, images, gid = sys.argv[1:]
recorded = json.load(open(images))['checkpoint_voting_generations']
reported = json.loads(subprocess.check_output([ubft, 'build-info', '--json'], text=True))['checkpointVotingGenerations']
assert recorded == [gid] == reported, (recorded, reported, gid)
print('allowlist', reported, 'recorded', recorded)
PY

# 3. the generation, from the same keys, with the shipped ubft (generate.py refuses a permit of another generation or a plain build). From here
# on this run may have started services of its own project: the trap may tear them down — but only the verified project of the file it wrote, and
# only after a successful container inventory (a generation that failed halfway is reported, not removed on a guess).
gen_attempt=1
echo "== generate $NAME"
timeout --foreground "${GENERATE_SECONDS:-3600}" env PYTHONPATH=$TN PYTHONDONTWRITEBYTECODE=1 python3 -B "$TN/generate.py" --out "$GEN" --keys-dir "$KEYS" --checkpoint-voting-generation "$gid" \
  --ubft "$A/ubft" --b1genesis "$bin/b1genesis" --keygen "$bin/tn-keygen" --images "$A/images.json" "${genargs[@]}" </dev/null ||
  { echo "generate.py failed: $GEN is left for the trap (partial, this run's claim) or reported, not adopted" >&2; exit 2; }
# the generator returned success: this invocation created the generation (KEEP keeps exactly this one up)
gen_started=1

# 3b. the effective Compose project: derived from this generation's own file, this run's name, private, and what compose itself resolves
proj=$(derive_project "$GEN")
require_private_project "$proj" || exit 2
effective=$(timeout 300 python3 "$TN/compose_guard.py" --require-root "$GEN" -- config --format json |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')
[ "$effective" = "$proj" ] || { echo "compose resolves project '$effective' for -p $proj: refusing" >&2; exit 2; }
containers=$(project_containers "$proj") || { echo "could not list the containers of $proj: refusing while its inventory is unknown" >&2; exit 2; }
owned=$(printf '%s\n' "$containers" | foreign_names)
[ -z "$owned" ] || { echo "project $proj holds containers of another name: $owned" >&2; exit 2; }
echo "compose project $proj verified (effective $effective), $(printf '%s\n' "$containers" | grep -c . || true) containers"

# 4. the stages
public=127.0.0.1:$((8545 + OFF))
rc=0
TN_PUBLIC_RPC=$public CHECKPOINT_LIVE_PRE_BACKFILL=${PRE_BACKFILL:-0} PYTHONPATH=$TN PYTHONDONTWRITEBYTECODE=1 timeout "${RUN_SECONDS:-14400}" python3 -B "$TN/rehearse.py" --generation "$GEN" \
  --evidence "$E/rehearsal" --ubft "$A/ubft" --checkpoint-evidence "$bin/checkpoint-evidence" \
  --checkpoint-archive "$bin/checkpoint-archive" --stages "$STAGES" || rc=$?
date -u
timeout 300 python3 - "$E/rehearsal/result.json" "$GEN/manifest.json" "$rc" "$NAME" "$gid" <<'PY'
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
