# One claim protocol for the scripts that own containers of a name (bft-core#1623, review rounds 2-5). A *claim* is one run's ownership of the objects
# in a directory that outlives it — a lane's Mongo log directory, a checkout's monitoring directory. Ownership is a run's, not a directory's: a directory
# can be shared (a per-slot scratch path, a temporary monitoring dir) and every run must be able to say whether what it finds there is its own.
#
#   CLAIM_ID=<id>   the run's claim, minted once by the launcher (`claim_new_id`, or `lane-slot.sh claim-id`) and passed to both halves (`up`/`start`
#                   and `down`/`stop`). Nothing is inferred from what is in the directory: a run without an id does not own what it finds.
#   RESUME=<id>     use the claim with that id, deliberately: it is required to start on a directory that already holds a claim (even this run's own,
#                   so that a directory is never silently reused across attempts), and it is how a new id acts on a claim it did not mint.
#
# The claim is $dir/claim, published atomically (temp file + rename):
#
#   id=<claim id>
#   run=<run identity: informative, for a human reading the file>
#   token=<owner token>   the docker label value, `<tool>-<id>`, so the token names the claim it belongs to
#
# The caller holds an exclusive flock(1) on $dir/claim.lock from the validation through every object operation and the retirement: a delayed teardown
# cannot use the token a *newer* run wrote in the same directory (round 5, P1), and a start cannot see half a teardown. The lock lives in the kernel, so
# a killed run cannot leave a stale one (round 5, P2 4); the lock *file* is kept for the directory's lifetime, because a fresh file would be a fresh lock.
#
# Refusals are exit 2 and happen before any stop, kill or removal: a claim that is another run's, that the caller cannot name, that is incomplete, or
# that an earlier version of these scripts wrote (a bare `owner`/`run-id` file, with no claim to validate). Claim retirement after a successful teardown
# (claim_retire) is what lets the next run start clean.

# claim_new_id: a fresh claim id for this launcher session. The CI run and attempt stay in it for a human reading logs; the random suffix is what makes
# two invocations distinct, including two local ones, which have no run id at all.
claim_new_id() {
  printf '%s-%s' "${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}" "$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
}

claim_need_flock() {
  command -v flock >/dev/null 2>&1 || {
    echo "claim: flock(1) (util-linux) is required: it is what makes a directory's claim safe to share between a teardown and a restart" >&2
    exit 2
  }
}

# claim_hold DIR: an exclusive lock on DIR/claim.lock, held by this process until claim_close (an EXIT trap, so an error path releases it too).
claim_hold() {
  local dir=$1
  claim_need_flock
  [ -z "${CLAIM_FD:-}" ] || return 0
  exec {CLAIM_FD}>"$dir/claim.lock" || { echo "claim: cannot open $dir/claim.lock" >&2; exit 2; }
  flock -x -w "${CLAIM_LOCK_WAIT_SECONDS:-30}" "$CLAIM_FD" || {
    echo "claim: $dir is being claimed or torn down by another invocation (waited ${CLAIM_LOCK_WAIT_SECONDS:-30} s): try again" >&2
    claim_close
    exit 2
  }
  trap 'claim_close' EXIT
}

claim_close() { [ -z "${CLAIM_FD:-}" ] || { exec {CLAIM_FD}>&-; CLAIM_FD=; }; }

# claim_spawn CMD...: start CMD as a background child that does not inherit the claim lock (used as `claim_spawn CMD ... >log 2>&1 &`). The lock is the
# launcher's: a long-lived child holding it would block its own teardown (round 6, P2 — monitoring's exporters held the claim against their own stop).
claim_spawn() {
  [ -z "${CLAIM_FD:-}" ] || exec {CLAIM_FD}>&-
  exec nohup "$@"   # survives the launcher's exit, as the exporters it starts always have
}

# claim_snapshot DIR TOOL: "state<TAB>id<TAB>token" from one read of the claim file (never two: the token the caller acts with is the token that was
# validated). state: none | ok (the id is CLAIM_ID's) | other (an intact claim of some id) | broken (incomplete, inconsistent, or legacy).
claim_snapshot() {
  local dir=$1 tool=$2 text= id= run= token= state=none
  if [ -e "$dir/claim" ]; then
    text=$(cat "$dir/claim")
    id=$(printf '%s\n' "$text" | sed -n 's/^id=//p')
    run=$(printf '%s\n' "$text" | sed -n 's/^run=//p')
    token=$(printf '%s\n' "$text" | sed -n 's/^token=//p')
    if [ -z "$id" ] || [ -z "$run" ] || [ -z "$token" ] || [ "$token" != "$tool-$id" ]; then
      state=broken
    elif [ -n "${CLAIM_ID:-}" ] && [ "$id" = "$CLAIM_ID" ]; then
      state=ok
    else
      state=other
    fi
  elif [ -e "$dir/owner" ] || [ -e "$dir/run-id" ]; then
    state=broken
  fi
  printf '%s\t%s\t%s\n' "$state" "$id" "$token"
}

claim_write() {   # claim_write DIR TOOL ID: one complete claim, published in one rename
  local tmp="$1/claim.tmp.$$"
  {
    printf 'id=%s\n' "$3"
    printf 'run=%s-%s\n' "${GITHUB_RUN_ID:-local}" "${GITHUB_RUN_ATTEMPT:-0}"
    printf 'token=%s-%s\n' "$2" "$3"
  } >"$tmp"
  mv "$tmp" "$1/claim"
}

claim_retire() { rm -f "$1/claim" "$1/owner" "$1/run-id"; }   # caller holds the lock; the lock file itself stays (a new one would be a new lock)

claim_refuse() {   # claim_refuse DIR TOOL STATE ID: why this invocation may not act, and how to proceed (the recovery is documented)
  local dir=$1 tool=$2 state=$3 id=$4
  case "$state" in
    other | ok)
      echo "claim: $dir holds claim '$id', and neither CLAIM_ID=$id nor RESUME=$id was given (CLAIM_ID=${CLAIM_ID:-<unset>}): refusing to act on a" >&2
      echo "claim: directory another claim (or an earlier attempt of this one) made" >&2
      echo "claim: left. Pass RESUME=$id to take that claim over deliberately, or use a directory of this run's own. See docs/lane-slots.md ('an interrupted run')." >&2 ;;
    broken)
      echo "claim: $dir holds an incomplete or legacy claim (no claim file to validate: $(ls "$dir"/owner "$dir"/run-id 2>/dev/null | tr '\n' ' '))" >&2
      echo "claim: refusing to adopt it. If nothing of the name is running, '$(basename -- "${0:-$tool}") forget $dir' removes it; if something is, remove it through" >&2
      echo "claim: deploy/testnet/docker_guard.py with the owner named in that file first. See docs/lane-slots.md ('a claim that cannot be validated')." >&2 ;;
    *)
      echo "claim: $dir holds no claim for this run (CLAIM_ID=${CLAIM_ID:-<unset>}): pass the id the launcher minted, e.g. CLAIM_ID=$(claim_new_id) for a new" >&2
      echo "claim: run, or the id in $dir/claim for an interrupted one. See docs/lane-slots.md ('an interrupted run')." >&2 ;;
  esac
}

# claim_open DIR TOOL up|act: validate the directory's claim for this invocation and hold the lock until claim_close. Sets, in the caller's shell:
#   CLAIM_TOKEN          the owner label value of the claim this invocation acts as (the snapshot that was validated)
#   CLAIM_EFFECTIVE_ID   the claim's id (the resumed one when RESUME names a claim this run did not mint)
# Returns 1 (and sets nothing) when `act` finds no claim at all; exits 2 on a claim it may not act on.
claim_open() {
  local dir=$1 tool=$2 how=$3 snap state id token
  claim_hold "$dir"
  snap=$(claim_snapshot "$dir" "$tool")
  state=${snap%%"$(printf '\t')"*}; snap=${snap#*"$(printf '\t')"}
  id=${snap%%"$(printf '\t')"*}; token=${snap#*"$(printf '\t')"}
  case "$how" in
    up)
      if [ "$state" = none ]; then
        [ -n "${CLAIM_ID:-}" ] || CLAIM_ID=$(claim_new_id)
        claim_write "$dir" "$tool" "$CLAIM_ID"
        CLAIM_EFFECTIVE_ID=$CLAIM_ID
        CLAIM_TOKEN="$tool-$CLAIM_EFFECTIVE_ID"
      else
        # any existing claim — this run's or another's — is reused only when the caller names it, so a directory is never silently reused
        if [ -z "$id" ] || [ "$state" = broken ] || [ "${RESUME:-}" != "$id" ]; then
          claim_refuse "$dir" "$tool" "$state" "$id"; exit 2
        fi
        echo "claim: resuming claim '$id' in $dir (RESUME=$id)" >&2
        CLAIM_EFFECTIVE_ID=$id
        CLAIM_TOKEN=$token
      fi ;;
    act)
      case "$state" in
        none) claim_refuse "$dir" "$tool" "$state" ""; return 1 ;;
        broken) claim_refuse "$dir" "$tool" "$state" "$id"; exit 2 ;;
      esac
      # the claim must be named, by this run's id or deliberately by RESUME, before anything is stopped or removed
      if [ "${CLAIM_ID:-}" = "$id" ] || [ "${RESUME:-}" = "$id" ]; then
        CLAIM_EFFECTIVE_ID=$id
        CLAIM_TOKEN=$token
      else
        claim_refuse "$dir" "$tool" "$state" "$id"; exit 2
      fi ;;
    *) echo "claim_open: up or act, not '$how'" >&2; exit 2 ;;
  esac
}
