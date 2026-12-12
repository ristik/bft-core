# One claim protocol for the scripts that own containers of a name (bft-core#1623, review rounds 2-4). A *claim* is one run's ownership of the objects
# in a directory that outlives it — a lane's Mongo log directory, a checkout's monitoring directory. Ownership is a run's, not a directory's: a directory
# can be shared (a per-slot scratch path, a temporary monitoring dir) and every run must be able to say whether what it finds there is its own.
#
#   CLAIM_ID=<id>   the run's claim, minted once by the launcher and passed to both halves (`up`/`start` and `down`/`stop`). Nothing is inferred from
#                   what is in the directory: a run without an id does not own what it finds. `claim_new_id` mints one.
#   RESUME=<id>     take over the claim with that id, deliberately (an interrupted run, a retried job).
#
# The claim is $dir/claim, published atomically (temp file + mv) under $dir/claim.lock (mkdir, atomic on every filesystem the lanes use):
#
#   id=<claim id>
#   run=<run identity: informative, for a human reading the file>
#   token=<owner token>   the docker label value, `<tool>-<id>`, so the token names the claim it belongs to
#
# Refusals are exit 2 and happen before any stop, kill or removal: a claim that is another run's, that the caller cannot name, that is incomplete, or
# that an earlier version of these scripts wrote (a bare `owner`/`run-id` file, with no claim to validate). Claim removal after a successful teardown
# (claim_retire) is what lets the next run start clean.

# claim_new_id: a fresh claim id for this launcher session. The CI run and attempt stay in it for a human reading logs; the random suffix is what makes
# two invocations distinct, including two local ones, which have no run id at all.
claim_new_id() {
  printf '%s-%s' "${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}" "$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
}

claim_lock() {   # claim_lock DIR: serialize claim creation (mkdir is atomic; a stale directory is removed by the holder's trap or by `forget`)
  local i=0
  while ! mkdir "$1/claim.lock" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le "${CLAIM_LOCK_TRIES:-50}" ] || return 1
    sleep 0.1
  done
}

claim_unlock() { rmdir "$1/claim.lock" 2>/dev/null || true; }

claim_field() { [ -s "$1/claim" ] && sed -n "s/^$2=//p" "$1/claim"; }

# claim_state DIR TOOL: none (nothing claimed) | ok (this run's claim) | other (another claim, intact) | broken (incomplete, inconsistent, or a legacy
# claim an earlier version wrote). Decided against $CLAIM_ID, never by guessing.
claim_state() {
  local dir=$1 tool=$2 id token
  if [ -e "$dir/claim" ]; then
    id=$(claim_field "$dir" id)
    token=$(claim_field "$dir" token)
    if [ -z "$id" ] || [ -z "$token" ] || [ "$token" != "$tool-$id" ]; then echo broken; return 0; fi
    if [ -n "${CLAIM_ID:-}" ] && [ "$id" = "$CLAIM_ID" ]; then echo ok; else echo other; fi
    return 0
  fi
  if [ -e "$dir/owner" ] || [ -e "$dir/run-id" ]; then echo broken; return 0; fi
  echo none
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

claim_retire() { rm -f "$1/claim" "$1/owner" "$1/run-id"; }   # after a successful teardown: the next run starts clean

claim_refuse() {   # claim_refuse DIR TOOL: the message for a claim this invocation may not act on; the recovery commands are the documented ones
  local dir=$1 tool=$2 state id
  state=$(claim_state "$dir" "$tool")
  id=$(claim_field "$dir" id)
  case "$state" in
    other)
      echo "claim: $dir holds claim '$id' ($(claim_field "$dir" run)), not this run's (CLAIM_ID=${CLAIM_ID:-<unset>}): refusing to take it over." >&2
      echo "claim: pass RESUME=$id to take that claim over deliberately, or use a directory of this run's own. See docs/lane-slots.md ('an interrupted run')." >&2 ;;
    broken)
      echo "claim: $dir holds an incomplete or legacy claim (no claim file to validate: $(ls "$dir"/owner "$dir"/run-id 2>/dev/null | tr '\n' ' '))" >&2
      echo "claim: refusing to adopt it. If nothing of the name is running, '${tool}.sh forget $dir' removes it; if something is, remove it through" >&2
      echo "claim: deploy/testnet/docker_guard.py with the owner named in that file first. See docs/lane-slots.md ('a claim that cannot be validated')." >&2 ;;
    *)
      echo "claim: $dir holds no claim for this run (CLAIM_ID=${CLAIM_ID:-<unset>}): pass the id the launcher minted, e.g. CLAIM_ID=$(claim_new_id) for a new" >&2
      echo "claim: run, or the id in $dir/claim for an interrupted one. See docs/lane-slots.md ('an interrupted run')." >&2 ;;
  esac
}

# claim_open DIR TOOL up|act: the token of the claim this invocation acts as, printed on stdout.
#   up   claims the directory for this run (minting CLAIM_ID when the launcher did not pass one), refuses another run's claim unless RESUME names it;
#   act  reads the claim this run's CLAIM_ID names, refusing when it is missing, another run's, incomplete, or legacy.
claim_open() {
  local dir=$1 tool=$2 how=$3 state id
  case "$how" in
    up)
      claim_lock "$dir" || { echo "claim: $dir/claim.lock is held by another invocation: it is claiming the directory" >&2; exit 2; }
      if [ -z "${CLAIM_ID:-}" ]; then CLAIM_ID=$(claim_new_id); fi   # the launcher passed none: this run mints its own, once
      state=$(claim_state "$dir" "$tool")
      if [ "$state" = other ]; then
        id=$(claim_field "$dir" id)
        if [ "${RESUME:-}" != "$id" ]; then claim_unlock "$dir"; claim_refuse "$dir" "$tool"; exit 2; fi
        echo "claim: resuming claim '$id' in $dir (RESUME=$id)" >&2
      elif [ "$state" = broken ]; then
        claim_unlock "$dir"; claim_refuse "$dir" "$tool"; exit 2
      elif [ "$state" = none ]; then
        claim_write "$dir" "$tool" "$CLAIM_ID"
      fi
      claim_unlock "$dir"
      claim_field "$dir" token ;;
    act)
      if [ -z "${CLAIM_ID:-}" ]; then claim_refuse "$dir" "$tool"; exit 2; fi
      state=$(claim_state "$dir" "$tool")
      case "$state" in
        ok) claim_field "$dir" token ;;
        none) return 1 ;;
        *) claim_refuse "$dir" "$tool"; exit 2 ;;
      esac ;;
    *) echo "claim_open: up or act, not '$how'" >&2; exit 2 ;;
  esac
}
