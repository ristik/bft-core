#!/usr/bin/env bash
# The revision-4 profile gate (#1566, docs/design/utb-checkpoint.md section 4): a binary of the intermediate revision 4, which gave
# "D3-checkpoint-consent-v1" to standing consent without checkpoint commitments, must refuse the amended tuple at startup rather than run a
# regenerated chain under other rules; the amended binary must refuse that tuple and the pre-amendment "D3" tuple and start on its own.
#
#   rev4-profile-gate.sh OLD_UBFT NEW_UBFT [WORKDIR]
#
# OLD_UBFT is a build of the intermediate state (e28bf3eaf, the last merge before #1551), NEW_UBFT a build of this tree. One fresh one-root
# genesis trust base (throw-away keys) is generated with the new binary; each binary writes its own revision-4 manifest for it, and each pin is
# offered to `root-node run` of both binaries on loopback. A refusal is an exit within the window with the "no tuple this binary knows" error. A
# start is a node that got past the pin and runs consensus: its log has the consensus manager's start line and at least READY_VOTES signed votes
# (the one-root committee signs every round) while the process is still alive. A node that does neither within the window fails the case. The
# script stops each node it started by its own PID (TERM, then KILL after 5 s), also on exit or interruption. Exit 0 only if every case is as
# expected. Nothing listens beyond 127.0.0.1 and nothing outside WORKDIR is written.
set -euo pipefail

old=${1:?usage: rev4-profile-gate.sh OLD_UBFT NEW_UBFT [WORKDIR]}
new=${2:?usage: rev4-profile-gate.sh OLD_UBFT NEW_UBFT [WORKDIR]}
work=${3:-$(mktemp -d "${TMPDIR:-/tmp}/rev4-profile-gate.XXXXXX")}
window=${REV4_GATE_WINDOW:-30}
ready_votes=${REV4_GATE_READY_VOTES:-3}
mkdir -p "$work"
old=$(cd "$(dirname "$old")" && pwd)/$(basename "$old")
new=$(cd "$(dirname "$new")" && pwd)/$(basename "$new")
log() { echo "rev4-profile-gate: $*"; }

for b in "$old" "$new"; do
  [ -x "$b" ] || { log "not an executable: $b"; exit 2; }
  go version -m "$b" 2>/dev/null | grep -E 'vcs\.(revision|modified)' | sed "s|^|  $(basename "$b"): |" || true
done

"$new" root-node init --home "$work/root" -g >"$work/setup.log" 2>&1
"$new" trust-base generate --home "$work" --epoch 1 --epoch-start 1 --network-id 3 --node-info "$work/root/node-info.json" >>"$work/setup.log" 2>&1
"$new" trust-base sign --home "$work/root" --trust-base "$work/trust-base.json" >>"$work/setup.log" 2>&1
"$new" trust-base utb-manifest --trust-base "$work/trust-base.json" --out-dir "$work/new" --successor-derivation >>"$work/setup.log" 2>&1
"$old" trust-base utb-manifest --trust-base "$work/trust-base.json" --out-dir "$work/old" --successor-derivation >>"$work/setup.log" 2>&1

field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["derived"].get(sys.argv[2], ""))' "$1" "$2"; }
amended=$(field "$work/new/utb-manifest.json" protocolConfigId)
legacy=$(field "$work/new/utb-manifest.json" legacyProtocolConfigId)
intermediate=$(field "$work/old/utb-manifest.json" protocolConfigId)
gid=$(field "$work/new/utb-manifest.json" utbGenesisEntryId)
log "amended pin $amended ($(field "$work/new/utb-manifest.json" quorumProfile))"
log "intermediate pin $intermediate ($(field "$work/old/utb-manifest.json" quorumProfile))"
log "pre-amendment pin $legacy (D3)"
[ "$gid" = "$(field "$work/old/utb-manifest.json" utbGenesisEntryId)" ] || { log "the two binaries derive different genesis entries"; exit 1; }
cmp -s "$work/new/utb-genesis.cbor" "$work/old/utb-genesis.cbor" || { log "the two binaries write different genesis entry files"; exit 1; }
[ "$amended" != "$intermediate" ] || { log "the amended tuple has the intermediate tuple's identity"; exit 1; }

failures=0
child=
# stop CHILD: TERM, then KILL after 5 s; only the PID this script started
stop_child() {
  [ -n "$child" ] || return 0
  if kill -0 "$child" 2>/dev/null; then
    kill -TERM "$child" 2>/dev/null || true
    for _ in 1 2 3 4 5; do kill -0 "$child" 2>/dev/null || break; sleep 1; done
    kill -0 "$child" 2>/dev/null && kill -KILL "$child" 2>/dev/null || true
  fi
  wait "$child" 2>/dev/null || true
  child=
}
trap stop_child EXIT
trap 'stop_child; exit 130' INT TERM
ready() { grep -q 'CM starting' "$1" && [ "$(grep -c 'signed vote' "$1")" -ge "$ready_votes" ]; }
# run NAME BINARY PIN EXPECT(start|refuse)
run() {
  local name=$1 bin=$2 pin=$3 expect=$4 home="$work/run-$1" out="$work/run-$1.log" rc got=
  rm -rf "$home" && cp -R "$work/root" "$home"
  "$bin" root-node run --home "$home" --address /ip4/127.0.0.1/tcp/0 --profile-3 --q3-lane \
    --trust-base "$work/trust-base.json" --utb-genesis "$work/new/utb-genesis.cbor" --utb-genesis-id "$gid" \
    --utb-protocol-config-id "$pin" --utb-entries-db "$home/utb.db" </dev/null >"$out" 2>&1 &
  child=$!
  for _ in $(seq "$window"); do
    kill -0 "$child" 2>/dev/null || break
    if ready "$out"; then got=start; break; fi
    sleep 1
  done
  if [ "$got" = start ]; then
    stop_child
  elif kill -0 "$child" 2>/dev/null; then
    stop_child; got="no readiness within ${window}s"
  else
    rc=0; wait "$child" || rc=$?; child=
    if [ "$rc" -ne 0 ] && grep -q 'is of no tuple this binary knows' "$out"; then got=refuse; else got="exit $rc"; fi
  fi
  if [ "$got" = "$expect" ]; then log "PASS $name: $got"; else log "FAIL $name: expected $expect, got $got (log $out)"; failures=$((failures + 1)); fi
}

run old-binary-amended-pin       "$old" "$amended"      refuse
run old-binary-intermediate-pin  "$old" "$intermediate" start
run new-binary-amended-pin       "$new" "$amended"      start
run new-binary-intermediate-pin  "$new" "$intermediate" refuse
run new-binary-pre-amendment-pin "$new" "$legacy"       refuse

[ "$failures" -eq 0 ] || { log "$failures case(s) failed; work directory $work"; exit 1; }
log "all cases as expected; work directory $work"
