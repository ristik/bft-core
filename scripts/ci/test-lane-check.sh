#!/usr/bin/env bash
# Real wait statuses through the lane launchers, without a chain or Docker.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
source "$repo/helper.sh"
source "$repo/scripts/lib/m2-handoff-lib.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
new() { export LANE_LIFECYCLE_DIR="$tmp/$1"; mkdir "$LANE_LIFECYCLE_DIR"; }
check() { wait; bash "$repo/scripts/ci/lane-check.sh"; }
fails() { if check 2>failure; then echo "missed $1" >&2; exit 1; fi; grep -F "$1" failure; }
start() { lane_start pid log w bash -c "$1"; }
stop() { stop_pidfile pid 'sleep|bash' TERM; }
ready() {
  for _ in {1..100}; do grep -q ready log && return 0; sleep .05; done
  echo 'fixture did not start' >&2; return 1
}

new unexpected
start 'echo died; exit 7'
fails 'exited by itself, exit code 7'
grep -q died "$LANE_LIFECYCLE_DIR"/tail.*

new unexpected_zero
start 'exit 0'
fails 'exited by itself, exit code 0'

new restart
start 'trap "sleep 1; exit 0" TERM; echo ready; while :; do sleep .1; done'
ready
stop
start 'exec sleep 20'
stop
check

new draining
start 'trap "exit 9" TERM; echo ready; while :; do sleep .1; done'
ready
stop
fails 'crashed during planned stop, exit code 9'

new replacement
start 'exec sleep 20'
stop
start 'exit 8'
fails 'exited by itself, exit code 8'

new retry
# A failed first attempt and a healthy retry through the real m2 loop.
mkdir build
printf '%s\n' '#!/bin/bash' 'if [ ! -e attempted ]; then touch attempted; exit 1; fi' 'exec -a "ubft root-node run" sleep 30' >build/ubft
chmod +x build/ubft
lane_port_preflight() { :; }
lsof() { cat test-nodes/root1/pid; }
fullShardConf=fixture
m2_start_root 1 1 ''
grep -q ' retry$' "$LANE_LIFECYCLE_DIR/stops"
stop_pidfile test-nodes/root1/pid 'ubft root-node run'
check

new dump
lane_start pid log w python3 -c 'import signal, sys, time
signal.signal(signal.SIGQUIT, lambda *_: sys.exit(2))
print("ready", flush=True)
time.sleep(20)'
ready
lane_signal_pid "$(cat pid)" QUIT
check

new unplanned
start 'exit 2'
fails 'exited by itself, exit code 2'
echo 'lane exit fixtures passed'
