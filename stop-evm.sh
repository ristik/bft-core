#!/bin/bash
# exit on error
set -e

source helper.sh

usage() { echo "Usage: $0 [-h usage] [-a stop everything this checkout started: root nodes + EVM validators]"; exit 0; }

[ $# -eq 0 ] && usage

while getopts "ha" o; do
  case "${o}" in
  a)
    # This checkout's nodes only — by recorded pid or working directory, never by name alone (see
    # "ownership" in helper.sh). Scripts that tear down a devnet call this from inside their own
    # cleanup, so a machine-wide sweep here stopped other checkouts' root chains on a shared host.
    echo "stopping EVM shard validators..."
    status=0
    stop_evm_validators || status=1
    for p in $(owned_pids 'ubft shard-node run'); do lane_signal_pid "$p" TERM || true; done
    echo "stopping root nodes..."
    stop_root_nodes || status=1
    exit "$status"
    ;;
  h | *) usage ;;
  esac
done
