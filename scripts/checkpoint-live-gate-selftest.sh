#!/usr/bin/env bash
# scripts/checkpoint-live-gate.sh selftest (bft-core#1589 review): the refusals that must happen before the run touches anything — the slot,
# the inherited Compose environment, the project name, and resources already carrying the run's name. Manual, on a host with docker; the
# stages themselves are covered by deploy/testnet/test_checkpoint_live_gate.py.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
fails=0
pass() { echo "  selftest PASS: $1"; }
fail() { echo "  selftest FAIL: $1" >&2; fails=$((fails + 1)); }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export TREE=/nonexistent/src SRC=/nonexistent/src URETH=/nonexistent/ureth AGG=/nonexistent/agg CONTRACTS=/nonexistent/contracts
export EVIDENCE=$tmp/evidence OWNER=selftest
fakebin=$tmp/bin; mkdir -p "$fakebin"
# a fake docker that lists one container of the run's name: the run must refuse it, not reattach or remove it
cat > "$fakebin/docker" <<'SH'
#!/usr/bin/env bash
case "$1" in
  ps) echo "tn-cp-live-runname-root1-1" ;;
  volume) : ;;
  network) : ;;
  *) : ;;
esac
SH
chmod +x "$fakebin/docker"

refuses() {   # refuses <name> <expected stderr fragment> <env assignments...>
  local name=$1 want=$2; shift 2
  local out rc
  out=$(env "$@" bash "$here/checkpoint-live-gate.sh" 2>&1); rc=$?
  if [ "$rc" = 0 ]; then fail "$name: exited 0"; return; fi
  case "$out" in
    *"$want"*) pass "$name" ;;
    *) fail "$name: exited $rc with '$out', wanted '$want'" ;;
  esac
}

refuses "slot 0 is refused before any arithmetic" "not 1, 2 or 3" SLOT=0
refuses "slot 4 is refused" "not 1, 2 or 3" SLOT=4
refuses "a non-numeric slot is refused" "not 1, 2 or 3" SLOT=x
refuses "an inherited COMPOSE_PROJECT_NAME is refused" "refusing an inherited COMPOSE_PROJECT_NAME" SLOT=3 COMPOSE_PROJECT_NAME=tn-public-regen10
refuses "an inherited COMPOSE_FILE is refused" "refusing an inherited COMPOSE_FILE" SLOT=3 COMPOSE_FILE=/tmp/compose.yaml
refuses "an inherited COMPOSE_PROFILES is refused" "refusing an inherited COMPOSE_PROFILES" SLOT=3 COMPOSE_PROFILES=all
refuses "a public project name is refused" "public project name" SLOT=3 NAME=tn-public-regen10
# a path passes a prefix test while generate.py resolves it and uses only its basename for -p: a nested output could start the public project
refuses "a nested name carrying a public basename is refused" "not a single generation name" SLOT=3 NAME=tn-cp-live-runname/tn-public-regen10
refuses "a nested name beneath a private directory is refused" "not a single generation name" SLOT=3 NAME=tn-cp-live-runname/nested
refuses "an absolute generation path is refused" "not a single generation name" SLOT=3 NAME=/srv/testnet/tn-cp-live-x/tn-cp-live-y
refuses "a hidden generation name is refused" "not a single generation name" SLOT=3 NAME=.tn-cp-live-x
refuses "a foreign project name is refused" "is not tn-cp-live" SLOT=3 NAME=tn-sig1
refuses "resources of the run's own name are refused" "already carry this run's name" SLOT=3 NAME=tn-cp-live-runname PATH="$fakebin:$PATH"

echo "checkpoint-live-gate selftest: $([ "$fails" = 0 ] && echo 'all passed' || echo "$fails FAILED")"
[ "$fails" = 0 ]
