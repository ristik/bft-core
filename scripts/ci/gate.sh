#!/usr/bin/env bash
# The always-reporting result of the CI lane on a pull request (the `lane-gate` job). It passes when everything the plan SELECTED succeeded; a job that was not selected is
# skipped and does not count against the PR, but a selected job that failed, was cancelled or was skipped (because a build it needs failed) FAILS the gate. So a skipped lane
# never blocks a required check, and a failed or never-run selected lane never passes it.
#   scripts/ci/gate.sh                  reads PLAN_* and R_* from the environment (see the workflow) and prints one line per job
#   scripts/ci/gate.sh selftest
# PLAN_RESULT, PLAN_TARGETED, PLAN_SELFTESTS, PLAN_NEED_URETH, PLAN_NOTE and job results.
set -uo pipefail

gate() {
  local bad=0 want
  line() { printf '%-18s selected=%-5s result=%-9s %s\n' "$1" "$2" "$3" "$4"; }
  need() { # NAME SELECTED RESULT
    if [ "$2" = true ]; then
      if [ "$3" = success ]; then line "$1" "$2" "$3" ok; else line "$1" "$2" "$3" "FAIL: selected but not successful"; bad=1; fi
    else line "$1" "$2" "$3" "not selected"; fi
  }
  [ "${PLAN_RESULT:-}" = success ] || { echo "plan: ${PLAN_RESULT:-missing}  FAIL: the plan did not succeed, nothing can be said about the lanes"; return 1; }
  [ -z "${PLAN_NOTE:-}" ] || echo "note: $PLAN_NOTE"
  need build-ureth "${PLAN_NEED_URETH:-false}" "${R_BUILD_URETH:-skipped}"
  need ureth-targeted "${PLAN_TARGETED:-false}" "${R_URETH_TARGETED:-skipped}"
  need selftests "${PLAN_SELFTESTS:-false}" "${R_SELFTESTS:-skipped}"
  if [ "${PLAN_NEED_URETH:-false}" = false ] && [ "${PLAN_TARGETED:-false}" = false ] && [ "${PLAN_SELFTESTS:-false}" = false ]; then
    echo "no Ureth job is relevant to this change: the gate reports success without running any"
  fi
  want=$bad; return "$want"
}

selftest() {
  local n=0 fails=0
  t() { # NAME EXPECTED_RC then env assignments
    local name=$1 want=$2; shift 2; n=$((n + 1))
    env -i PATH="$PATH" "$@" "$0" >/dev/null 2>&1; local rc=$?
    if [ "$rc" = "$want" ]; then echo "  ok    $name"; else echo "  FAIL  $name (exit $rc, wanted $want)"; fails=$((fails + 1)); fi
  }
  t "nothing relevant passes with every job skipped" 0 PLAN_RESULT=success
  t "a draft note still passes" 0 PLAN_RESULT=success PLAN_NOTE=draft
  t "a failed build fails" 1 PLAN_RESULT=success PLAN_NEED_URETH=true R_BUILD_URETH=failure
  t "a cancelled test fails" 1 PLAN_RESULT=success PLAN_TARGETED=true R_URETH_TARGETED=cancelled
  t "a selected job that never ran fails" 1 PLAN_RESULT=success PLAN_TARGETED=true
  t "a failed plan fails" 1 PLAN_RESULT=failure
  t "a missing plan result fails" 1
  t "selftests only" 0 PLAN_RESULT=success PLAN_SELFTESTS=true R_SELFTESTS=success
  t "failed selftests fail" 1 PLAN_RESULT=success PLAN_SELFTESTS=true R_SELFTESTS=failure
  echo "gate self-test: $n cases, $fails failures"; [ "$fails" -eq 0 ]
}

case "${1:-}" in
  selftest) selftest ;;
  "") gate ;;
  *) echo "usage: $0 [selftest]" >&2; exit 2 ;;
esac
