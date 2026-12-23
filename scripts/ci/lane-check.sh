#!/usr/bin/env bash
# The devnet has torn down. Wrappers orphaned by start-evm.sh and parallel
# root launches can still be writing their results after the shell's wait.
set -eu
cd "${LANE_LIFECYCLE_DIR:?}"
[ -s starts ] || { echo "lane: no native processes registered" >&2; exit 1; }
touch stops exits
deadline=$((SECONDS+60))
while [ "$(wc -l <exits)" -lt "$(wc -l <starts)" ] && [ "$SECONDS" -lt "$deadline" ]; do sleep .1; done
awk '
  FILENAME=="stops" {
    asked[$1]=1
    if ($2=="retry") retry[$1]=1
    else {
      allowed[$1,128+$2]=1
      if ($2==3) allowed[$1,2]=1 # Go exits 2 after dumping stacks on SIGQUIT
    }
    next
  }
  FILENAME=="exits" { code[$1]=$2; next }
  {
    pid=$1
    if (!(pid in code)) { print $2 ": pid " pid " has no exit record"; bad=1; next }
    if (retry[pid]) { print $2 ": pid " pid " accepted startup retry, exit code " code[pid]; next }
    if (asked[pid] && (code[pid]==0 || allowed[pid,code[pid]])) next
    print $2 ": pid " pid (asked[pid] ? " crashed during planned stop" : " exited by itself") ", exit code " code[pid] " (see tail." pid ")"
    bad=1
  }
  END { exit bad }
' stops exits starts >&2
