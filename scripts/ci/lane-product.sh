#!/usr/bin/env bash
# Check the pinned Ureth native precompiles against the checkout's execution revision.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
PINS=${PINS:-$here/lane-pins.json}
say() { printf '%s\n' "$*"; }

# the native set of a product's source on stdin, as sorted "name address" lines. Two forms: the unicityNativePrecompiles map of a pre-#1199
# engineapi/profile.go (the frozen product), and the revision table of evm/registry/projection/execrev.go (ExecutionRevisionNatives: {"name", [20]byte{18: 0x01, 19: 0x00}},
# from #1199 on, where engineapi derives its check from that one table)
profile_set() {
  awk '/^var unicityNativePrecompiles = map\[string\]string\{/ {on=1; next} on && /^\}/ {exit} on && match($0, /"[^"]+":[ \t]*"0x[0-9a-fA-F]+"/) {
         s = substr($0, RSTART, RLENGTH); gsub(/[" \t]/, "", s); split(s, kv, ":"); print kv[1], tolower(kv[2]) }
       /^\t\t\{"[^"]+", \[20\]byte\{18: 0x[0-9a-fA-F][0-9a-fA-F], 19: 0x[0-9a-fA-F][0-9a-fA-F]\}\}/ {
         l = $0; match(l, /"[^"]+"/); n = substr(l, RSTART + 1, RLENGTH - 2); match(l, /18: 0x[0-9a-fA-F]+/); a = substr(l, RSTART + 6, 2); match(l, /19: 0x[0-9a-fA-F]+/); b = substr(l, RSTART + 6, 2)
         printf "%s 0x%036d%s%s\n", n, 0, tolower(a), tolower(b) }' | LC_ALL=C sort
}
declared_set() { jq -r '.components.ureth.nativePrecompiles // {} | to_entries[] | "\(.key) \(.value | ascii_downcase)"' "$1" | LC_ALL=C sort; }

# agree LABEL PROFILE_TEXT_FILE MANIFEST
agree() {
  local label=$1 prof=$2 man=$3 want got ureth
  ureth=$(jq -r '.components.ureth.commit' "$man")
  want=$(declared_set "$man"); got=$(profile_set <"$prof")
  [ -n "$want" ] || { say "FAIL  $label: the manifest declares no nativePrecompiles for ureth $ureth"; return 1; }
  [ -n "$got" ] || { say "FAIL  $label: no native precompiles in the execution revision table"; return 1; }
  if [ "$want" = "$got" ]; then say "ok    $label: the product's native precompiles are ureth ${ureth:0:8}'s ($(tr '\n' ' ' <<<"$want" | sed 's/ $//'))"; return 0; fi
  say "FAIL  $label: the product and ureth ${ureth:0:8} disagree on the native precompiles"
  diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") | sed -n 's/^< /        only ureth declares: /p; s/^> /        only the product requires: /p'
  return 1
}

agree checkout "$repo/evm/registry/projection/execrev.go" "$PINS"
