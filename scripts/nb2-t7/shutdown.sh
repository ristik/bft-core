# Positive targets are direct children. Negative targets are process groups
# created by the caller with Bash job control.
nb2_live_targets() {
  local parent=$1 processes; shift
  processes=$(ps -e -o pid=,ppid=,pgid=,stat=) || return 1
  awk -v parent="$parent" -v targets="$*" '
    BEGIN { n = split(targets, ids, " "); for (i = 1; i <= n; i++) wanted[ids[i]] = 1 }
    $4 !~ /^[ZX]/ {
      if ($2 == parent && $1 in wanted) live[$1] = 1
      if (-$3 in wanted) live[-$3] = 1
    }
    END { for (id in live) print id }
  ' <<<"$processes"
}

nb2_stop_targets() {
  local grace=${NB2_STOP_GRACE_SECONDS:-$1} parent=${BASHPID:-$$} live end target
  shift
  [ "$#" -gt 0 ] || return 0
  [[ "$grace" =~ ^[1-9][0-9]?$ ]] || { echo 'invalid NB2_STOP_GRACE_SECONDS (expected 1–99)' >&2; return 1; }
  live=$(nb2_live_targets "$parent" "$@") || return 1
  if [ -n "$live" ]; then
    kill -TERM -- $live 2>/dev/null || true
    end=$((SECONDS + grace))
    while [ -n "$live" ] && [ "$SECONDS" -lt "$end" ]; do
      sleep .1
      live=$(nb2_live_targets "$parent" "$@") || return 1
    done
    if [ -n "$live" ]; then
      echo "NB2 shutdown deadline reached; killing owned targets: $(echo "$live" | xargs)" >&2
      kill -KILL -- $live 2>/dev/null || true
      end=$((SECONDS + 5))
      while [ -n "$live" ] && [ "$SECONDS" -lt "$end" ]; do
        sleep .1
        live=$(nb2_live_targets "$parent" "$@") || return 1
      done
    fi
  fi
  [ -z "$live" ] || { echo "NB2 could not confirm exit of targets: $live" >&2; return 1; }
  for target in "$@"; do wait "${target#-}" 2>/dev/null || true; done
}
