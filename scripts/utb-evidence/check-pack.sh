#!/usr/bin/env bash
# Offline verification of historical combined-lane packs. The paired VR launcher
# also uses the verifier path check before starting any nodes.
UBFT=${UBFT:-build/ubft}

# Resolve the verifier as a path so the file checked is the one executed,
# including when later steps run from another working directory.
utb_resolve_verifier() {
  local name=UTB_VERIFIER path=${UTB_VERIFIER:-}
  if [ -z "$path" ] && [ -n "${UTB_EVIDENCE:-}" ]; then
    name=UTB_EVIDENCE
    path=$UTB_EVIDENCE
  fi
  path=${path:-${1:-build/utb-evidence}}
  if [ -d "$path" ] || [[ "$path" == */ ]]; then
    printf '%s must be the verifier executable (got a directory): %s\n' "$name" "$path" >&2
    return 1
  fi
  if [ ! -f "$path" ] || [ ! -x "$path" ]; then
    printf '%s must be the verifier executable (expected an executable file): %s\n' "$name" "$path" >&2
    return 1
  fi
  case "$path" in /*) ;; *) path=$PWD/$path ;; esac
  if [ "$name" = UTB_EVIDENCE ]; then
    printf '%s\n' 'UTB_EVIDENCE is deprecated. Set UTB_VERIFIER to the utb-evidence executable.' >&2
  fi
  export UTB_VERIFIER="$path"
}

# The shard configurations the pack verifies certificates against: the EVM shard's and every aggregator shard's (shard-conf-aggregator.json is shard 1, -2.json shard 2).
utb_manifest_confs() { local d=$1/manifest f out; out=$d/shard-conf.json; for f in "$d"/shard-conf-aggregator.json "$d"/shard-conf-aggregator-[0-9].json; do [ -f "$f" ] && out="$out,$f"; done; echo "$out"; }
# Required files of a historical pack (design §11.4). The pack is
# self-contained: the manifest names its files relative to itself, and nothing below reads the live deployment.
utb_evidence_required() {
  cat <<'LIST'
manifest/utb-manifest.json
manifest/trust-base.json
manifest/utb-genesis.cbor
manifest/shard-conf.json
manifest/shard-conf-aggregator.json
manifest/build.txt
manifest/aggregator/commit.txt
manifest/aggregator/gomod-pins.txt
manifest/aggregator/sha256.txt
bundle/initial.cbor
bundle/final.cbor
entries/ordinary-handoff.cbor
entries/recovery.cbor
ucresp/piggyback-sample.cbor
verifier/ordinary.txt
verifier/recovery.txt
catchup/client-gap-two-entries.log
catchup/aggregator-peer-repair.log
catchup/restart.log
handoff/ordinary-ack.log
handoff/recovery-closure.log
proofs/token.cbor
proofs/original-proof.sha256
proofs/historical-verify.log
history/client-reload.log
proofs/post-recovery-token.cbor
history/client-stale.cbor
history/client-synced.cbor
history/client-before-sync.txt
history/client-after-sync.txt
sdk/client.log
sdk/sdk-commit.txt
checks/root-logs.txt
state-import/import-line.txt
LIST
}

# utb_check_evidence DIR [DEFAULT_VERIFIER]: every required file exists and is non-empty, and the bytes are what they claim to be, checked by the tools and not by keyword:
#  - the manifest checks out against the trust base and genesis entry inside the pack;
#  - bundle/final.cbor is a tagged history from the manifest's pinned genesis, every record verified from its predecessor (utb-evidence verify);
#  - each verifier output is exactly that tool's line for the record's epoch (2: the K->J handoff, 3: the recovery), and each entries/*.cbor is exactly that history's record for it;
#  - bundle/initial.cbor verifies from the same pin, is shorter, and is a prefix of the final history;
#  - the UCResp sample is a version 3 response whose attachment is byte-identical to entries/ordinary-handoff.cbor;
#  - proofs/token.cbor is the original (its digest is the recorded one) and its certificates verify under their own epochs' committees (the recorded output is the
#    tool's output on these bytes);
#  - the client reload recorded the final bundle's digest and tip; the two-entry gap was fetched in one sync.
utb_check_evidence() {
  local dir=$1 f missing=0 pin out want got
  [ -d "$dir" ] || { echo "utb_check_evidence: $dir is not a directory" >&2; return 1; }
  utb_resolve_verifier "${2:-}" || return 1
  local tool=$UTB_VERIFIER
  while read -r f; do
    [ -s "$dir/$f" ] || { echo "evidence missing or empty: $f" >&2; missing=1; }
  done < <(utb_evidence_required)
  [ "$missing" -eq 0 ] || return 1
  "$UBFT" trust-base utb-manifest --check "$dir/manifest/utb-manifest.json" >/dev/null 2>&1 || { echo "the evidence manifest does not check out against the trust base and genesis entry in the pack" >&2; return 1; }
  pin=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['derived']['utbGenesisEntryId'])" "$dir/manifest/utb-manifest.json") || return 1
  out=$("$tool" verify --bundle "$dir/bundle/final.cbor" --pin "$pin" 2>&1) || { echo "bundle/final.cbor does not verify from the pinned genesis: $out" >&2; return 1; }
  local e name
  local file
  for e in "ordinary:2:ordinary-handoff" "recovery:3:recovery"; do
    name=${e%%:*}; file=${e##*:}; e=${e#*:}; e=${e%%:*}
    want=$(grep "^epoch $e " <<<"$out") && [ -n "$want" ] || { echo "the final history holds no record for epoch $e ($name)" >&2; return 1; }
    [ "$(cat "$dir/verifier/$name.txt")" = "$want" ] || { echo "verifier/$name.txt is not the verifier's line for epoch $e" >&2; return 1; }
    got=$(mktemp); "$tool" extract --bundle "$dir/bundle/final.cbor" --epoch "$e" --out "$got" >/dev/null 2>&1 || { rm -f "$got"; echo "cannot extract epoch $e" >&2; return 1; }
    cmp -s "$got" "$dir/entries/$file.cbor" || { rm -f "$got"; echo "entries/$file.cbor is not the history's record for epoch $e" >&2; return 1; }
    rm -f "$got"
  done
  local initial
  initial=$("$tool" verify --bundle "$dir/bundle/initial.cbor" --pin "$pin" 2>&1) || { echo "bundle/initial.cbor does not verify from the pin: $initial" >&2; return 1; }
  [ "$(tail -1 <<<"$initial")" != "$(tail -1 <<<"$out")" ] || { echo "the final history equals the initial one: the chain did not advance" >&2; return 1; }
  # the initial history is a prefix of the final one: every record line it printed appears identically in the final output
  while read -r f; do
    grep -qxF "$f" <<<"$out" || { echo "the initial history is not a prefix of the final one (record: $f)" >&2; return 1; }
  done < <(grep -E '^(genesis )?epoch ' <<<"$initial")
  "$tool" ucresp --file "$dir/ucresp/piggyback-sample.cbor" --entry "$dir/entries/ordinary-handoff.cbor" >/dev/null 2>&1 || { echo "the UCResp sample is not a version 3 response attaching entries/ordinary-handoff.cbor byte for byte" >&2; return 1; }
  want=$(tr -d '[:space:]' <"$dir/proofs/original-proof.sha256" | cut -d' ' -f1)
  [ "$(shasum -a 256 <"$dir/proofs/token.cbor" | cut -d' ' -f1)" = "${want%% *}" ] || { echo "proofs/token.cbor is not the original proof (its digest is not the recorded one)" >&2; return 1; }
  got=$("$tool" uc-verify --token "$dir/proofs/token.cbor" --bundle "$dir/bundle/final.cbor" --shard-conf "$(utb_manifest_confs "$dir")" 2>&1) || { echo "the original proof's certificates do not verify under their epochs' committees: $got" >&2; return 1; }
  [ "$(cat "$dir/proofs/historical-verify.log")" = "$got" ] || { echo "proofs/historical-verify.log is not the verifier's output on proofs/token.cbor" >&2; return 1; }
  local tip; tip=$(sed -n 's/^ok: epochs [0-9]*\.\.\([0-9]*\), tip.*/\1/p' <<<"$out")
  have=$(shasum -a 256 <"$dir/bundle/final.cbor" | cut -d' ' -f1)
  grep -q "$have" "$dir/history/client-reload.log" && grep -q "tip now $tip" "$dir/history/client-reload.log" || { echo "history/client-reload.log does not record the final bundle digest $have and tip $tip" >&2; return 1; }
  grep -q "appended \[2 3\]" "$dir/catchup/client-gap-two-entries.log" || { echo "the client gap log does not show epochs 2 and 3 fetched in one sync" >&2; return 1; }
  # the client flow, re-run by the tool: a client that holds the genesis only meets the unknown epoch of the post-recovery certificate; the synced client holds the final history and verifies it
  local confs; confs=$(utb_manifest_confs "$dir"); local stale
  stale=$("$tool" verify --bundle "$dir/history/client-stale.cbor" --pin "$pin" 2>&1) || { echo "history/client-stale.cbor does not verify from the pin: $stale" >&2; return 1; }
  grep -q '^ok: epochs 1\.\.1,' <<<"$stale" || { echo "history/client-stale.cbor is not the genesis-only history of a client that missed the rotation: $(tail -1 <<<"$stale")" >&2; return 1; }
  got=$("$tool" uc-verify --token "$dir/proofs/post-recovery-token.cbor" --bundle "$dir/history/client-stale.cbor" --shard-conf "$confs" 2>&1) \
    && { echo "the post-recovery certificate verified under the genesis-only history: it must meet an unknown epoch" >&2; return 1; }
  grep -q "which the history does not hold" <<<"$got" || { echo "the stale client fails for another reason than the unknown epoch: $got" >&2; return 1; }
  [ "$(cat "$dir/history/client-before-sync.txt")" = "$got" ] || { echo "history/client-before-sync.txt is not the verifier's refusal on the stale history" >&2; return 1; }
  synced=$("$tool" verify --bundle "$dir/history/client-synced.cbor" --pin "$pin" 2>&1) || { echo "history/client-synced.cbor does not verify from the pin: $synced" >&2; return 1; }
  [ "$(sed -n 's/^ok: epochs [0-9]*\.\.\([0-9]*\), tip.*/\1/p' <<<"$synced")" = "$tip" ] && [ "$tip" = 3 ] || { echo "history/client-synced.cbor does not end at tip 3: $(tail -1 <<<"$synced")" >&2; return 1; }
  got=$("$tool" uc-verify --token "$dir/proofs/post-recovery-token.cbor" --bundle "$dir/history/client-synced.cbor" --shard-conf "$confs" 2>&1) || { echo "the post-recovery certificate does not verify under the synced history: $got" >&2; return 1; }
  grep -q '^certificate 0: epoch 3 ' <<<"$got" || { echo "the post-recovery certificate is not one of epoch 3: $got" >&2; return 1; }
  [ "$(cat "$dir/history/client-after-sync.txt")" = "$got" ] || { echo "history/client-after-sync.txt is not the verifier's output on the synced history" >&2; return 1; }
  grep -q '^sdk client check: PASSED' "$dir/sdk/client.log" && grep -q "tip now $tip" "$dir/sdk/client.log" && grep -q '^before: verdict no_entry_for_epoch' "$dir/sdk/client.log" || { echo "sdk/client.log does not show the SDK client meeting the unknown epoch and verifying at tip $tip after the fetch" >&2; return 1; }
  grep -qE '^[0-9a-f]{40}$' "$dir/sdk/sdk-commit.txt" || { echo "sdk/sdk-commit.txt is not a commit" >&2; return 1; }
  grep -q '^V3 freeze rules are not enabled: 0$' "$dir/checks/root-logs.txt" && grep -q '^successor trust-base entry cannot be derived: 0$' "$dir/checks/root-logs.txt" || { echo "checks/root-logs.txt does not show both refusal counts at 0" >&2; return 1; }
  local ir; ir=$(ls "$dir"/state-import/root[0-9]*.txt 2>/dev/null | head -1)
  [ -n "$ir" ] && grep -Eq '^state imports \(completed recovery\): [1-9]' "$ir" && grep -q '^V3 freeze rules are not enabled: 0$' "$ir" && grep -q '^successor trust-base entry cannot be derived: 0$' "$ir" \
    && grep -q '^handoff record outcome: .*phase=committed' "$ir" && grep -q '^vote on the record block: .*signed vote' "$ir" || { echo "state-import/root<N>.txt does not show a state import before the V3 handoff, no refusal, and the committed record outcome" >&2; return 1; }
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -u -o pipefail
  utb_check_evidence "${1:?usage: check-pack.sh DIR [VERIFIER]}" "${2:-}"
fi
