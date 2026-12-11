#!/usr/bin/env bash
# Run 5 of the live checkpoint gate, in one command: given the bft head and the sources at the package pins, build the package for the
# generation's checkpoint-voting allowlist, generate, run every stage in order, and print a RESULT line (scripts/checkpoint-live-gate.sh does
# the build, the generation and the stages; this script only prepares the trees and the pin).
#
#   BFT_HEAD=<ref in REPO>  REPO=<bft-core clone>  URETH=<clean ureth checkout at the ureth head>
#   AGG=<clean aggregator-go checkout at the aggregator pin>  CONTRACTS=<clean unicity-pos-contracts checkout at the vr-contracts pin>
#   [URETH_HEAD=<ref in URETH>: the ureth head the run is for (default: the pin of BFT_HEAD's deploy/testnet/pins.json)]
#   [SCRATCH=$HOME/dev/cp-live-run5] [SLOT=3] [NAME=tn-cp-live-<time>] [EVIDENCE=$HOME/evidence/checkpoint-live]
#   [OWNER=checkpoint-live-gate] [STAGES=...] [RUN_SECONDS] [KEEP=1] [BUILDER=tn1-builder:bookworm] [CARGO_TARGET_DIR]
#   scripts/checkpoint-live-gate-run5.sh
#
# It makes two clean worktrees of BFT_HEAD: `src` (the source build-images.py builds from, which must be clean) and `package` (the same
# commit with deploy/testnet/pins.json naming BFT_HEAD and, when given, URETH_HEAD). The ureth and aggregator checkouts are used where they
# are: build-images.py refuses a source that is not at its pin or not clean, so nothing is taken on trust.
set -euo pipefail
: "${BFT_HEAD:?}" "${REPO:?}" "${URETH:?}" "${AGG:?}" "${CONTRACTS:?}"
here=$(cd "$(dirname "$0")" && pwd)
SCRATCH=${SCRATCH:-$HOME/dev/cp-live-run5}; EVIDENCE=${EVIDENCE:-$HOME/evidence/checkpoint-live}
# the worktrees are created with rm -rf and git worktree remove: SCRATCH must be a directory under $HOME, never $HOME itself or /
case "$SCRATCH" in "$HOME"/?*) ;; *) echo "SCRATCH '$SCRATCH' is not a directory under $HOME" >&2; exit 2;; esac
SLOT=${SLOT:-3}; NAME=${NAME:-tn-cp-live-$(date -u +%m%d%H%M)}; OWNER=${OWNER:-checkpoint-live-gate}
gitb() { git -c safe.directory='*' -C "$REPO" "$@"; }
head=$(gitb rev-parse --verify --quiet "$BFT_HEAD^{commit}") || { echo "BFT_HEAD $BFT_HEAD is not a commit in $REPO (fetch it first)" >&2; exit 2; }
uret=$(git -c safe.directory='*' -C "$URETH" rev-parse --verify --quiet "${URETH_HEAD:-HEAD}^{commit}") || { echo "URETH_HEAD $URETH_HEAD is not a commit in $URETH" >&2; exit 2; }
[ -z "$(git -c safe.directory='*' -C "$URETH" status --porcelain --untracked-files=no)" ] || { echo "$URETH is dirty: build-images.py builds from a clean checkout" >&2; exit 2; }
[ -z "$(git -c safe.directory='*' -C "$AGG" status --porcelain --untracked-files=no)" ] || { echo "$AGG is dirty: build-images.py builds from a clean checkout" >&2; exit 2; }
mkdir -p "$SCRATCH"
for tree in src package; do
  # a re-run reuses the names: drop the previous worktree of this name, never another developer's
  gitb worktree remove --force "$SCRATCH/$tree" 2>/dev/null || true
  rm -rf "$SCRATCH/$tree"
  gitb worktree add --detach --quiet "$SCRATCH/$tree" "$head"
done
# the package tree: this head, with the pin naming it and the ureth head (the source build-images.py builds and checks, and the pin generate.py
# reads). Every other pin (aggregator-go, contracts, images) stays as the head has it.
python3 - "$SCRATCH/package/deploy/testnet/pins.json" "$head" "$uret" <<'PY'
import json, pathlib, sys
path, head, ureth = sys.argv[1:]
pins = pathlib.Path(path)
pins.write_text(json.dumps({**json.loads(pins.read_text()), 'bft': head, 'ureth': ureth}, indent=1) + '\n')
print('pins.bft', head, 'pins.ureth', ureth)
PY
echo "package tree $SCRATCH/package at $head; ureth $URETH at $uret; aggregator $AGG"
exec env TREE="$SCRATCH/package" SRC="$SCRATCH/src" URETH="$URETH" AGG="$AGG" CONTRACTS="$CONTRACTS" EVIDENCE="$EVIDENCE" \
  OWNER="$OWNER" SLOT="$SLOT" NAME="$NAME" ${STAGES:+STAGES="$STAGES"} ${RUN_SECONDS:+RUN_SECONDS="$RUN_SECONDS"} \
  ${KEEP:+KEEP="$KEEP"} ${BUILDER:+BUILDER="$BUILDER"} ${CARGO_TARGET_DIR:+CARGO_TARGET_DIR="$CARGO_TARGET_DIR"} \
  "$SCRATCH/package/scripts/checkpoint-live-gate.sh"
