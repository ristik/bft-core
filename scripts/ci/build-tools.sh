#!/usr/bin/env bash
# Builds the Go tools, runs the chain-free self-tests and writes compact artifacts:
#   OUT/ubft                       build/ubft (VCS stamped for HEAD)
#   OUT/tools/<name>               evmtx, h3slots, h3-pdr, h4-restore-pin, m2slots, f7-mintproof-*, buildinfo
#   OUT/selftest/                  the pin, product and publisher self-test logs
#   OUT/commit-under-test.txt, OUT/sha256.txt
# PRODUCT_DIR=<checkout> (a campaign run, product=pinned): ubft and the Go tools are built from that separate checkout, which must be clean and at exactly the
# bft-core commit of scripts/ci/lane-pins.json (check-pins.sh git bft-core); the harness (these scripts, the lane scripts, the self-tests) stays this checkout's.
# OUT/product-commit.txt then records the product commit; without PRODUCT_DIR the product is the checkout under test (the default and every pull request).
# Run from the repository root. Needs Go (the pinned version), make, git, jq, python3, a C compiler.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); repo=$(cd "$here/../.." && pwd); cd "$repo"
out=${1:?usage: build-tools.sh OUT_DIR}; mkdir -p "$out/tools" "$out/selftest"
head=$(git rev-parse HEAD); echo "$head" >"$out/commit-under-test.txt"
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "build-tools: the checkout is not clean" >&2; exit 1; }
want=$(jq -r .toolchains.go scripts/ci/lane-pins.json); have=$(go env GOVERSION)
[ "go$want" = "$have" ] || { echo "build-tools: go is $have, the manifest pins go$want" >&2; exit 1; }
{ go version; } >"$out/go-version.txt"

product=$head; pdir=$repo
if [ -n "${PRODUCT_DIR:-}" ]; then
  pdir=$(cd "$PRODUCT_DIR" && pwd)
  scripts/ci/check-pins.sh git bft-core "$pdir" || { echo "build-tools: PRODUCT_DIR is not a clean checkout at the pinned bft-core commit" >&2; exit 1; }
  product=$(git -C "$pdir" rev-parse HEAD)
fi
echo "$product" >"$out/product-commit.txt"
# the product and the ureth of its dependency set agree on the native precompiles (lane-product.sh; LANE_PRODUCT=pinned with PRODUCT_DIR)
if [ -n "${PRODUCT_DIR:-}" ] && [ "${LANE_PRODUCT:-checkout}" != pinned ]; then echo "build-tools: PRODUCT_DIR is set but LANE_PRODUCT is not pinned" >&2; exit 1; fi
if [ -z "${PRODUCT_DIR:-}" ] && [ "${LANE_PRODUCT:-checkout}" != checkout ]; then echo "build-tools: LANE_PRODUCT=$LANE_PRODUCT without PRODUCT_DIR" >&2; exit 1; fi
scripts/ci/lane-product.sh compat-dir "$pdir" | tee "$out/selftest/product-compat.log"; [ "${PIPESTATUS[0]}" = 0 ] || { echo "build-tools: the product and its ureth disagree on the native precompiles" >&2; exit 1; }
( cd "$pdir" && make build >/dev/null )
cp "$pdir/build/ubft" "$out/ubft"
for t in evmtx h3slots h3-pdr h4-restore-pin m2slots f7-mintproof-extract f7-mintproof-verify s4-equivocate; do ( cd "$pdir" && go build -trimpath=false -o "$out/tools/$t" "./scripts/$t" ); done
go build -o "$out/tools/buildinfo" ./scripts/ci/buildinfo
b="$out/ubft"
"$out/tools/buildinfo" "$b" | grep -q "vcs.revision=$product" && ! "$out/tools/buildinfo" "$b" | grep -q 'vcs.modified=true' || { echo "build-tools: $b is not stamped for a clean $product" >&2; exit 1; }

scripts/ci/check-pins.sh selftest 2>&1 | tee "$out/selftest/check-pins-selftest.log"
scripts/ci/check-pins.sh selftest >/dev/null 2>&1 || { echo "build-tools: the pin checker self-test failed" >&2; exit 1; }
scripts/ci/lane-product.sh selftest 2>&1 | tee "$out/selftest/lane-product-selftest.log"; [ "${PIPESTATUS[0]}" = 0 ] || { echo "build-tools: the product selector self-test failed" >&2; exit 1; }
# the evidence publisher with planted canaries (a secret file and a leaked secret value must not reach the upload set)
scripts/ci/publish-selftest.sh 2>&1 | tee "$out/selftest/publish-selftest.log"
grep -q '^publish-evidence self-test: .* 0 failures' "$out/selftest/publish-selftest.log" || { echo "build-tools: the publisher self-test failed" >&2; exit 1; }
( cd "$out" && find . -type f ! -name sha256.txt | LC_ALL=C sort | xargs sha256sum >sha256.txt )
