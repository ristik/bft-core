#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# < 6 || ( $1 != 2 && $1 != 3 ) ]]; then
    echo 'Usage: run.sh SLOT EVIDENCE_PARENT PINNED_BIN_DIR IMAGES_JSON CONTRACTS_DIR CAST [SCENARIO OPTIONS]' >&2
    exit 2
fi
slot=$1
parent=$(realpath -e "$2")
bin=$(realpath -e "$3")
images=$(realpath -e "$4")
contracts=$(realpath -e "$5")
cast=$(realpath -e "$6")
shift 6
fresh=0
cadence_rounds=400
cadence_seconds=300
shard_interval=4000
shard_timeout_ms=0
root_interval=0
previous=
for option in "$@"; do
    if [[ $option == --fresh-primary ]]; then
        fresh=1
    fi
    if [[ $previous == --exact-recovery ]]; then
        cadence_rounds=80
        cadence_seconds=120
    fi
    if [[ $previous == --exact-recovery && $option == available ]]; then
        # Give an already running execution committee time to deliver its
        # acknowledgement in two ordinary root turns.
        cadence_rounds=28
        cadence_seconds=90
        shard_interval=0
        shard_timeout_ms=20000
        root_interval=4s
    fi
    previous=$option
done
here=$(cd -- "$(dirname -- "$0")" && pwd)
repo=$(cd -- "$here/../../.." && pwd)
pkg=$repo/deploy/testnet
for tool in ubft b1genesis tn-keygen; do
    test -x "$bin/$tool"
done
test -x "$cast"
export PATH="$(dirname -- "$cast"):$PATH" PYTHONDONTWRITEBYTECODE=1
export LANE_LOCK_DIR=${LANE_LOCK_DIR:-$HOME/host-lock}

work=$(mktemp -d "$parent/h6-expiry.XXXXXXXX")
evidence=$work/evidence
mkdir "$evidence" "$work/overlay"
chmod 0755 "$work" "$work/overlay"
name="tn-h6-expiry-$(cat /proc/sys/kernel/random/uuid)"
generation=/srv/testnet/$name
gate=$work/overlay/commit-gate
token=$(cat /proc/sys/kernel/random/uuid)
claimed=0
generate_started=0
# Compose through deploy/testnet/compose_guard.py, like every other script here: -p is the verified project (never the environment's), the public
# project is refused inside it, and the child's COMPOSE_* environment is cleared. --plain names this experiment's own project and file (the
# boot variant is a whole file, not an override).
compose_timed() {   # compose_timed <seconds> <file> <args...>
    local seconds=$1 file=$2; shift 2
    sudo -n timeout "$seconds" python3 "$pkg/compose_guard.py" --plain "$name" --directory "$generation" --file "$file" -- "$@"
}

cleanup() {
    local status=$? cf remaining
    trap - EXIT INT TERM HUP
    set +e
    if (( generate_started )); then
        for cf in "$generation/compose.yaml" "$generation/compose.boot.yaml"; do
            if sudo -n test -s "$cf"; then
                if [[ $cf == "$generation/compose.yaml" ]]; then
                    compose_timed 15s "$cf" unpause shard1 shard2 shard3 shard4 >> "$evidence/teardown.log" 2>&1
                fi
                compose_timed 45s "$cf" logs --no-color --timestamps > "$evidence/$(basename "$cf").log" 2>&1
                compose_timed 120s "$cf" down --remove-orphans --timeout 15 >> "$evidence/teardown.log" 2>&1
            fi
        done
        if ! remaining=$(sudo -n docker ps -aq --filter "label=com.docker.compose.project=$name" &&
                         sudo -n docker network ls -q --filter "label=com.docker.compose.project=$name"); then
            claimed=0
            status=1
        elif [[ -n "$remaining" ]]; then
            claimed=0
            status=1
        else
            sudo -n rm -rf -- "$generation" || status=1
        fi
        if (( ! claimed )); then
            echo "Teardown unconfirmed for $name; leaving slot $slot claimed" >&2
        fi
    fi
    if (( claimed )); then
        "$repo/scripts/lane-slot.sh" release "$slot" --owner "$name" --token "$token" || status=1
    fi
    sudo -n rm -f -- "$work/captcha-fixture" || status=1
    printf '%s\n' "$status" > "$evidence/exit-status"
    if ! (cd "$evidence" && sudo -n find . -type f ! -name SHA256SUMS -print0 | sort -z | sudo -n xargs -0 sha256sum > SHA256SUMS); then
        status=1
        printf '%s\n' "$status" > "$evidence/exit-status"
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 143' TERM HUP
trap 'exit 130' INT

printf 'H6 expiry evidence %s\n' "$evidence"
git -C "$repo" rev-parse HEAD > "$evidence/source.txt"
cp "$pkg/pins.json" "$evidence/pins.json"
cp "$images" "$evidence/images.json"
(
    cd "$repo"
    go build -tags h6hooks -o "$work/overlay/ubft" ./cli/ubft
    go build -o "$work/h6-proof" ./scripts/h6/expiry/proof
)
chmod 0755 "$work/overlay/ubft"
go version -m "$work/overlay/ubft" > "$evidence/tagged-build.txt"
sha256sum "$work/overlay/ubft" "$work/h6-proof" "$bin/ubft" "$bin/b1genesis" "$bin/tn-keygen" > "$evidence/binary-sha256.txt"
node_image=$(jq -er '.images.node | select(test("^sha256:[0-9a-f]{64}$"))' "$images")
timeout 20s sudo -n docker run --rm --network none --read-only --volume "$work/overlay:/h6-expiry:ro" \
    --entrypoint /h6-expiry/ubft "$node_image" root-node --help > "$evidence/container-preflight.log" 2>&1

sudo -n test ! -e "$generation"
# The slot tool's native profile includes host-side peer listeners above the
# ephemeral floor. This Compose lane has only the three checked loopback binds.
# Reserve through the common lock with an isolated namespace for its port check.
sudo -n unshare --net bash -c '
    set -e
    sysctl -qw "net.ipv4.ip_local_port_range=40000 60999"
    exec runuser -u "$1" -- env "LANE_LOCK_DIR=$2" "${@:3}"
' _ "$(id -un)" "$LANE_LOCK_DIR" "$repo/scripts/lane-slot.sh" acquire \
    --slot "$slot" --owner "$name" --tree "$work" --profile f6b --token "$token" > "$work/slot.txt"
claimed=1
grep -qx "$slot $token" "$work/slot.txt"
rm -- "$work/slot.txt"

# Provision an unused pair in the two subnets reserved for each private slot.
# The generator also checks all Docker subnets before it starts a container.
offset=$((slot * 1000))
faucet_net="172.30.$((240 + 2 * slot)).0/24"
edge_net="172.30.$((241 + 2 * slot)).0/24"
chain_id=$(python3 -c 'import secrets; print(1_000_000_000 + secrets.randbelow(999_999_999))')
release=$(jq -er '.binary_sha256["unicity-reth"] | select(test("^[0-9a-f]{64}$"))' "$images")
run=(sudo -n env "PATH=$PATH" "HOME=$HOME" PYTHONDONTWRITEBYTECODE=1 "PYTHONPATH=$pkg"
     "TN_PUBLIC_RPC=127.0.0.1:$((8545 + offset))" "TN_FAUCET=127.0.0.1:$((8088 + offset))")
"${run[@]}" python3 - "$offset" <<'PY'
import socket
import sys
from generate import HOST_PORTS
for port in HOST_PORTS.values():
    with socket.socket() as test:
        test.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        test.bind(('127.0.0.1', port + int(sys.argv[1])))
PY
printf 'private-h6-expiry-captcha-fixture\n' | sudo -n install -m 0400 -o 10001 -g 10001 /dev/stdin "$work/captcha-fixture"
generate_started=1
# The bridge receipt rule is independent of root expiry and is not qualified here.
timeout -k 15s 15m "${run[@]}" python3 -u - "$work/overlay" "$fresh" "$name" "$chain_id" "$shard_timeout_ms" \
    --out "$generation" --first-generation --validators 4 --chain-id "$chain_id" --port-offset "$offset" \
    --ubft "$bin/ubft" --b1genesis "$bin/b1genesis" --keygen "$bin/tn-keygen" --images "$images" \
    --vr-pos --utb --no-bridge-receipt-rule --pos-contracts "$contracts" \
    --vr-fresh-measurement "$pkg/measurements/vr-hook-pos16-independent.json" --vr-freeze-commit-release-digest "$release" \
    --captcha-sitekey private-fixture --captcha-secret-file "$work/captcha-fixture" \
    --faucet-subnet "$faucet_net" --edge-subnet "$edge_net" --block-interval-ms "$shard_interval" \
    --pos-cadence-rounds "$cadence_rounds" --pos-cadence-seconds "$cadence_seconds" > "$evidence/generate.log" 2>&1 <<'PY'
import json
from pathlib import Path
import sys
import generate
import vr_genesis

overlay, fresh, name, chain_id, shard_timeout_ms = sys.argv[1:6]
sys.argv = [generate.__file__, *sys.argv[6:]]
if shard_timeout_ms != "0":
    # Keep a timeout repeat from replacing the installed committee's pending
    # technical record before its first request can be ordered after Abort.
    generate.t2_for_block_interval = lambda _interval: int(shard_timeout_ms)
if fresh == "1":
    # Pin this fixture authority at startup. The operator will authorize the
    # one new payee after SessionClosed through the normal authority command.
    policy = Path(overlay) / "registration-pin.json"
    policy.write_text(json.dumps({"network": vr_genesis.dev_network_word(name), "chainId": int(chain_id),
                                  "registry": vr_genesis.VR, "authorized": []}) + "\n")
    policy.chmod(0o644)
    topology = generate.topology

    def test_topology(*args, **kwargs):
        layout = topology(*args, **kwargs)
        authority = layout["services"]["authority1"]
        authority["volumes"].append(f"{policy}:/h6-registration-pin.json:ro")
        authority["entrypoint"] += ["--registration-policy", "/h6-registration-pin.json"]
        return layout

    generate.topology = test_topology
generate.main()
PY

# Leave the generated authorities and pinned images alone. Only the four root
# services use the tagged binary and read-only gate mount.
"${run[@]}" python3 - "$generation/compose.yaml" "$work/overlay" "$name" "$offset" "$root_interval" <<'PY'
import json
from pathlib import Path
import sys
from generate import HOST_PORTS
path, overlay = map(Path, sys.argv[1:3])
name, offset = sys.argv[3], int(sys.argv[4])
compose = json.loads(path.read_text())
assert compose['name'] == name
published = {int(port.split(':')[1]) for service in compose['services'].values() for port in service.get('ports', ())
             if port.startswith('127.0.0.1:')}
bindings = [port for service in compose['services'].values() for port in service.get('ports', ())]
assert published == {port + offset for port in HOST_PORTS.values()} and len(bindings) == len(published), bindings
for i in range(1, 5):
    service = compose['services'][f'root{i}']
    assert service['entrypoint'][0] == 'ubft'
    service['entrypoint'][0] = '/h6-expiry/ubft'
    if sys.argv[5] != '0':
        service['entrypoint'] += ['--target-block-interval', sys.argv[5]]
    service.setdefault('environment', {})['UBFT_H6_COMMIT_GATE'] = '/h6-expiry/commit-gate'
    service['volumes'].append(f'{overlay}:/h6-expiry:ro')
path.write_text(json.dumps(compose, indent=2) + '\n')
PY
sudo -n cat "$generation/manifest.json" > "$evidence/manifest.json"
sudo -n cat "$generation/compose.yaml" > "$evidence/compose.yaml"
mkdir "$evidence/network"
for file in trust-base.json utb-genesis.cbor utb-genesis.id; do
    sudo -n cat "$generation/network/$file" > "$evidence/network/$file"
done

timeout -k 15s 14m "${run[@]}" python3 -u - "$generation" "$evidence/base" "$cast" <<'PY' > "$evidence/base.log" 2>&1
import sys
import subprocess
from rehearse import PUBLIC_RPC, Rehearsal
r = Rehearsal(*sys.argv[1:])
# The funded payment driver never uses the faucet services. Keep participation
# off until the observer has armed the gate.
services = ['rpc', 'mongo', 'aggregator']
services += [f'{name}{i}' for i in range(1, 5) for name in ('pod', 'root', 'shard', 'ureth', 'evm-rpc')]
try:
    r.compose('up', '-d', '--no-deps', *services)
except subprocess.CalledProcessError as error:
    print(error.stderr, file=sys.stderr)
    raise
r.wait('the slot gateway to serve a pinned validator', lambda: r.http(PUBLIC_RPC, 'GET', '/healthz')[0] == 200, 300)
r.identity()
r.pos_smoke()
PY
timeout -k 15s 45m "${run[@]}" python3 -u "$here/scenario.py" \
    "$generation" "$evidence" "$gate" "$work/h6-proof" "$bin/ubft" "$cast" "$@" 2>&1 | tee "$evidence/scenario.log"
