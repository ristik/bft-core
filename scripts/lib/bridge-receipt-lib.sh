#!/usr/bin/env bash
# BRIDGE_RULE=1 on a VR lane (VR_LANE=1): the bridge-receipt limit (bft-core#1355, deploy/testnet/bridge_receipts.py) latched at genesis.
# A dedicated lane deployer (a fixed development key, funded at genesis, used by nothing else) creates the lane's bridge emitters from nonce 0:
# a test emitter that logs Paid(...) with its calldata as data at CREATE(deployer, 0) is pinned as the native vault, the planned NB2 recovery
# address CREATE(deployer, 3) as the native recovery. The PDR carries the tuple, the genesis carries the table and VR's latched
# activations[0] (activationCount 1, nextChangeId 2), and every ureth gets the three --unicity.bridge-* flags. scripts/bridge-receipt-steps.sh
# drives the live check.

BRIDGE_DIR=${BRIDGE_DIR:-test-nodes/bridge-receipts}
# keccak256("unicity.dev.bridge-deployer"): a development key, public by construction
BRIDGE_DEPLOYER_KEY=${BRIDGE_DEPLOYER_KEY:-0x$(python3 -I -c 'import sys;sys.path.insert(0,"deploy/testnet");import evm_keys;print(evm_keys.keccak256(b"unicity.dev.bridge-deployer").hex())')}

export BRIDGE_DIR BRIDGE_DEPLOYER_KEY   # scripts/nb2-t7/drive.sh creates the graph with this deployer

br_die() { echo "bridge-receipts: $*" >&2; return 1; }

br_plan() { # before the shard configuration is pinned: the deployer, the emitters, the tuple
  mkdir -p "$BRIDGE_DIR"
  python3 - "$BRIDGE_DIR" "$BRIDGE_DEPLOYER_KEY" "${URETH_PIN_COMMIT:-${POST_M2A_URETH_COMMIT:-unknown}}" <<'PY' || return 1
import json, os, sys
sys.path.insert(0, "deploy/testnet")
import bridge_receipts as br, evm_keys
d, key, ureth = sys.argv[1:]
deployer = evm_keys.address(key.removeprefix("0x"))
deployer = deployer if deployer.startswith("0x") else "0x" + deployer
native = br.native_plan(deployer)
emitter = br.create_address(deployer, 0)
if os.environ.get("BRIDGE_NATIVE") == "1":
    # the real NB2 graph from the deployer's nonces 0..4 (scripts/nb2-t7/driver.ts, deploy_nb2.py order)
    emitters = br.emitters(native)
else:
    # a test emitter at nonce 0 stands in for the vault (scripts/bridge-receipt-steps.sh)
    emitters = br.table([(emitter, "native-vault"), (native["addresses"]["NativeBridgeRecovery11"], "native-recovery")])
pins = {"release": br.release_digest(ureth), "notBeforeUcTime": 0, "digest": br.digest(emitters)}
plan = {"deployer": deployer.lower(), "emitter": emitter, "emitters": emitters, "pins": pins, "flags": br.ureth_flags(pins),
        "native": {"vault": native["addresses"]["NativeBridgeVault11"], "recovery": native["addresses"]["NativeBridgeRecovery11"]},
        "table": br.table_account(emitters), "params": br.partition_params(pins)}
json.dump(plan, open(f"{d}/plan.json", "w"), indent=1)
print(f"bridge-receipts: deployer {deployer}, test emitter {emitter}, table digest {pins['digest']}")
PY
}

br_lane_conf() { # the tuple in the base EVM shard configuration (after vr_lane_conf)
  br_plan || return 1
  python3 - "test-nodes/shard-conf-${partitionID:-8}_0.json" "$BRIDGE_DIR/plan.json" <<'PY' || return 1
import json, sys
conf, plan = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
p = conf["partitionParams"]
for kv in plan["params"]:
    k, v = kv.split("=", 1)
    if k in p: sys.exit(f"the shard configuration already has {k}")
    p[k] = v
json.dump(conf, open(sys.argv[1], "w"), indent=2)
PY
}

br_fund() { # <genesis source, before vr_merge_alloc>: the deployer is a balance-only premine account
  python3 - "$1" "$BRIDGE_DIR/plan.json" <<'PY' || return 1
import json, sys
g, plan = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
g["alloc"][plan["deployer"]] = {"balance": hex(10 ** 21)}
json.dump(g, open(sys.argv[1], "w"), indent=2)
PY
}

br_merge() { # <genesis source, after vr_merge_alloc>: the table and VR's latched entry
  python3 - "$1" "$BRIDGE_DIR/plan.json" <<'PY' || return 1
import json, sys
sys.path.insert(0, "deploy/testnet")
import bridge_receipts as br
g, plan = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
if any(k.lower().removeprefix("0x") == br.TABLE.removeprefix("0x") for k in g["alloc"]): sys.exit("the genesis already has the table")
g["alloc"][br.TABLE] = plan["table"]
key = next(k for k in g["alloc"] if k.lower().removeprefix("0x") == br.VR.removeprefix("0x"))
g["alloc"][key] = br.patch_vr(g["alloc"][key], plan["pins"])
json.dump(g, open(sys.argv[1], "w"), indent=2)
print("bridge-receipts: the genesis carries the emitter table and the latched activation")
PY
}

br_ureth_flags() { python3 -c 'import json,sys;print("\n".join(json.load(open(sys.argv[1]))["flags"]))' "$BRIDGE_DIR/plan.json"; }
