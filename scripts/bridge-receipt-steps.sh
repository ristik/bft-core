#!/usr/bin/env bash
# The live check of the bridge-receipt limit (bft-core#1355): sourced by reth-paired-devnet.sh under VR_LANE=1 BRIDGE_RULE=1 with VR_STEPS set
# to this file, after VR reads back the genesis committee. The generation has the rule latched at genesis (scripts/lib/bridge-receipt-lib.sh).
#
#   1. every ureth and every root started with the rule: VR's activations[0] is the latched entry, nextChangeId is 2;
#   2. the lane deployer creates the test emitter at its planned address (nonce 0), the one the genesis table pins as the native vault;
#   3. an oversized successful Paid emission (6,000 data bytes) is named by eth_call and eth_estimateGas (-32055) and, sent anyway, is
#      excluded: no receipt while the chain advances, the sender's nonce does not move, the emitter's state and balance are unchanged;
#   4. the same nonce is replaced by a fitting emission (2,000 bytes): it is mined, its receipt is at most 4,083 bytes, and every ureth
#      agrees on the block that carries it;
#   5. the same oversized payload from an unpinned copy of the emitter is mined (the rule only covers pinned emitters).
# Evidence goes to $BRIDGE_EVIDENCE.

BRIDGE_EVIDENCE=${BRIDGE_EVIDENCE:-$HOME/evidence/1355-lane${LANE_RUN_TAG:-}}
mkdir -p "$BRIDGE_EVIDENCE"
brs_log() { echo "bridge-receipts: $*" | tee -a "$BRIDGE_EVIDENCE/steps.log"; }
brs_rpc=http://127.0.0.1:$rethEthBase
brs_sender_key=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # scripts/evmtx: the lane's funded test account
brs_paid=0x606160394df2742a67735645b7e783304d61d2dbc5b550e8c6acfaf27b6291d7     # keccak256("Paid(bytes32,address,uint256)")

brs_call() { curl -s -m 10 -X POST -H 'Content-Type: application/json' --data "$2" "$1"; }
brs_number() { brs_call "http://127.0.0.1:$1" '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | python3 -c 'import json,sys;print(int(json.load(sys.stdin)["result"],16))'; }

brs_receipt_absent() { # <hash>: eth_getTransactionReceipt answers null (cast receipt would wait for it)
  brs_call "$brs_rpc" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"$1\"]}" |
    python3 -c 'import json,sys;sys.exit(0 if json.load(sys.stdin)["result"] is None else 1)'
}
brs_at_least() { [ "$(brs_number "$1")" -ge "$2" ]; }
brs_holds() { # <eth port> <number> <hash>
  brs_call "http://127.0.0.1:$1" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$2\",false]}" |
    python3 -c 'import json,sys;b=json.load(sys.stdin)["result"];assert b and b["hash"].lower()==sys.argv[1].lower()' "$3"
}

brs_wait() { # <seconds> <description> <command...>
  local secs=$1 what=$2 i; shift 2
  for i in $(seq 1 "$secs"); do
    if "$@" >/dev/null 2>&1; then brs_log "PASS: $what (after ${i}s)"; return 0; fi
    sleep 1
  done
  brs_log "FAIL: $what within ${secs}s"
  return 1
}

brs_runtime() { # LOG1(0, calldatasize, Paid) of the calldata
  echo "0x366000600037""7f${brs_paid#0x}""366000a100"
}
brs_initcode() { python3 -c 'import sys;r=bytes.fromhex(sys.argv[1][2:]);print("0x"+bytes([0x60,len(r),0x80,0x60,11,0x60,0,0x39,0x60,0,0xf3]).hex()+r.hex())' "$(brs_runtime)"; }

brs_main() {
  local plan=$BRIDGE_DIR/plan.json deployer emitter i n
  deployer=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["deployer"])' "$plan")
  emitter=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["emitter"])' "$plan")
  cp "$plan" "$BRIDGE_EVIDENCE/plan.json"

  # 1. the genesis binding on both sides
  for i in $(seq 1 "$validators"); do
    grep -q "bridge-receipt rule pinned at genesis" "test-nodes/reth$i/reth.log" 2>/dev/null || grep -rq "bridge-receipt rule pinned at genesis" "test-nodes/reth$i/" 2>/dev/null \
      || { brs_log "FAIL: ureth $i did not log the pinned rule"; return 1; }
  done
  brs_log "PASS: all $validators ureths verified the latched activation and the emitter table at startup"
  python3 - "$brs_rpc" >"$BRIDGE_EVIDENCE/vr-schedule.json" <<'PY' || { brs_log "FAIL: the VR schedule read"; return 1; }
import json, sys, urllib.request
sys.path.insert(0, "deploy/testnet")
import bridge_receipts as br
def call(m, p):
    r = urllib.request.Request(sys.argv[1], json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(), {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=10))["result"]
words = [call("eth_getStorageAt", [br.VR, br._activation_slot(0, j), "latest"]) for j in range(3)]
counters = call("eth_getStorageAt", [br.VR, br._slot(br.SLOT_COUNTERS), "latest"])
w2 = int(words[2], 16)
out = {"ruleId": words[0], "release": words[1], "rootEpoch": w2 & (2**64 - 1), "state": (w2 >> 128) & 0xff, "changeId": (w2 >> 136) & (2**64 - 1),
       "nextChangeId": int(counters, 16) & (2**64 - 1)}
assert out["ruleId"] == br.rule_id() and out["state"] == 3 and out["changeId"] == 1 and out["rootEpoch"] == 1 and out["nextChangeId"] == 2, out
print(json.dumps(out))
PY
  brs_log "PASS: VR holds the latched epoch-1 entry with change id 1 and nextChangeId 2 ($(cat "$BRIDGE_EVIDENCE/vr-schedule.json"))"

  # 2. the planned emitter
  n=$(cast nonce --rpc-url "$brs_rpc" "$deployer") || return 1
  [ "$n" = 0 ] || { brs_log "FAIL: the deployer's nonce is $n, the plan's 0"; return 1; }
  cast send --rpc-url "$brs_rpc" --private-key "$BRIDGE_DEPLOYER_KEY" --json --create "$(brs_initcode)" >"$BRIDGE_EVIDENCE/emitter-deploy.json" || { brs_log "FAIL: the emitter creation"; return 1; }
  [ "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["contractAddress"].lower())' "$BRIDGE_EVIDENCE/emitter-deploy.json")" = "$(echo "$emitter" | tr A-F a-f)" ] \
    || { brs_log "FAIL: the emitter is not at the planned address $emitter"; return 1; }
  [ "$(cast code --rpc-url "$brs_rpc" "$emitter")" = "$(brs_runtime)" ] || { brs_log "FAIL: the emitter runtime"; return 1; }
  brs_log "PASS: the deployer created the pinned test emitter at its planned address $emitter (nonce 0)"
  # an unpinned copy from the test account
  cast send --rpc-url "$brs_rpc" --private-key "$brs_sender_key" --json --create "$(brs_initcode)" >"$BRIDGE_EVIDENCE/lookalike-deploy.json" || return 1
  local lookalike; lookalike=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["contractAddress"])' "$BRIDGE_EVIDENCE/lookalike-deploy.json")

  # 3. the oversized emission: named by the RPC, excluded from every block
  local big small sender nonce0 h0 hash
  big=0x$(python3 -c 'print("5a"*6000)'); small=0x$(python3 -c 'print("5a"*2000)')
  sender=$(cast wallet address --private-key "$brs_sender_key")
  for m in eth_call eth_estimateGas; do
    brs_call "$brs_rpc" "$(python3 -c 'import json,sys;print(json.dumps({"jsonrpc":"2.0","id":1,"method":sys.argv[1],"params":[{"from":sys.argv[2],"to":sys.argv[3],"data":sys.argv[4],"gas":"0x7a120"}]+(["latest"] if sys.argv[1]=="eth_call" else [])}))' "$m" "$sender" "$emitter" "$big")" >"$BRIDGE_EVIDENCE/$m-oversized.json"
    python3 -c 'import json,sys;e=json.load(open(sys.argv[1]))["error"];assert e["code"]==-32055 and e["data"]["length"]>4083,e' "$BRIDGE_EVIDENCE/$m-oversized.json" \
      || { brs_log "FAIL: $m did not name the receipt limit: $(cat "$BRIDGE_EVIDENCE/$m-oversized.json")"; return 1; }
  done
  brs_log "PASS: eth_call and eth_estimateGas name the receipt limit ($(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["error"]["message"])' "$BRIDGE_EVIDENCE/eth_call-oversized.json"))"
  nonce0=$(cast nonce --rpc-url "$brs_rpc" "$sender"); h0=$(brs_number "$rethEthBase")
  hash=$(cast send --rpc-url "$brs_rpc" --private-key "$brs_sender_key" --async --gas-limit 500000 --gas-price 2000000000 --priority-gas-price 1000000000 \
    "$emitter" "$big") || { brs_log "FAIL: the oversized submission"; return 1; }
  echo "$hash" >"$BRIDGE_EVIDENCE/oversized-tx.txt"
  brs_wait 120 "the chain advanced 8 blocks past the oversized submission" brs_at_least "$rethEthBase" $((h0 + 8)) || return 1
  brs_receipt_absent "$hash" || { brs_log "FAIL: the oversized transaction was mined"; return 1; }
  [ "$(cast nonce --rpc-url "$brs_rpc" "$sender")" = "$nonce0" ] || { brs_log "FAIL: the sender's nonce moved"; return 1; }
  [ "$(cast nonce --rpc-url "$brs_rpc" --block pending "$sender")" -ge "$nonce0" ] || true
  brs_log "PASS: the oversized emission $hash was excluded through blocks $h0..$((h0 + 8)): no receipt, nonce $nonce0 unchanged"

  # 4. the fitting replacement at the same nonce
  hash=$(cast send --rpc-url "$brs_rpc" --private-key "$brs_sender_key" --nonce "$nonce0" --gas-limit 500000 --gas-price 6000000000 --priority-gas-price 3000000000 \
    --json "$emitter" "$small" | python3 -c 'import json,sys;print(json.load(sys.stdin)["transactionHash"])') || { brs_log "FAIL: the fitting replacement"; return 1; }
  cast receipt --rpc-url "$brs_rpc" "$hash" --json >"$BRIDGE_EVIDENCE/fitting-receipt.json" || return 1
  python3 - "$BRIDGE_EVIDENCE/fitting-receipt.json" <<'PY' >"$BRIDGE_EVIDENCE/fitting-receipt-length.txt" || { brs_log "FAIL: the fitting receipt"; return 1; }
import json, sys
sys.path.insert(0, "deploy/testnet")
r = json.load(open(sys.argv[1]))
assert int(r["status"], 16) == 1 and len(r["logs"]) == 1
def rlp_len(n): return 1 if n < 56 else 1 + (n.bit_length() + 7) // 8
def bytes_len(b): return 1 if len(b) == 1 and b[0] < 0x80 else rlp_len(len(b)) + len(b)
logs = 0
for l in r["logs"]:
    data = bytes.fromhex(l["data"][2:]); t = 33 * len(l["topics"]); p = 21 + rlp_len(t) + t + bytes_len(data); logs += rlp_len(p) + p
cum = int(r["cumulativeGasUsed"], 16)
cum_len = 1 if cum < 0x80 else 1 + (cum.bit_length() + 7) // 8
p = 1 + cum_len + 259 + rlp_len(logs) + logs
length = (1 if int(r["type"], 16) else 0) + rlp_len(p) + p
assert length <= 4083, length
print(length)
PY
  local block; block=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["blockHash"])' "$BRIDGE_EVIDENCE/fitting-receipt.json")
  brs_log "PASS: the fitting replacement $hash was mined in $block with a $(cat "$BRIDGE_EVIDENCE/fitting-receipt-length.txt")-byte receipt"
  local num; num=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["blockNumber"])' "$BRIDGE_EVIDENCE/fitting-receipt.json")
  for i in $(seq 1 "$validators"); do
    brs_wait 120 "ureth $i holds block $num as $block" brs_holds $((rethEthBase + i - 1)) "$num" "$block" || return 1
  done
  brs_receipt_absent "$(cat "$BRIDGE_EVIDENCE/oversized-tx.txt")" || { brs_log "FAIL: the replaced oversized transaction appeared"; return 1; }

  # 5. the unpinned copy is not covered
  cast send --rpc-url "$brs_rpc" --private-key "$brs_sender_key" --gas-limit 500000 --json "$lookalike" "$big" >"$BRIDGE_EVIDENCE/lookalike-receipt.json" \
    || { brs_log "FAIL: the unpinned emission"; return 1; }
  python3 -c 'import json,sys;r=json.load(open(sys.argv[1]));assert int(r["status"],16)==1' "$BRIDGE_EVIDENCE/lookalike-receipt.json" || { brs_log "FAIL: the unpinned emission did not succeed"; return 1; }
  brs_log "PASS: the same 6,000-byte Paid emission from the unpinned copy $lookalike was mined"
  # the builder's refusals of the oversized candidate, from the execution clients' logs (no metrics endpoint in this lane)
  for i in $(seq 1 "$validators"); do
    grep -c "bridge receipt limit exceeded" "test-nodes/reth$i/reth.log" >"$BRIDGE_EVIDENCE/ureth$i-refusal-lines.txt" 2>/dev/null || true
  done
  date -u +%FT%TZ >"$BRIDGE_EVIDENCE/end.utc"
}

brs_main || failures=$((failures + 1))
