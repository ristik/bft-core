package main

import "strings"

// The output types and event indexing are alongside canonical signatures.
func abi() {
	groups := map[string][]string{
		"vault":    {"deposit(bytes,bytes32)", "redeem(bytes,bytes32,uint64,bytes)", "redeemRecovered(bytes)", "domain()", "config()", "state()"},
		"ordinary": {"verifyReturn(bytes,bytes)"},
		"recovery": {"run(bytes)", "advanceGaps(bytes)", "checkpoint(address)"},
		"events":   {"Deposited(uint64,bytes32,uint256,bytes32,bytes)", "Paid(bytes32,address,uint256)", "SegmentSealed(uint64,bytes32,bytes32,bytes)", "Checkpoint13(bytes32,address,uint8,uint64,bytes32)"},
		"errors":   strings.Fields("ZeroValue() BadFirstOwner() LiabilityCap(uint256,uint256,uint256) DepositCounterExhausted() Reentrancy() BadHistoryLength(uint256) FutureIndex(uint64,uint64) StaleEndpoint(uint64,uint64) BadGapProof(uint256) ChainMismatch() AlreadyPaid(bytes32) VerifierRefused(bytes) VerifierBadReturn() DomainMismatch() AssetMismatch() ClaimMismatch() BadRecipient() ZeroAmount() LiabilityUnderflow(uint256,uint256) SegmentCounterExhausted() SealTooSoon(uint256) PayoutFailed() BadConfig() ZeroCommitment() DepositMismatch() BadPacket() BadPredecessor() BadStep() BadPage() BadOpening() EpochWindow()"),
	}
	outputs := map[string]string{"domain()": "bytes32", "config()": "bytes", "state()": "uint64,uint64,uint16,uint256,bytes32,bytes32", "verifyReturn(bytes,bytes)": "bytes32,bytes32,uint64,bytes32,address,uint256,uint64,bytes32,bool", "checkpoint(address)": "bytes32"}
	root := doc{"nativeBridgeProtocolVersion": 11}
	for kind, list := range groups {
		var entries []doc
		for i, s := range list {
			row := doc{"signature": s}
			if kind == "events" {
				row["topic0"] = h(ke(txt(s)))
				row["indexedCount"] = []int{1, 2, 1, 2}[i]
			} else {
				row["selector"] = x(selector(s))
				if kind != "errors" {
					row["stateMutability"] = "nonpayable"
					row["returns"] = ""
					if s == "deposit(bytes,bytes32)" {
						row["stateMutability"] = "payable"
					}
					if v, ok := outputs[s]; ok {
						row["stateMutability"] = "view"
						row["returns"] = v
					}
				}
			}
			entries = append(entries, row)
		}
		root[kind] = entries
	}
	write("abi", root)
}
