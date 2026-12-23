package main

import (
	nb "github.com/unicitynetwork/bft-core/reference/nativebridge"
	"os"
	"path/filepath"
)

// Exact packet edits. Indexed offsets are absolute, counting the selector at zero.
func refusals(dep deposit, v verdict) {
	var changes []doc
	flip := func(name, input, pre, errorName string, offset int) {
		packet := must(os.ReadFile(filepath.Join(out, input)))
		was := packet[offset]
		packet[offset] ^= 1
		if name == "wrong evidence version" {
			packet[offset] = 1
		}
		changes = append(changes, doc{"case": name, "input": input, "pre": pre, "offset": offset, "from": was, "to": packet[offset], "editedSha256": h(sha(packet)), "expect": errorName, "state": "unchanged", "payment": 0})
	}
	const body = 68
	const header = 50
	const opening = body + header + 1
	const progress = "immediate/run-01.bin"
	const complete = "immediate/run-02.bin"
	flip("wire", "immediate/run-01.bin", "empty", "BadPacket", body+1)
	flip("initial epoch", "immediate/run-01.bin", "empty", "EpochWindow", body+49)
	flip("pinned epoch", complete, progress, "BadPredecessor", body+49)
	flip("cursor", complete, progress, "BadPredecessor", opening+16)
	flip("sequence", complete, progress, "BadPredecessor", opening+8)
	flip("sid root", complete, progress, "BadPredecessor", opening+33)
	flip("claim root", complete, progress, "BadPredecessor", opening+65)
	flip("progress nonce", complete, progress, "BadPredecessor", opening+297)
	flip("completed amount", "immediate/settle.bin", complete, "BadPredecessor", opening+8+191)
	flip("completed deposit", "immediate/settle.bin", complete, "BadPredecessor", opening+8+224)
	flip("false intact child", "left/settle.bin", "left/run-06.bin", "BadPredecessor", opening+295)
	flip("gap head", "immediate/gap-settle.bin", "immediate/advance.bin", "BadPredecessor", opening+335)
	flip("bad page", "left/run-02.bin", "left/run-01.bin", "BadPage", opening+331+1+8)
	flip("wrong evidence version", "immediate/return.bin", "funded", "BadStep", 5)
	write("edits", changes)
	// Exchange page zero with a same-length authenticated page from a different session.
	packet := must(os.ReadFile(filepath.Join(out, "left/run-01.bin")))
	rival := must(os.ReadFile(filepath.Join(out, "middle/run-01.bin")))
	const first = opening + 1 + 8
	// The sibling page differs even if both prefixes happen to match.
	copy(packet[first:first+4096+32], rival[first:first+4096+32])
	put("swapped-page.bin", packet)

	// Decode reason in isolation so that the rejection is independent of signature checks.
	normal := dep.reason
	legacy := tag(39051, c(u(1), b(d[:]), u(1), b(rawSecret()), c(u(1), b(nil), b(nil), u(0), u(0), c())))
	write("reason", []doc{
		{"input": x(normal), "expect": "accept"},
		{"input": x(join(normal[:39], []byte{0x18, 1}, normal[40:])), "expect": "BadStep"},
		{"input": x(legacy), "expect": "BadStep"},
	})
	var cases []doc
	add := func(name, base, change, expect string) {
		cases = append(cases, doc{"case": name, "base": base, "change": change, "expect": expect, "payment": 0, "state": "unchanged"})
	}
	add("exchange", "swapped-page.bin", "use as Start at E=3", "BadPage")
	add("exhausted", "deposits/72057594037927935.json", "deposit 100 again with counter at maximum and Q=100", "DepositCounterExhausted")
	add("absent", "immediate/settle.bin", "replace live slot with zero after Complete", "DepositMismatch")
	add("wrong opening", "immediate/direct.bin", "xor live slot low bit", "DepositMismatch")
	add("wrong vault", "receive.json", "set params[0] to unregistered 0x00000000000000000000000000000000000000ff", "HTTP 400")
	add("arbitrary key", "receive.json", "set params[1][0] to 0x"+h(zero), "HTTP 400")
	add("wrong nonce", "receive.json", "set depositNonce to 0x2", "HTTP 400")
	for _, field := range []string{"storageProof[0].key", "codeHash", "storageHash", "storageProof[0].value"} {
		add("bad "+field, "receive.json", "xor low bit of result."+field, "StateProof")
	}
	add("wrong block", "receive.json", "xor low bit of requested blockHash", "StateProof")
	add("wrong root", "receive.json", "xor low bit of independently authenticated stateRoot", "StateProof")
	add("offline handoff", "receive.json", "advance independent E to 5 while keeping epoch 3 packet", "EpochWindow")
	add("missing history", "payment.json", "omit sealed[1]", "unresolved")
	add("old signature", "payment.json", "replace certified head by epoch 1 signature at E=3", "unresolved")
	add("absent deposit alone", "payment.json", "supply only absence of the deposit slot", "unresolved")
	add("wrong caller", complete, "resume after step 1 from address ending a6 with empty slot", "BadPredecessor")
	add("replaced", "immediate/settle.bin", "overwrite caller slot with renewed/run-01.bin at E=5", "BadPredecessor")
	add("previous genesis", "transferred/epoch-1.uc", "E=1 and seal epoch=0 at window predicate", "EpochWindow")
	add("genesis", "transferred/epoch-1.uc", "E=1 and seal epoch=1 at window predicate", "accept")
	add("no sibling deletion", "left/settle.bin", "after paying other siblings set live slot to zero", "DepositMismatch")
	add("stale gap head", "immediate/gap-settle.bin", "xor low bit of stored head at c=1", "ChainMismatch")
	add("stale endpoint", "immediate/settle.bin", "advance c to 2 with no suffix", "StaleEndpoint")
	add("second deposit", "nonce-2/return.bin", "at the isolated slot check apply immediate verdict with slot 1 cleared and only slot 2 funded", "DepositMismatch")
	add("live payment", "custody.json", "read first after.live[0] from certified current buffer for "+h(v.eta), "paid")
	write("refusals", cases)
}
func rawSecret() []byte { return raw(nb.DepositIntentSecret(w.WalletKey, d, 1)) }
