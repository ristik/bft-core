package main

import (
	"fmt"
	nb "github.com/unicitynetwork/bft-core/reference/nativebridge"
	"math/big"
)

func accounting(n, c, m, q uint64) []byte { return join(num(n, 7), num(c, 6), num(m, 1), num(q, 18)) }
func snapshot(n, segment uint64, head hash, q uint64, slot hash, live []hash) doc {
	tags := new(big.Int)
	var ids []string
	for i, id := range live {
		ids = append(ids, h(id))
		tags.Or(tags, new(big.Int).Lsh(big.NewInt(int64(id[0]>>4)), uint(4*i)))
	}
	if ids == nil {
		ids = []string{}
	}
	return doc{"A": x(accounting(n, segment, uint64(len(live)), q)), "head": h(head), "deposit": h(slot), "tags": x(tags.FillBytes(make([]byte, 32))), "live": ids}
}

func custody(dep deposit, vs map[string]verdict) {
	var rows []doc
	// Expected state deltas are specified from the payout schedule, without running a verifier.
	for _, name := range []string{"immediate", "transferred"} {
		v := vs[name]
		for _, route := range []string{"direct", "recovered"} {
			for j := uint64(0); j <= 1; j++ {
				head := genesis()
				if j == 1 {
					head, _, _ = segment(0, head, v.eta, false)
				}
				before := snapshot(1, j, head, 100, dep.opening, nil)
				after := snapshot(1, j, head, 0, zero, []hash{v.eta})
				rows = append(rows, doc{"case": name, "route": route, "gaps": j, "before": before, "after": after, "payment": 100, "recipient": x(recipient[:]), "failedPayout": doc{"error": "PayoutFailed", "after": before, "payment": 0}, "secondAttempt": doc{"error": "AlreadyPaid", "after": after, "payment": 0}})
			}
		}
	}
	for _, order := range [][]string{{"left", "middle", "right"}, {"right", "middle", "left"}} {
		live := []hash{}
		var steps []doc
		q := uint64(100)
		for i, name := range order {
			v := vs[name]
			before := snapshot(1, 0, genesis(), q, dep.opening, live)
			q -= v.amount
			live = append(live, v.eta)
			after := snapshot(1, 0, genesis(), q, dep.opening, live)
			steps = append(steps, doc{"case": name, "route": []string{"direct", "recovered", "recovered"}[i], "before": before, "after": after, "payment": v.amount, "repeat": "AlreadyPaid"})
		}
		rows = append(rows, doc{"case": "siblings", "steps": steps})
	}
	id := vs["immediate"].eta
	archive, _, paidLog := segment(0, genesis(), id, true)
	later, _, laterLog := segment(1, archive, id, false)
	end, _, finalLog := segment(2, later, id, false)
	write("payment", doc{"eta": h(id), "genesis": h(genesis()), "sealed": []doc{{"j": 0, "ids": x(paidLog), "head": h(archive)}, {"j": 1, "ids": x(laterLog), "head": h(later)}, {"j": 2, "ids": x(finalLog), "head": h(end)}}, "certifiedHead": h(end), "certifiedIndex": 3, "result": "paid", "missingLink": "unresolved"})
	write("custody", rows)
}

func epochCases(s scenario) {
	var cases []doc
	current := s.certify(3)
	for _, epoch := range []uint64{1, 2, 3, 4} {
		replacements := s.certify(epoch)
		// The RSMT is identical. Replace only the named canonical UC.
		name := fmt.Sprintf("%s/epoch-%d.uc", s.name, epoch)
		put(name, replacements[0].UC)
		for i, op := range s.operations() {
			result := "accept"
			if epoch == 1 || epoch == 4 {
				result = "EpochWindow"
			}
			cases = append(cases, doc{"replaceUC": name, "at": op.name, "E": 3, "expect": result, "unchangedLeaf": h(nb.LeafValue(op.cd.TxHash, op.t))})
			if i == len(current)-1 && epoch == 1 && s.name == "left" {
				changed := append([]nb.InclusionProof(nil), current...)
				changed[i] = replacements[i]
				evidence, ends := s.encode(changed, false)
				put("unseen/return.bin", evidence)
				// Only the prefix succeeds. Expose the bad packet but no successor to it.
				write("unseen/trace", s.trace(evidence, ends, changed, s.issue(), caller, 3, "unseen"))
			}
		}
	}
	write(s.name+"/epochs", cases)
}

func vectors() {
	dep := funding(1, 1)
	second := funding(2, 1) // synthetic duplicate commitment
	maximum := funding(1<<56-1, 2)
	slotProof(dep)
	root := dep.root()
	root.burn("burn", alice)
	immediate := scenario{name: "immediate", dep: dep, levels: []*level{root}}
	transfer := dep.root()
	transfer.spend("transfer", alice, key(bob), nil)
	transfer.burn("after-transfer", bob)
	transferred := scenario{name: "transferred", dep: dep, levels: []*level{transfer}}
	parent := dep.root()
	inner, right := parent.split("split", 60)
	left, middle := inner.split("nested", 25)
	left.burn("left-burn", alice)
	middle.burn("middle-burn", alice)
	right.burn("right-burn", alice)
	var family []*source
	for _, l := range []*level{parent, inner, left, middle, right} {
		family = append(family, l.ops...)
	}
	a := scenario{"left", dep, []*level{parent, inner, left}, family}
	m := scenario{"middle", dep, []*level{parent, inner, middle}, family}
	r := scenario{"right", dep, []*level{parent, right}, family}
	vs := map[string]verdict{}
	for _, s := range []scenario{immediate, transferred, a, m, r} {
		vs[s.name] = s.export(true)
	}
	for _, d2 := range []deposit{second, maximum} {
		l := d2.root()
		l.burn("burn", alice)
		s := scenario{name: fmt.Sprintf("nonce-%d", d2.n), dep: d2, levels: []*level{l}}
		s.export(false)
	}
	custody(dep, vs)
	epochCases(transferred)
	epochCases(a)
	for _, variant := range []struct {
		name  string
		who   addr
		epoch uint64
	}{{"competitor", address(0xa6), 3}, {"renewed", caller, 5}} {
		p := immediate.certify(variant.epoch)
		evidence, ends := immediate.encode(p, false)
		put(variant.name+"/return.bin", evidence)
		write(variant.name+"/trace", immediate.trace(evidence, ends, p, immediate.issue(), variant.who, variant.epoch, variant.name))
	}
	refusals(dep, vs["immediate"])
	write("schedules", []doc{
		{"case": "complete then direct", "calls": []string{"immediate/run-01", "immediate/run-02", "immediate/direct", "immediate/settle"}, "outcomes": []string{"Progress", "Complete", "Paid", "AlreadyPaid"}, "payment": 100},
		{"case": "complete then recovered", "calls": []string{"immediate/run-01", "immediate/run-02", "immediate/settle", "immediate/direct"}, "outcomes": []string{"Progress", "Complete", "Paid", "AlreadyPaid"}, "payment": 100},
		{"case": "competing callers", "calls": []string{"immediate/run-01", "competitor/run-01", "competitor/run-02", "immediate/run-02", "competitor/settle", "immediate/settle"}, "outcomes": []string{"Progress", "Progress", "Complete", "Complete", "Paid", "AlreadyPaid"}, "payment": 100},
		{"case": "restore after two handoffs", "calls": []string{"immediate/run-01", "restore E=5", "immediate/run-02", "immediate/settle"}, "outcomes": []string{"Progress", "unchanged", "Complete", "Paid"}, "payment": 100},
		{"case": "replace and retry", "calls": []string{"immediate/run-01", "restore E=5", "renewed/run-01", "immediate/run-02", "renewed/run-02", "renewed/settle"}, "outcomes": []string{"Progress", "unchanged", "Progress", "BadPredecessor", "Complete", "Paid"}, "payment": 100},
		{"case": "refresh before second payment", "calls": []string{"immediate/direct", "restore E=5", "renewed/run-01", "renewed/run-02", "renewed/settle"}, "outcomes": []string{"Paid", "unchanged", "Progress", "Complete", "AlreadyPaid"}, "payment": 100},
	})
}
