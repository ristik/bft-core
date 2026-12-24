package quality

// CountedMembers decides whether committee changes may go on although members
// healthy on all duties don't hold a strict majority of the weight. A missed
// root turn may be the fault of the next collector, so it looks for one group
// of collectors within the fault allowance that explains the failures.
//
// The result has bit i for the member at index i, in ascending staking ID
// order. It names the members counted without the first such group. It is zero
// if the healthy members suffice, if no group explains the failures and if
// observations are missing; in the last two cases changes pause.
//
// sum must be this state's own summary. The service classes don't change.
func (s *State) CountedMembers(sum Summary) uint16 {
	a := s.assignment
	n := a.Size()
	l, q, _ := s.profile.limits()
	fault := (a.total - 1) / 3
	// Without a full vote window and a majority of collectors with enough
	// samples nobody's votes are measured, so no member can count.
	if int(sum.Samples) != n*l || 2*sum.CollectorWeight <= a.total {
		return 0
	}
	var healthy, eligible uint16
	for i, row := range sum.Rows {
		turns, successes := int(row.RootTurns), int(row.RootSuccesses)
		poor := turns-successes >= q && 2*successes <= turns && uint64(row.NextCollectorWeight) > fault
		if poor || 8*uint32(row.Lower.Num) < 7*uint32(row.Lower.Den) || !goodDuty(int(row.EVMTurns), int(row.EVMSuccesses), q) {
			continue
		}
		eligible |= 1 << i
		if goodDuty(turns, successes, q) {
			healthy |= 1 << i
		}
	}
	weight := a.maskWeights()
	if 2*weight(healthy) > a.total {
		return 0
	}

	// Turns and misses of each member in the newest window, by next collector.
	var turns, misses [MaxMembers][MaxMembers]int
	for i := range n {
		root := s.turns[i].root
		for _, t := range root[max(0, len(root)-l):] {
			turns[i][t.nextCollector]++
			if !t.success {
				misses[i][t.nextCollector]++
			}
		}
	}
	for group := uint32(1); group < 1<<n; group++ {
		b := uint16(group)
		if weight(b) > fault || 2*weight(eligible&^b) <= a.total {
			continue
		}
		var counted uint16
		var inTurns, inMisses, outTurns, outMisses int
		for i := range n {
			if (eligible&^b)&(1<<i) == 0 {
				continue
			}
			var ti, mi, to, mo int
			for j := range n {
				if b&(1<<j) != 0 {
					ti += turns[i][j]
					mi += misses[i][j]
				} else {
					to += turns[i][j]
					mo += misses[i][j]
				}
			}
			if to < q {
				older := s.turns[i].root
				older = older[:max(0, len(older)-l)]
				for k := len(older) - 1; k >= 0 && to < q; k-- {
					if b&(1<<older[k].nextCollector) != 0 {
						continue
					}
					to++
					if !older[k].success {
						mo++
					}
				}
			}
			if !goodDuty(to, to-mo, q) {
				continue
			}
			counted |= 1 << i
			if healthy&(1<<i) == 0 {
				inTurns, inMisses, outTurns, outMisses = inTurns+ti, inMisses+mi, outTurns+to, outMisses+mo
			}
		}
		// The pooled failure rate inside the group must be at least three
		// times the rate outside it. Each total is at most 1024.
		if 2*weight(counted) > a.total && inMisses*outTurns >= 3*outMisses*inTurns {
			return counted
		}
	}
	return 0
}

// goodDuty requires at least minimum scored turns and success in 7/8 of them.
func goodDuty(turns, successes, minimum int) bool {
	return turns >= minimum && 8*successes >= 7*turns
}

// maskWeights returns the weight of any set of members from two small tables.
func (a *Assignment) maskWeights() func(uint16) uint64 {
	var low, high [256]uint64
	for m := 1; m < 256; m++ {
		for i, w := range a.weights {
			if i < 8 && m&(1<<i) != 0 {
				low[m] += w
			} else if i >= 8 && m&(1<<(i-8)) != 0 {
				high[m] += w
			}
		}
	}
	return func(m uint16) uint64 { return low[m&0xff] + high[m>>8] }
}
