package vrschema

// CertifiedClock uses ordinary certified progress and UC time, never an EVM block
// number, local timestamp or nominal conversion between the two axes.
type CertifiedClock struct {
	Progress, UCTime uint64
}

func (c *CertifiedClock) advance(p CertifiedClock) {
	c.Progress = max(c.Progress, p.Progress)
	c.UCTime = max(c.UCTime, p.UCTime)
}

// ElectionInterval is the pair returned by maxElectionInterval.
type ElectionInterval struct {
	Rounds, UCSeconds uint64
}

// Due compares elapsed values to avoid wrapping a near-uint64 anchor.
func (i ElectionInterval) Due(start, now CertifiedClock) bool {
	return now.Progress >= start.Progress && now.UCTime >= start.UCTime &&
		now.Progress-start.Progress >= i.Rounds && now.UCTime-start.UCTime >= i.UCSeconds
}

// Overdue is the watchdog/mandatory ForceRemove predicate. The two lifetimes
// extend the strict progress deadline only. The UC time floor is inclusive.
func (i ElectionInterval) Overdue(start, now CertifiedClock) bool {
	return i.Due(start, now) && now.Progress-start.Progress-i.Rounds > 2*Lifetime
}
