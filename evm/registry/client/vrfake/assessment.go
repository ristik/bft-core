package vrfake

import vrword "github.com/unicitynetwork/bft-core/core/encoding/word"

// Assessment encodes the lastAssessment() answer of a governed registry: one evaluation of five validators of weight 1 by attempt, at
// progress and ucTime, with the mode (0 Hold, 1 Routine, 2 EmergencyRepair), the vote samples and the weight of the collectors that had
// enough of them. No members are counted.
func Assessment(attempt, progress, ucTime, mode, samples, collectorWeight uint64) []byte {
	const n = 5
	u := vrword.U64
	a := make([]vrword.Word, 21+n)
	a[0], a[3], a[4], a[9], a[19], a[20] = u(attempt), u(progress), u(ucTime), u(mode), u(20*32), u(n)
	e := make([]vrword.Word, 15+n*10)
	e[5], e[9], e[10], e[11], e[13], e[14] = u(1), u(n), u(samples), u(collectorWeight), u(14*32), u(n)
	evidence := vrword.Encode(e...)
	domain, offset := vrword.Keccak([]byte("unicity.vr.evidence.v1")), u(64)
	a[7] = vrword.Keccak(domain[:], offset[:], evidence)
	seats := make([]vrword.Word, 1+n*11)
	seats[0] = u(n)
	eAt := 160 + uint64(len(a))*32
	seatsAt := eAt + uint64(len(evidence))
	out := vrword.Encode(u(1), u(160), u(eAt), u(seatsAt), u(seatsAt+uint64(len(seats))*32))
	out = append(out, vrword.Encode(a...)...)
	out = append(out, evidence...)
	out = append(out, vrword.Encode(seats...)...)
	return append(out, vrword.Encode(u(128), u(160), u(0), u(0), u(0), u(0))...)
}
