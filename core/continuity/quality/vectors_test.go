package quality

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-go-base/types"
)

const vectorDir = "../testdata/validator_quality"

type fixtureSeat struct{ ID, Weight string }
type fixtureBinding struct{ ID, RootNodeID, RootKey, EVMNodeID, EVMKey string }
type fixtureEvent struct {
	Kind, RootEpoch, ShardEpoch, Round, Leader, MissedLeader, NextLeader, EVMLeader, Resolution string
	Voters                                                                                      []string
}
type fixtureAuth struct {
	SealRound, RootEpoch, AuthorizedEpoch, AuthorizedRound, Origin string
	TR, Previous, Current                                          *string
}
type fixtureInput struct {
	ID, Network   string
	Old           []fixtureSeat
	Bindings      []fixtureBinding
	History       []fixtureEvent
	Authorization fixtureAuth
	Context       struct {
		PreviousSeats []fixtureSeat
		Scheduler     string
		Counters      [7]string
	}
}
type fixtureExpectation struct {
	Stage, Error                                                                                                                                                string
	AssignmentPreimage, AssignmentDigest, Service, LeaderDigest, Previous, Current, PreviousHash, CurrentHash, Pair, StatHash, TR, TRHash, RestoredLeaderDigest string
	Evidence                                                                                                                                                    struct {
		Profile, RootEpoch, ShardEpoch, ObservationRound, AssignmentDigest, N, Samples, CollectorWeight, Counted string
		Rows                                                                                                     []struct{ Inclusions, LowerNum, LowerDen, UpperNum, UpperDen, RootTurns, RootSuccesses, NextCollectorWeight, EVMTurns, EVMSuccesses string }
	}
	// What the election makes of the evidence. The contracts and the execution client check it in full.
	Assessment struct{ Mode, Healthy, Poor, Silent, Unmeasured string }
}
type vector struct {
	Input  json.RawMessage
	Expect fixtureExpectation
}

func unhexFixture(t *testing.T, s string) []byte {
	t.Helper()
	require.True(t, strings.HasPrefix(s, "0x"))
	require.Equal(t, strings.ToLower(s), s)
	b, err := hex.DecodeString(s[2:])
	require.NoError(t, err)
	return b
}
func number(t *testing.T, s string) uint64 {
	t.Helper()
	v, err := strconv.ParseUint(s, 10, 64)
	require.NoError(t, err)
	require.Equal(t, strconv.FormatUint(v, 10), s)
	return v
}
func intStrings(t *testing.T, raw []string) []uint64 {
	t.Helper()
	out := make([]uint64, len(raw))
	for i, s := range raw {
		out[i] = number(t, s)
	}
	return out
}
func hashString(b []byte) string { h := sha256.Sum256(b); return "0x" + hex.EncodeToString(h[:]) }

func loadCorpus(t *testing.T) []vector {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(vectorDir, name))
		require.NoError(t, err)
		require.Equal(t, byte('\n'), b[len(b)-1])
		return b
	}
	source, vectors, manifest := read("cases.json"), read("vectors.json"), read("manifest.json")
	require.Equal(t, "0xab0a13f3110e362848aeb9c1b736f546a95afdeac5613e883c30f631b4fa928c", hashString(manifest))
	var m struct{ Schema, Paper, ModelCommit, SourceSha256, VectorsSha256, Count string }
	require.NoError(t, json.Unmarshal(manifest, &m))
	require.Equal(t, "validator-quality/1", m.Schema)
	require.Equal(t, "59cdba6", m.Paper)
	require.Equal(t, "1b003bee6e4cebcae285c5eb6b03753ef87c50c9", m.ModelCommit)
	require.Equal(t, hashString(source), m.SourceSha256)
	require.Equal(t, hashString(vectors), m.VectorsSha256)
	var inputs struct {
		Schema, Paper string
		Cases         []json.RawMessage
	}
	var outputs struct {
		Schema, Paper string
		Cases         []vector
	}
	require.NoError(t, json.Unmarshal(source, &inputs))
	require.NoError(t, json.Unmarshal(vectors, &outputs))
	require.Equal(t, m.Schema, inputs.Schema)
	require.Equal(t, m.Schema, outputs.Schema)
	require.Equal(t, m.Paper, inputs.Paper)
	require.Equal(t, m.Paper, outputs.Paper)
	require.Len(t, outputs.Cases, len(inputs.Cases))
	require.Equal(t, uint64(len(inputs.Cases)), number(t, m.Count))
	lastID := ""
	for i, c := range outputs.Cases {
		require.Equal(t, string(inputs.Cases[i]), string(c.Input), "input bytes must be identical")
		var f fixtureInput
		require.NoError(t, json.Unmarshal(c.Input, &f))
		require.Greater(t, f.ID, lastID)
		lastID = f.ID
	}
	return outputs.Cases
}

func fixtureMembers(t *testing.T, seats []fixtureSeat, bindings []fixtureBinding) []continuity.Member {
	t.Helper()
	lookup := map[string]fixtureBinding{}
	for _, b := range bindings {
		lookup[b.ID] = b
	}
	members := make([]continuity.Member, len(seats))
	for i, s := range seats {
		b, ok := lookup[s.ID]
		require.True(t, ok)
		m := &members[i]
		binary.BigEndian.PutUint64(m.ID[24:], number(t, s.ID))
		m.Weight = number(t, s.Weight)
		m.RootNodeID, m.EVMNodeID = b.RootNodeID, b.EVMNodeID
		m.RootKey, m.EVMKey = unhexFixture(t, b.RootKey), unhexFixture(t, b.EVMKey)
	}
	return members
}

func fixtureAssignment(t *testing.T, seats []fixtureSeat, bindings []fixtureBinding) *Assignment {
	t.Helper()
	a, err := NewAssignment(fixtureMembers(t, seats, bindings))
	require.NoError(t, err)
	return a
}

type replayed struct {
	state             *State
	pair              *Pair
	previous, current RecordContext
	lastRound         uint64
	ordinary          bool
}

func replayFixture(t *testing.T, f fixtureInput) replayed {
	t.Helper()
	profile := TestProfile
	if f.Network == "main" {
		profile = MainProfile
	}
	old := fixtureAssignment(t, f.Old, f.Bindings)
	a := old
	if len(f.Context.PreviousSeats) > 0 {
		a = fixtureAssignment(t, f.Context.PreviousSeats, f.Bindings)
	}
	first := f.History[0]
	require.Equal(t, "genesis", first.Kind)
	epoch, shard := number(t, first.RootEpoch), number(t, first.ShardEpoch)
	state, err := NewState(profile, epoch, a)
	require.NoError(t, err)
	init := Record{Summary: state.Summary(shard, 0)}
	bytes_, err := EncodePair(init, init)
	require.NoError(t, err)
	pair, err := DecodePair(bytes_)
	require.NoError(t, err)
	ctx := RecordContext{Profile: profile, RootEpoch: epoch, ShardEpoch: shard, Assignment: a}
	r := replayed{state: state, pair: pair, previous: ctx, current: ctx, lastRound: number(t, first.Round)}
	var counters [7]uint64
	for i, s := range f.Context.Counters {
		counters[i] = number(t, s)
	}
	for i, e := range f.History[1:] {
		switch e.Kind {
		case "ordinary":
			applyFixtureEvent(t, &r, e)
			if e.Resolution == string(Block) || e.Resolution == string(Timeout) || e.Resolution == string(Impossible) {
				s := r.state.Summary(number(t, e.ShardEpoch), number(t, e.Round))
				prev := r.pair.PreviousBytes()
				raw, err := EncodePair(r.pair.Previous(), Record{Counters: counters, Summary: s})
				require.NoError(t, err)
				r.pair, err = DecodePair(raw)
				require.NoError(t, err)
				require.Equal(t, prev, r.pair.PreviousBytes())
				r.current = RecordContext{Profile: profile, RootEpoch: s.RootEpoch, ShardEpoch: s.ShardEpoch, ObservationRound: s.ObservationRound, Assignment: r.state.assignment}
			}
		case "reset":
			oldCurrent := r.pair.CurrentBytes()
			oldPrevious := r.pair.PreviousBytes()
			oldCounters := r.pair.Current().Counters
			newEpoch, newShard := number(t, e.RootEpoch), number(t, e.ShardEpoch)
			changed := newShard != r.current.ShardEpoch
			r.state, err = r.state.Reset(profile, newEpoch, old, false)
			require.NoError(t, err)
			r.pair, err = r.pair.ResetSummary(r.state.Summary(newShard, 0))
			require.NoError(t, err)
			if changed {
				r.previous = r.current
				require.Equal(t, oldCurrent, r.pair.PreviousBytes())
				require.Zero(t, r.pair.Current().Counters)
			} else {
				require.Equal(t, oldPrevious, r.pair.PreviousBytes())
				require.Equal(t, oldCounters, r.pair.Current().Counters)
			}
			r.current = RecordContext{Profile: profile, RootEpoch: newEpoch, ShardEpoch: newShard, Assignment: old}
			r.lastRound, r.ordinary = number(t, e.Round), false
		case "repeat", "suffix", "anchor":
			// These do not call either observation transition or change the
			// authorizing record. Unlike a resolution they preserve bytes.
		default:
			t.Fatalf("unexpected event %q", e.Kind)
		}
		// Restart the live service state repeatedly during these random
		// traces, independently of the current pair's issuance.
		if i%37 == 0 {
			encoded := r.state.Encode()
			r.state, err = DecodeState(encoded, profile, r.state.rootEpoch, r.state.assignment)
			require.NoError(t, err)
			require.Equal(t, encoded, r.state.Encode())
		}
	}
	return r
}

var healthOutput = flag.String("fixture-health-output", "", "write final validator health for the shared fixture generator")

// TestGenerateFixtureHealth supplies just the leader health bytes. The Python
// model still derives the measurements and encodes the rest of the service.
func TestGenerateFixtureHealth(t *testing.T) {
	if *healthOutput == "" {
		t.Skip("only used by validator_quality/generate.py")
	}
	raw, err := os.ReadFile(filepath.Join(vectorDir, "cases.json"))
	require.NoError(t, err)
	var source struct{ Cases []fixtureInput }
	require.NoError(t, json.Unmarshal(raw, &source))
	health := make(map[string]string, len(source.Cases))
	for _, f := range source.Cases {
		if f.ID == "codec-cross-role-node" {
			continue // Invalid assignment: no service state to replay.
		}
		r := replayFixture(t, f)
		health[f.ID] = hex.EncodeToString(r.state.encodeHealth())
	}
	data, err := json.Marshal(health)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(*healthOutput, data, 0600))
}

func applyFixtureEvent(t *testing.T, r *replayed, e fixtureEvent) {
	t.Helper()
	epoch := number(t, e.RootEpoch)
	require.NoError(t, r.state.ApplyOrdinary(OrdinaryChild{ParentRound: r.lastRound, ChildRound: number(t, e.Round), ParentEpoch: r.state.rootEpoch, ChildEpoch: epoch, ParentOrdinary: r.ordinary, Leader: number(t, e.Leader), MissedLeader: number(t, e.MissedLeader), NextCollector: number(t, e.NextLeader), ParentVoters: intStrings(t, e.Voters)}))
	require.NoError(t, r.state.ApplyEVMResolution(Resolution(e.Resolution), number(t, e.EVMLeader), number(t, e.EVMLeader)))
	r.lastRound, r.ordinary = number(t, e.Round), true
}

func nativeTR(t *testing.T, f fixtureInput, stat [32]byte, encode func(TechnicalRecord) ([]byte, error)) []byte {
	t.Helper()
	var leader string
	for _, b := range f.Bindings {
		if b.ID == f.Old[0].ID {
			leader = b.EVMNodeID
		}
	}
	tr := TechnicalRecord{Round: number(t, f.Authorization.AuthorizedRound), Epoch: number(t, f.Authorization.AuthorizedEpoch), Leader: leader, StatHash: stat}
	raw, err := encode(tr)
	require.NoError(t, err)
	return raw
}

// RunSharedQualityVectors uses the actual certification TR encoder supplied by
// the external test package, while retaining access to the private replay state.
// copyRecord decodes and encodes a record as the root node stores and transfers it.
func RunSharedQualityVectors(t *testing.T, encodeTR func(TechnicalRecord) ([]byte, error), copyRecord func([]byte) ([]byte, error)) {
	t.Helper()
	for _, v := range loadCorpus(t) {
		var f fixtureInput
		require.NoError(t, json.Unmarshal(v.Input, &f))
		ex := v.Expect
		t.Run(f.ID, func(t *testing.T) {
			if f.ID == "codec-cross-role-node" {
				require.Equal(t, "context", ex.Stage)
				require.Equal(t, "bounds", ex.Error)
				members := fixtureMembers(t, f.Old, f.Bindings)
				_, err := NewAssignment(members)
				require.ErrorIs(t, err, ErrBounds)
				rows := make([][]any, len(members))
				for i, m := range members {
					rows[i] = []any{m.ID[:], []byte(m.RootNodeID), m.RootKey, []byte(m.EVMNodeID), m.EVMKey, m.Weight}
				}
				raw, err := types.Cbor.Marshal(rows)
				require.NoError(t, err)
				_, err = DecodeAssignment(raw)
				require.ErrorIs(t, err, ErrBounds)
				return
			}
			r := replayFixture(t, f)
			a, b := r.pair.PreviousBytes(), r.pair.CurrentBytes()
			if f.Authorization.Previous != nil {
				a = unhexFixture(t, *f.Authorization.Previous)
			}
			if f.Authorization.Current != nil {
				b = unhexFixture(t, *f.Authorization.Current)
			}
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(a)))
			frame = append(frame, a...)
			frame = append(frame, b...)
			tr := nativeTR(t, f, sha256.Sum256(frame[2:]), encodeTR)
			// A witness override must leave the UC and origin commitments intact.
			trHash := sha256.Sum256(tr)
			if f.Authorization.TR != nil {
				tr = unhexFixture(t, *f.Authorization.TR)
			}
			calls := 0
			pair, err := VerifyPair(frame, tr, trHash, &trHash, func(got TechnicalRecord) (PairContext, error) {
				calls++
				require.Equal(t, number(t, f.Authorization.AuthorizedRound), got.Round)
				return PairContext{Previous: r.previous, Current: r.current, SealRound: number(t, f.Authorization.SealRound), Genesis: len(f.History) == 1}, nil
			})
			// Continuity verdicts are downstream of the codec; these cases
			// still require the complete accepted measurement and pair bytes.
			if ex.Stage != "accept" && ex.Stage != "forward" && ex.Stage != "reverse" {
				var stage *StageError
				require.ErrorAs(t, err, &stage)
				require.Equal(t, ex.Stage, stage.Stage)
				require.ErrorIs(t, err, map[string]error{"length": ErrLength, "canonical": ErrCanonical, "bounds": ErrBounds, "missing": ErrMissing, "mismatch": ErrMismatch, "stale": ErrStale}[ex.Error])
				require.Nil(t, pair)
				if ex.Stage == "frame" || ex.Stage == "record" || ex.Stage == "statHash" || ex.Stage == "trHash" {
					require.Zero(t, calls)
				}
				return
			}
			require.NoError(t, err)
			require.Equal(t, 1, calls)
			require.Equal(t, unhexFixture(t, ex.AssignmentPreimage), r.state.assignment.Preimage())
			require.Equal(t, ex.AssignmentDigest, hashString(r.state.assignment.Preimage()))
			// Decode the independent producer's exact assignment bytes too.
			decoded, err := DecodeAssignment(unhexFixture(t, ex.AssignmentPreimage))
			require.NoError(t, err)
			require.Equal(t, r.state.assignment.Digest(), decoded.Digest())
			require.True(t, bytes.Equal(unhexFixture(t, ex.Service), r.state.Encode()), "service encoding differs from independent reference")
			require.Equal(t, ex.PreviousHash, hashString(a))
			require.Equal(t, ex.CurrentHash, hashString(b))
			require.Equal(t, ex.StatHash, hashString(frame[2:]))
			require.Equal(t, ex.TRHash, hashString(tr))
			for _, item := range []struct {
				want string
				got  []byte
			}{{ex.Previous, a}, {ex.Current, b}, {ex.Pair, pair.Bytes()}, {ex.TR, tr}} {
				require.True(t, bytes.Equal(unhexFixture(t, item.want), item.got), "canonical encoded bytes differ")
			}
			digest, err := r.state.LeaderDigest(unhexFixture(t, f.Context.Scheduler))
			require.NoError(t, err)
			require.Equal(t, ex.LeaderDigest, "0x"+hex.EncodeToString(digest[:]))
			restored, err := DecodeState(unhexFixture(t, ex.Service), r.state.profile, r.state.rootEpoch, decoded)
			require.NoError(t, err)
			digest, err = restored.LeaderDigest(unhexFixture(t, f.Context.Scheduler))
			require.NoError(t, err)
			require.Equal(t, ex.RestoredLeaderDigest, "0x"+hex.EncodeToString(digest[:]))
			longest := false
			for _, record := range [][]byte{a, b} {
				stored, err := copyRecord(record)
				require.NoError(t, err)
				require.Equal(t, record, stored)
				longest = longest || len(record) == MaxRecordBytes
			}
			require.Equal(t, strings.HasSuffix(f.ID, "-16-random"), longest)
			s := pair.Current().Summary
			healthy, _ := s.serving(r.state.assignment)
			require.Equal(t, number(t, ex.Assessment.Healthy), uint64(healthy))
			require.Equal(t, ex.Assessment.Mode == "Hold", 2*r.state.assignment.maskWeights()(healthy) <= r.state.assignment.total && s.Counted == 0)
			ev := ex.Evidence
			require.Equal(t, number(t, ev.Profile), uint64(s.Profile))
			require.Equal(t, number(t, ev.RootEpoch), s.RootEpoch)
			require.Equal(t, number(t, ev.ShardEpoch), s.ShardEpoch)
			require.Equal(t, number(t, ev.ObservationRound), s.ObservationRound)
			require.Equal(t, number(t, ev.Samples), uint64(s.Samples))
			require.Equal(t, number(t, ev.CollectorWeight), s.CollectorWeight)
			require.Equal(t, number(t, ev.Counted), uint64(s.Counted))
			require.Len(t, s.Rows, len(ev.Rows))
			for i, w := range ev.Rows {
				row := s.Rows[i]
				require.Equal(t, []uint64{number(t, w.Inclusions), number(t, w.LowerNum), number(t, w.LowerDen), number(t, w.UpperNum), number(t, w.UpperDen), number(t, w.RootTurns), number(t, w.RootSuccesses), number(t, w.NextCollectorWeight), number(t, w.EVMTurns), number(t, w.EVMSuccesses)}, []uint64{uint64(row.Inclusions), uint64(row.Lower.Num), uint64(row.Lower.Den), uint64(row.Upper.Num), uint64(row.Upper.Den), uint64(row.RootTurns), uint64(row.RootSuccesses), uint64(row.NextCollectorWeight), uint64(row.EVMTurns), uint64(row.EVMSuccesses)})
			}
		})
	}
}

func TestForksDoNotMutateParentOrSibling(t *testing.T) {
	forks := make(map[string]struct {
		f fixtureInput
		e fixtureExpectation
	})
	for _, v := range loadCorpus(t) {
		var f fixtureInput
		require.NoError(t, json.Unmarshal(v.Input, &f))
		if strings.HasPrefix(f.ID, "fork-") {
			forks[f.ID] = struct {
				f fixtureInput
				e fixtureExpectation
			}{f, v.Expect}
		}
	}
	a, b := forks["fork-a"], forks["fork-b"]
	prefix := a.f
	prefix.History = prefix.History[:len(prefix.History)-1]
	require.Equal(t, prefix.History, b.f.History[:len(b.f.History)-1])
	parent := replayFixture(t, prefix)
	before := parent.state.Encode()
	branchA, branchB := parent, parent
	branchA.state = parent.state.Clone()
	branchB.state = parent.state.Clone()
	applyFixtureEvent(t, &branchA, a.f.History[len(a.f.History)-1])
	require.Equal(t, before, parent.state.Encode())
	require.Equal(t, before, branchB.state.Encode())
	encodedA := branchA.state.Encode()
	applyFixtureEvent(t, &branchB, b.f.History[len(b.f.History)-1])
	require.Equal(t, before, parent.state.Encode())
	require.Equal(t, encodedA, branchA.state.Encode())
	require.Equal(t, unhexFixture(t, a.e.Service), encodedA)
	require.Equal(t, unhexFixture(t, b.e.Service), branchB.state.Encode())
	require.NotEqual(t, encodedA, branchB.state.Encode())
}
