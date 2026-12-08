package checkpoint_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-go-base/types"
)

func longest() checkpoint.Descriptor {
	return checkpoint.Descriptor{Network: math.MaxUint16, PreviousEntryID: rep32(1), OldEpoch: math.MaxUint64 - 1, NextEpoch: math.MaxUint64,
		OrderedRound: math.MaxUint64 - 3, ActivationRound: math.MaxUint64, RecordID: rep32(2), HandoffRoot: rep32(3), Partition: math.MaxUint32 - 2,
		ShardID: append(rep(0xff), 0x80), ShardConfHash: rep32(4), ShardRound: math.MaxUint64, BlockHash: rep32(5), StateRoot: rep32(6), Timestamp: math.MaxUint64}
}

func TestLongestDescriptorIsTheBound(t *testing.T) {
	raw, err := longest().Encode()
	require.NoError(t, err)
	require.Len(t, raw, checkpoint.MaxBytes)
	back, err := checkpoint.Decode(raw)
	require.NoError(t, err)
	require.Equal(t, longest(), back)
}

func TestEveryDescriptorByteMatters(t *testing.T) {
	f := newFixture(t)
	raw := f.evidence.Descriptor
	for i := range raw {
		for bit := 0; bit < 8; bit++ {
			bad := bytes.Clone(raw)
			bad[i] ^= 1 << bit
			d, err := checkpoint.Decode(bad)
			if err != nil {
				continue
			}
			again, err := d.Encode()
			require.NoError(t, err)
			require.Equal(t, bad, again, "an accepted encoding is the only one of its value")
			_, err = checkpoint.Open(checkpoint.Checkpoint, f.entry, bad)
			require.ErrorIs(t, err, checkpoint.ErrEntry)
		}
	}
	for n := range raw {
		_, err := checkpoint.Decode(raw[:n])
		require.ErrorIs(t, err, checkpoint.ErrEncoding, "truncated to %d bytes", n)
	}
}

func FuzzDecode(f *testing.F) {
	raw, _ := longest().Encode()
	f.Add(raw)
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, err := checkpoint.Decode(raw)
		if err != nil {
			return
		}
		again, err := d.Encode()
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("accepted %x, encodes as %x (%v)", raw, again, err)
		}
	})
}

// A descriptor that cannot be encoded has to be known before the handoff is ordered, so New refuses every state it could not describe.
func TestNewRefusesAStateWithoutADescriptor(t *testing.T) {
	f := newFixture(t)
	for name, c := range map[string]struct {
		record func(*handoffstate.OrderedHandoffRecord)
		ir     func(*types.InputRecord)
		want   error
	}{
		"a quiet round has no block":   {ir: func(ir *types.InputRecord) { ir.BlockHash, ir.Hash = nil, ir.PreviousHash }, want: checkpoint.ErrLength},
		"a state root of 31 bytes":     {ir: func(ir *types.InputRecord) { ir.Hash = ir.Hash[:31] }, want: checkpoint.ErrLength},
		"a block hash of 33 bytes":     {ir: func(ir *types.InputRecord) { ir.BlockHash = append(ir.BlockHash, 0) }, want: checkpoint.ErrLength},
		"the genesis input record":     {ir: func(ir *types.InputRecord) { ir.RoundNumber, ir.Timestamp = 0, 0 }, want: checkpoint.ErrValue},
		"a record that is not H":       {record: func(r *handoffstate.OrderedHandoffRecord) { r.Kind = "freeze" }, want: checkpoint.ErrValue},
		"no round left for the suffix": {record: func(r *handoffstate.OrderedHandoffRecord) { r.ActivationRound = r.OrderedRound + 2 }, want: checkpoint.ErrValue},
	} {
		t.Run(name, func(t *testing.T) {
			record, ir := f.record, *f.evidence.InputRecord
			ir.BlockHash, ir.Hash = bytes.Clone(ir.BlockHash), bytes.Clone(ir.Hash)
			if c.record != nil {
				c.record(&record)
			}
			if c.ir != nil {
				c.ir(&ir)
				// Generic input-record shape validation alone does not guarantee checkpoint encodability.
				require.NoError(t, ir.IsValid())
			}
			_, err := checkpoint.New(f.desc.PreviousEntryID, record, f.root, evmPartition, types.ShardID{}, f.desc.ShardConfHash[:], &ir)
			require.ErrorIs(t, err, c.want)
		})
	}
}

func TestVerifyFromTheEntryToTheBlock(t *testing.T) {
	for name, o := range map[string]options{"scheme 1": {}, "scheme 2": {scheme2: true}, "a shard path with a step": {scheme2: true, sharded: true}} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureOf(t, o)
			v, err := checkpoint.Verify(f.trust(), f.evidence)
			require.NoError(t, err)
			require.Equal(t, checkpoint.Verified{Descriptor: f.desc, EntryID: entryID(t, f.entry), CommitSealRound: f.ordered, BlockNumber: blockNumber, BlockTime: blockTime}, v)

			// another valid proof of the same H: sealed by a later round of the empty suffix, at a later time, by another quorum
			other := f.evidence
			other.Commit.CommitQC = f.commitQC(t, nil, f.ordered+5, certifiedAt+30, f.members[1:]...)
			other.Commit.Endorsement = f.commitQC(t, f.entry, f.ordered+6, certifiedAt+31, f.members[:3]...)
			entry := *f.entry
			entry.Signatures = nil
			trust := f.trust()
			trust.Entry = sign(t, &entry, f.members[1:]...)
			w, err := checkpoint.Verify(trust, other)
			require.NoError(t, err)
			require.Equal(t, v.Descriptor, w.Descriptor)
			require.Equal(t, v.EntryID, w.EntryID)
			require.EqualValues(t, f.ordered+5, w.CommitSealRound)
		})
	}
}

// Nothing missing from the evidence makes the verifier panic or accept.
func TestVerifyRefusesMissingParts(t *testing.T) {
	for name, remove := range map[string]func(*checkpoint.Evidence){
		"everything":         func(e *checkpoint.Evidence) { *e = checkpoint.Evidence{Descriptor: e.Descriptor} },
		"certificate fields": func(e *checkpoint.Evidence) { e.Commit.CommitQC = &rctypes.QuorumCert{} },
		"control path":       func(e *checkpoint.Evidence) { e.Commit.ControlPath = nil },
		"endorsement":        func(e *checkpoint.Evidence) { e.Commit.Endorsement = nil },
		"shard path":         func(e *checkpoint.Evidence) { e.ShardTree = types.ShardTreeCertificate{} },
		"technical record":   func(e *checkpoint.Evidence) { e.TRHash = nil },
		"a validator":        func(e *checkpoint.Evidence) { e.Config.Validators = []*types.NodeInfo{nil} },
		"header":             func(e *checkpoint.Evidence) { e.Header = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			remove(&f.evidence)
			_, err := checkpoint.Verify(f.trust(), f.evidence)
			require.ErrorIs(t, err, checkpoint.ErrEvidence)
		})
	}
}

func TestVerifyRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*testing.T, *fixture, *checkpoint.Trust, *checkpoint.Evidence)
		want   error
	}{
		"a chain with the intent-summary profile": {func(_ *testing.T, _ *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) {
			tr.Profile = checkpoint.IntentSummary
		}, checkpoint.ErrProfile},
		"an outgoing epoch without endorsements": {func(_ *testing.T, _ *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) { tr.Signing.UTB = false }, checkpoint.ErrProfile},
		"an outgoing epoch with committing-vote endorsements": {func(_ *testing.T, _ *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) {
			tr.Signing.UTBFinal = false
		}, checkpoint.ErrProfile},
		"an entry below the quorum": {func(t *testing.T, f *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) {
			e := *f.entry
			e.Signatures = nil
			tr.Entry = sign(t, &e, f.members[:2]...)
		}, checkpoint.ErrEvidence},
		"another predecessor": {func(t *testing.T, f *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) {
			tr.Previous = build(t, nil, facts(f.members, 1, 2, f.genesis.StateHash))
		}, checkpoint.ErrEvidence},
		"a quorum of the entry but no committing certificate": {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.Commit.CommitQC = nil }, checkpoint.ErrEvidence},
		"a committing certificate below the quorum": {func(t *testing.T, f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
			e.Commit.CommitQC = f.commitQC(t, nil, f.ordered, certifiedAt+7, f.members[:2]...)
		}, checkpoint.ErrEvidence},
		"a certificate that endorses another entry": {func(t *testing.T, f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
			e.Commit.Endorsement = f.commitQC(t, build(t, f.previous, facts(f.members, f.epoch+1, f.active, rep(9))), f.ordered+2, certifiedAt+20, f.members[1:]...)
		}, checkpoint.ErrEvidence},
		"a certificate of a round before H": {func(t *testing.T, f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
			e.Commit.CommitQC = f.commitQC(t, nil, f.ordered-1, certifiedAt+7, f.members[:3]...)
		}, checkpoint.ErrEvidence},
		"another handoff record": {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.Commit.Record.Attempt++ }, checkpoint.ErrEvidence},
		"another frozen block in the control state": {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
			e.Commit.Control.FrozenParent = rep(9)
		}, checkpoint.ErrEvidence},
		"the leaf of an aggregator shard": {func(t *testing.T, f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
			left, _ := types.ShardID{}.Split()
			e.InputRecord = f.states.States[types.PartitionShardID{PartitionID: 3, ShardID: left.Key()}].IR
		}, checkpoint.ErrEvidence},
		"another field of the input record": {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
			ir := *e.InputRecord
			ir.PreviousHash = rep(9)
			e.InputRecord = &ir
		}, checkpoint.ErrEvidence},
		"another technical record": {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.TRHash = rep(9) }, checkpoint.ErrEvidence},
		"no shard configuration":   {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.Config = nil }, checkpoint.ErrEvidence},
		"no input record":          {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.InputRecord = nil }, checkpoint.ErrEvidence},
		"no path to the root":      {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.UnicityTree = nil }, checkpoint.ErrEvidence},
		"a null step in the path": {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
			u := *e.UnicityTree
			u.HashSteps = []*types.PathItem{nil}
			e.UnicityTree = &u
		}, checkpoint.ErrEvidence},
		"another shard's path": {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
			e.ShardTree.Shard, _ = types.ShardID{}.Split()
		}, checkpoint.ErrEvidence},
		"another shard configuration": {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
			conf := *e.Config
			conf.Epoch++
			e.Config = &conf
		}, checkpoint.ErrEvidence},
		"the header of another block": {func(_ *testing.T, _ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
			e.Header = header(rep(0x37), blockNumber+1, blockTime)
		}, checkpoint.ErrEvidence},
	} {
		for _, scheme2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, scheme 2 %v", name, scheme2), func(t *testing.T) {
				f := newFixtureOf(t, options{scheme2: scheme2})
				trust, evidence := f.trust(), f.evidence
				c.mutate(t, f, &trust, &evidence)
				_, err := checkpoint.Verify(trust, evidence)
				require.ErrorIs(t, err, c.want)
			})
		}
	}
}

// resign makes the fixture's chain name a changed descriptor, so that what is refused is the evidence and not the hash.
func (f *fixture) resign(t *testing.T, change func(*checkpoint.Descriptor)) (checkpoint.Trust, checkpoint.Evidence) {
	t.Helper()
	change(&f.desc)
	raw, err := f.desc.Encode()
	require.NoError(t, err)
	hash := sha256.Sum256(raw)
	f.entry = sign(t, build(t, f.previous, facts(f.members, f.epoch+1, f.active, hash[:])), f.members[:3]...)
	f.evidence.Descriptor = raw
	f.evidence.Commit.Endorsement = f.commitQC(t, f.entry, f.ordered+2, certifiedAt+20, f.members[1:]...)
	return f.trust(), f.evidence
}

// Even an entry the whole quorum signed is refused when its descriptor is not the one of the committed state.
func TestVerifyRefusesASignedDescriptorOfAnotherState(t *testing.T) {
	for name, change := range map[string]func(*checkpoint.Descriptor){
		"ordered round":       func(d *checkpoint.Descriptor) { d.OrderedRound-- },
		"record":              func(d *checkpoint.Descriptor) { d.RecordID = rep32(9) },
		"handoff root":        func(d *checkpoint.Descriptor) { d.HandoffRoot = rep32(9) },
		"partition":           func(d *checkpoint.Descriptor) { d.Partition = 3 },
		"shard":               func(d *checkpoint.Descriptor) { d.ShardID = []byte{0x40} },
		"shard configuration": func(d *checkpoint.Descriptor) { d.ShardConfHash = rep32(9) },
		"shard round":         func(d *checkpoint.Descriptor) { d.ShardRound++ },
		"block":               func(d *checkpoint.Descriptor) { d.BlockHash = rep32(9) },
		"state root":          func(d *checkpoint.Descriptor) { d.StateRoot = rep32(9) },
		"timestamp":           func(d *checkpoint.Descriptor) { d.Timestamp++ },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			trust, evidence := f.resign(t, change)
			_, err := checkpoint.Verify(trust, evidence)
			require.ErrorIs(t, err, checkpoint.ErrEvidence)
		})
	}
}

// A state the old quorum really committed, in which the descriptor's shard is not the frozen EVM shard or its block is not the certified one.
func TestVerifyRefusesACommittedStateThatIsNoCheckpoint(t *testing.T) {
	next := header(rep(0x37), blockNumber+1, blockTime+1)
	for name, c := range map[string]struct {
		o      options
		change func(*testing.T, *fixture)
		want   string
	}{
		"a shard that is no EVM shard":                    {o: options{conf: func(c *types.PartitionDescriptionRecord) { c.PartitionTypeID = 7 }}, want: "is not the EVM type"},
		"a configuration of another network":              {o: options{conf: func(c *types.PartitionDescriptionRecord) { c.NetworkID = 6 }}, want: "another network or shard"},
		"another block frozen":                            {o: options{control: func(c *handoffstate.ControlState) { c.FrozenParent = rep(9) }}, want: "froze another block"},
		"H activates in another round":                    {o: options{activation: activation + 1}, want: "another round"},
		"a header with another state root than certified": {o: options{header: header(rep(0x38), blockNumber, blockTime)}, want: "state root is not the certified one"},
		"a header and a descriptor with another state root": {o: options{header: header(rep(0x38), blockNumber, blockTime)}, change: func(t *testing.T, f *fixture) {
			f.resign(t, func(d *checkpoint.Descriptor) { d.StateRoot = rep32(0x38) })
		}, want: "another input record"},
		"a header whose number is wider than 64 bits": {o: options{header: malformedHeader(8, append([]byte{1}, make([]byte, 8)...))}, want: "64-bit"},
		"a header whose time has a leading zero":      {o: options{header: malformedHeader(11, []byte{0, 1})}, want: "64-bit"},
		"a 20-field header without a beacon root":     {o: options{header: malformedHeader(19, nil)}, want: "fixed-width"},
		"a frozen block other than the certified one": {o: options{control: func(c *handoffstate.ControlState) { h := word.Keccak(next); c.FrozenParent = h[:] }}, change: func(t *testing.T, f *fixture) {
			f.evidence.Header = next
			f.resign(t, func(d *checkpoint.Descriptor) { d.BlockHash = word.Keccak(next) })
		}, want: "another input record"},
		"a shard of another tree than the committed one": {change: func(t *testing.T, f *fixture) {
			other := newFixtureOf(t, options{aggregator: 9}) // the same H over another state
			f.evidence.UnicityTree = other.evidence.UnicityTree
			f.resign(t, func(d *checkpoint.Descriptor) { d.HandoffRoot = other.desc.HandoffRoot })
		}, want: "another handoff root"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureOf(t, c.o)
			if c.change != nil {
				c.change(t, f)
			}
			_, err := checkpoint.Verify(f.trust(), f.evidence)
			require.ErrorIs(t, err, checkpoint.ErrEvidence)
			require.ErrorContains(t, err, c.want)
		})
	}
}

// The owner's limit: the trust-base history has the same bytes with and without the checkpoint, except for the value of StateHash.
func TestTheHistoryDoesNotGrow(t *testing.T) {
	f := newFixture(t)
	today, err := f.genesis.MarshalCBOR()
	require.NoError(t, err)
	without, err := build(t, nil, facts(f.members, 1, 1, nil)).MarshalCBOR()
	require.NoError(t, err)
	require.Equal(t, without, today, "the genesis entry and its pin are the ones of a chain without the checkpoint")
	signed, err := f.entry.MarshalCBOR()
	require.NoError(t, err)
	before := *f.entry
	before.StateHash, before.Signatures = rep(0x22), nil
	plain, err := sign(t, &before, f.members[:3]...).MarshalCBOR()
	require.NoError(t, err)
	require.Len(t, signed, len(plain))
}

func TestProfileOfNeedsItsInputs(t *testing.T) {
	f := newFixture(t)
	pins := checkpoint.Pins{GenesisEntryID: entryID(t, f.genesis), ConfigID: checkpoint.Config(network, rootGenesisOf(t, f.trusted)).Identity()}
	p, err := checkpoint.ProfileOf(f.trusted, f.genesis, pins)
	require.NoError(t, err)
	require.Equal(t, checkpoint.Checkpoint, p)
	for name, call := range map[string]func() (checkpoint.Profile, error){
		"no trust base":     func() (checkpoint.Profile, error) { return checkpoint.ProfileOf(nil, f.genesis, pins) },
		"no entry":          func() (checkpoint.Profile, error) { return checkpoint.ProfileOf(f.trusted, nil, pins) },
		"a successor entry": func() (checkpoint.Profile, error) { return checkpoint.ProfileOf(f.trusted, f.entry, pins) },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := call()
			require.ErrorIs(t, err, checkpoint.ErrProfile)
		})
	}
}

// The standing-consent profile (#1511) made the amended tuple one that nodes accept: it is the tuple q3format pins for revision 4 standing consent.
func TestNodesKnowTheAmendedTuple(t *testing.T) {
	require.NoError(t, checkpoint.Config(network, rep32(1)).Validate())
	require.Equal(t, q3format.Q3ConfigCheckpointConsent(network, rep32(1)), checkpoint.Config(network, rep32(1)))
}

func TestReservedPartitionsAreTheRootsOwn(t *testing.T) {
	for _, p := range []types.PartitionID{handoffstate.D4ControlPartition, rctypes.LeaderPartition, 0} {
		d := longest()
		d.Partition = uint64(p)
		require.ErrorIs(t, d.Validate(), checkpoint.ErrValue)
	}
}

func malformedHeader(field int, value []byte) []byte {
	fields := headerFields(rep(0x71), rep(0x37), blockNumber, blockTime)
	fields[field] = value
	return rlpList(fields...)
}

// The header reader refuses what is not a list of strings, whatever the hash says.
func TestHeaderMustBeAnRLPList(t *testing.T) {
	for name, raw := range map[string][]byte{
		"empty":         {},
		"a string":      rlpString(rep(1)),
		"a short list":  rlpList(rep(1), rep(2)),
		"trailing byte": append(header(rep(0x37), 1, 1), 0),
		"nested list":   append([]byte{0xc2}, 0xc1, 0x01),
		"truncated":     {0xf9, 0x02},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureOf(t, options{header: raw}) // the whole chain of evidence names this block, so only the header is wrong
			_, err := checkpoint.Verify(f.trust(), f.evidence)
			require.ErrorIs(t, err, checkpoint.ErrEvidence)
			require.ErrorContains(t, err, "not an RLP list of 20 Cancun header fields")
		})
	}
}
