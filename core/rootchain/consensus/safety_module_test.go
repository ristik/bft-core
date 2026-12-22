package consensus

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

func mustRound(t *testing.T, read func() (uint64, error)) uint64 {
	t.Helper()
	round, err := read()
	require.NoError(t, err)
	return round
}

func initSafetyModule(t *testing.T, id string, db SafetyStorage) *SafetyModule {
	t.Helper()
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	safety, err := NewSafetyModule(types.NetworkLocal, id, signer, db)
	require.NoError(t, err)
	require.NotNil(t, safety)
	require.NotNil(t, safety.verifier)
	return safety
}

func TestCompetingHandoffAbortAndCommitFollowDurableVoteLocks(t *testing.T) {
	predecessor, body, frozen := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	previous := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: 0,
		OrderedRound: 2, ActivationRound: 7, PredecessorBodyID: predecessor,
		NextBodyID: body, FrozenID: frozen, Kind: "freeze"}
	abort := previous
	abort.Kind = "abort"
	abort.OrderedRound = 3
	abortProof, err := (storage.AbortAuthorization{Version: 1, Signatures: map[string]hex.Bytes{"old-a": {1}, "old-b": {2}, "old-c": {3}}}).Bytes()
	require.NoError(t, err)
	commit := previous
	commit.Kind = "commit"
	commit.OrderedRound = 3
	commit.SuccessorTRHash = bytes.Repeat([]byte{4}, 32)
	parentQC := &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: 1, Epoch: 1, CurrentRootHash: bytes.Repeat([]byte{9}, 32)}}
	abortBlock := &drctypes.BlockData{Version: 3, Round: 2, Epoch: 1, Timestamp: 1, Qc: parentQC,
		Payload: &drctypes.Payload{Version: 3, HandoffRecords: [][]byte{abort.Bytes(), abortProof}}}
	commitBlock := &drctypes.BlockData{Version: 3, Round: 2, Epoch: 1, Timestamp: 1, Qc: parentQC,
		Payload: &drctypes.Payload{Version: 3, HandoffRecords: [][]byte{commit.Bytes()}}}
	validators := 4
	var abortVotes, commitVotes int
	for i := 0; i < validators; i++ {
		signer, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "vote-lock.db"), storage.WithNoSync())
		require.NoError(t, err)
		id := fmt.Sprintf("validator-%d", i)
		first, second := abortBlock, commitBlock
		if i == 3 { // one validator sees the competing H proposal first
			first, second = commitBlock, abortBlock
		}
		module, err := NewSafetyModule(types.NetworkLocal, id, signer, db)
		require.NoError(t, err)
		vote, err := module.MakeVote(first, bytes.Repeat([]byte{byte(i + 10)}, 32), nil, nil)
		require.NoError(t, err, "first proposal observed by this replica is eligible")
		if first == abortBlock {
			abortVotes++
		} else {
			commitVotes++
		}
		// Model a crash after the vote reached durable safety storage and a
		// leader replacement proposing the competing transition on that round.
		restarted, err := NewSafetyModule(types.NetworkLocal, id, signer, db)
		require.NoError(t, err)
		_, err = restarted.MakeVote(second, bytes.Repeat([]byte{byte(i + 20)}, 32), nil, nil)
		require.ErrorIs(t, err, ErrAlreadyVotedForRound, "restart must retain the same-round vote lock")
		require.NotNil(t, vote)
		require.NoError(t, db.Close())
	}
	require.Equal(t, 3, abortVotes)
	require.Equal(t, 1, commitVotes)
	require.GreaterOrEqual(t, abortVotes, 3, "only Abort can form the old committee's 3-of-4 quorum")
	require.Less(t, commitVotes, 3, "conflicting H cannot also form a certificate after leader change")
}

func TestExpiryHandoffSiblingRaceAcrossRoundsAndRestart(t *testing.T) {
	const f = 3
	const last = f + vrrules.FreezeCommitExpiryRounds
	const expiry = last + 1
	pred, body, frozen := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	freeze := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Kind: "freeze", OrderedRound: f, ActivationRound: 40,
		PredecessorBodyID: pred, NextBodyID: body, FrozenID: frozen, SuccessorTRHash: make([]byte, 32)}
	parent := &handoffstate.ControlState{Phase: "endorsed", RecordBytes: freeze.Bytes(),
		CommitDeadlineRounds: vrrules.FreezeCommitExpiryRounds, CommitExpiryRound: expiry}
	abort, proof, err := storage.HandoffExpiryAbort(parent, expiry)
	require.NoError(t, err)
	h := freeze
	h.Kind, h.OrderedRound, h.SuccessorTRHash = "commit", last-1, bytes.Repeat([]byte{4}, 32)
	for _, commitWins := range []bool{true, false} {
		t.Run(fmt.Sprintf("commit_wins_%t", commitWins), func(t *testing.T) {
			type root struct {
				id     string
				key    abcrypto.Signer
				path   string
				db     storage.BoltDB
				safety *SafetyModule
			}
			nodes := make([]root, 4)
			signers := map[string]abcrypto.Signer{}
			for i := range nodes {
				n := &nodes[i]
				n.id, n.path = fmt.Sprintf("r%d", i), filepath.Join(t.TempDir(), "votes.db")
				var err error
				n.key, err = abcrypto.NewInMemorySecp256K1Signer()
				require.NoError(t, err)
				signers[n.id] = n.key
			}
			tb := testtrustbase.NewTrustBaseFromSigners(t, signers)
			start := func(n *root) {
				var err error
				n.db, err = storage.NewBoltStorage(n.path, storage.WithNoSync())
				require.NoError(t, err)
				n.safety, err = NewSafetyModule(types.NetworkLocal, n.id, n.key, n.db)
				require.NoError(t, err)
			}
			for i := range nodes {
				n := &nodes[i]
				start(n)
				t.Cleanup(func() { require.NoError(t, n.db.Close()) })
			}
			parentQC, err := newQuorumCertificate(t, NewDummyVoteInfo(last-2, bytes.Repeat([]byte{0x11}, 32)), nil)
			require.NoError(t, err)
			block := func(round uint64, qc *drctypes.QuorumCert, records ...[]byte) *drctypes.BlockData {
				return &drctypes.BlockData{Version: 3, Epoch: 1, Round: round, Timestamp: qc.VoteInfo.Timestamp, Qc: qc,
					Payload: &drctypes.Payload{Version: 3, HandoffRecords: records}}
			}
			collect := func(b *drctypes.BlockData, count int, tc *drctypes.TimeoutCert) *drctypes.QuorumCert {
				register := NewVoteRegister()
				var qc *drctypes.QuorumCert
				for i := range count {
					v, err := nodes[i].safety.MakeVote(b, bytes.Repeat([]byte{byte(b.Round)}, 32), b.Qc, tc)
					require.NoError(t, err)
					qc, err = register.InsertVote(v, tb)
					require.NoError(t, err)
				}
				return qc
			}
			commit := block(last-1, parentQC, h.Bytes())
			hVotes := 1
			if commitWins {
				hVotes = 3
			}
			hQC := collect(commit, hVotes, nil)
			var lateProof *drctypes.QuorumCert
			if commitWins {
				require.NotNil(t, hQC)
				lateProof = collect(block(last, hQC), 3, nil)
				require.NotNil(t, lateProof)
				require.EqualValues(t, h.OrderedRound, lateProof.LedgerCommitInfo.RootChainRoundNumber)
			} else {
				require.Nil(t, hQC)
			}
			// Restart every replica from its own Bolt file before supplying the sibling branch.
			for i := range nodes {
				n := &nodes[i]
				require.NoError(t, n.db.Close())
				start(n)
			}
			timeout := func(round uint64, prev *drctypes.TimeoutCert) *drctypes.TimeoutCert {
				reg := NewVoteRegister()
				var tc *drctypes.TimeoutCert
				for _, n := range nodes {
					msg := &abdrc.TimeoutMsg{Author: n.id, LastTC: prev, Timeout: &drctypes.Timeout{Epoch: 1, Round: round, HighQc: parentQC}}
					err := n.safety.SignTimeout(msg, prev)
					if commitWins && n.id != nodes[3].id {
						require.ErrorIs(t, err, ErrHighQcRoundTooLow, "the persisted H lock prevents a timeout reopening the Freeze")
						continue
					}
					require.NoError(t, err)
					var formed *drctypes.TimeoutCert
					formed, _, err = reg.InsertTimeoutVote(msg, tb)
					require.NoError(t, err)
					if formed != nil {
						tc = formed
					}
				}
				return tc
			}
			if commitWins {
				prior := &drctypes.TimeoutCert{Timeout: &drctypes.Timeout{Epoch: 1, Round: last - 1, HighQc: parentQC}}
				require.Nil(t, timeout(last, prior), "the old quorum can only follow the H branch")
				require.EqualValues(t, h.OrderedRound, lateProof.LedgerCommitInfo.RootChainRoundNumber, "the proof still commits in-time H when delivered after expiry")
				return
			}
			prior := timeout(last-1, nil)
			require.NotNil(t, prior)
			tc := timeout(last, prior)
			require.NotNil(t, tc)
			aQC := collect(block(expiry, parentQC, abort, proof), 3, tc)
			require.NotNil(t, aQC)
			final := collect(block(expiry+1, aQC), 3, nil)
			require.NotNil(t, final)
			require.EqualValues(t, expiry, final.LedgerCommitInfo.RootChainRoundNumber)
			for _, n := range nodes[:3] {
				_, err := n.safety.MakeVote(commit, bytes.Repeat([]byte{1}, 32), parentQC, nil)
				require.ErrorIs(t, err, ErrAlreadyVotedForRound, "the late sibling H cannot obtain a quorum")
			}
		})
	}
}

func TestIsConsecutive(t *testing.T) {
	const currentRound = 4
	// block is deemed consecutive if it follows current round 4 i.e. block with round 5 is consecutive
	require.False(t, isConsecutive(4, currentRound))
	require.True(t, isConsecutive(5, currentRound))
	require.False(t, isConsecutive(6, currentRound))
}

func TestSafetyModule_isSafeToVote(t *testing.T) {
	type args struct {
		block       *drctypes.BlockData
		lastRoundTC *drctypes.TimeoutCert
	}
	db := mockSafetyStorage{
		getHighestVotedRound: func() uint64 { return 3 },
	}
	tests := []struct {
		name       string
		args       args
		wantErrStr string
	}{
		{
			name: "nil",
			args: args{
				block:       nil,
				lastRoundTC: nil,
			},
			wantErrStr: "block is nil",
		},
		{
			name: "invalid block test, qc is nil",
			args: args{
				block: &drctypes.BlockData{
					Round: 4,
					Qc:    nil},
				lastRoundTC: nil,
			},
			wantErrStr: "block round 4 does not extend from block qc round 0",
		},
		{
			name: "invalid block test, round info is nil",
			args: args{
				block: &drctypes.BlockData{
					Round: 4,
					Qc:    &drctypes.QuorumCert{}},
				lastRoundTC: nil,
			},
			wantErrStr: "block round 4 does not extend from block qc round 0",
		},
		{
			name: "ok",
			args: args{
				block: &drctypes.BlockData{
					Round: 4,
					Qc: &drctypes.QuorumCert{
						VoteInfo: &drctypes.RoundInfo{
							RoundNumber: 3,
						}}},
				lastRoundTC: nil,
			},
		},
		{
			name: "already voted for round 3",
			args: args{
				block: &drctypes.BlockData{
					Round: 3,
					Qc: &drctypes.QuorumCert{
						VoteInfo: &drctypes.RoundInfo{
							RoundNumber: 3,
						}}},
				lastRoundTC: nil,
			},
			wantErrStr: "already voted for round 3, last voted round 3",
		},
		{
			name: "round does not follow qc round",
			args: args{
				block: &drctypes.BlockData{
					Round: 5,
					Qc: &drctypes.QuorumCert{
						VoteInfo: &drctypes.RoundInfo{
							RoundNumber: 3,
						}}},
				lastRoundTC: nil,
			},
			wantErrStr: "block round 5 does not extend from block qc round 3",
		},
		{
			name: "safe to extend from TC, block 5 follows TC round 4 and block QC is equal to TC hqc",
			args: args{
				block: &drctypes.BlockData{
					Round: 5,
					Qc: &drctypes.QuorumCert{
						VoteInfo: &drctypes.RoundInfo{
							RoundNumber: 3,
						}}},
				lastRoundTC: &drctypes.TimeoutCert{
					Timeout: &drctypes.Timeout{
						Round: 4,
						HighQc: &drctypes.QuorumCert{
							VoteInfo: &drctypes.RoundInfo{
								RoundNumber: 3,
							}}}},
			},
		},
		{
			name: "Not safe to extend from TC, block 5 does not extend TC round 3",
			args: args{
				block: &drctypes.BlockData{
					Round: 5,
					Qc: &drctypes.QuorumCert{
						VoteInfo: &drctypes.RoundInfo{
							RoundNumber: 3,
						}}},
				lastRoundTC: &drctypes.TimeoutCert{
					Timeout: &drctypes.Timeout{
						Round: 3,
						HighQc: &drctypes.QuorumCert{
							VoteInfo: &drctypes.RoundInfo{
								RoundNumber: 3,
							}}}},
			},
			wantErrStr: "block round 5 does not extend timeout certificate round 3",
		},
		{
			name: "Not safe to extend from TC, block follows TC, but hqc round is higher than block QC round",
			args: args{
				block: &drctypes.BlockData{
					Round: 5,
					Qc: &drctypes.QuorumCert{
						VoteInfo: &drctypes.RoundInfo{
							RoundNumber: 3,
						}}},
				lastRoundTC: &drctypes.TimeoutCert{
					Timeout: &drctypes.Timeout{
						Round: 4,
						HighQc: &drctypes.QuorumCert{
							VoteInfo: &drctypes.RoundInfo{
								RoundNumber: 4,
							}}},
				},
			},
			wantErrStr: "block qc round 3 is smaller than timeout certificate highest qc round 4",
		},
		{
			name: "safe to extend from TC, block follows TC",
			args: args{
				block: &drctypes.BlockData{
					Round: 4,
					Qc: &drctypes.QuorumCert{
						VoteInfo: &drctypes.RoundInfo{
							RoundNumber: 2,
						}}},
				lastRoundTC: &drctypes.TimeoutCert{
					Timeout: &drctypes.Timeout{Round: 3,
						HighQc: &drctypes.QuorumCert{
							VoteInfo: &drctypes.RoundInfo{RoundNumber: 2},
						}}}},
		},
		{
			name: "not safe to extend from TC, invalid TC timeout is nil",
			args: args{
				block: &drctypes.BlockData{
					Round: 4,
					Qc: &drctypes.QuorumCert{
						VoteInfo: &drctypes.RoundInfo{
							RoundNumber: 1,
						}}},
				lastRoundTC: &drctypes.TimeoutCert{
					Timeout: nil}},
			wantErrStr: "block round 4 does not extend timeout certificate round 0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &SafetyModule{
				peerID:   "test",
				signer:   nil,
				verifier: nil,
				storage:  db,
			}
			err := s.isSafeToVote(tt.args.block, tt.args.lastRoundTC)
			if tt.wantErrStr != "" {
				require.ErrorContains(t, err, tt.wantErrStr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestSafetyModule_MakeVote(t *testing.T) {
	// MakeVote is expected to call SetHighestQcRound when safe to vote
	var highQCR, highVR uint64
	db := mockSafetyStorage{
		getHighestVotedRound: func() uint64 { return highVR },
		setHighestQcRound: func(qcRound, votedRound uint64) error {
			highQCR, highVR = qcRound, votedRound
			return nil
		},
	}
	s := initSafetyModule(t, "node1", db)
	dummyRootHash := []byte{1, 2, 3}
	blockData := &drctypes.BlockData{
		Author:    "test",
		Round:     4,
		Epoch:     0,
		Timestamp: 10000,
		Payload:   nil,
		Qc:        nil,
	}
	var tc *drctypes.TimeoutCert = nil
	vote, err := s.MakeVote(blockData, dummyRootHash, nil, tc)
	require.ErrorContains(t, err, "block is missing quorum certificate")
	require.Nil(t, vote)
	require.Zero(t, highQCR, "high QC round mustn't have changed")
	require.Zero(t, highVR, "high voted round mustn't have changed")
	// try to make a successful dummy vote
	voteInfo := NewDummyVoteInfo(3, []byte{0, 1, 2, 3})
	// create a dummy QC
	blockData.Qc, err = newQuorumCertificate(t, voteInfo, nil)
	require.NoError(t, err)
	vote, err = s.MakeVote(blockData, dummyRootHash, nil, tc)
	require.NoError(t, err)
	require.NotNil(t, vote)
	require.Equal(t, "node1", vote.Author)
	require.Greater(t, len(vote.Signature), 1)
	require.NotNil(t, vote.LedgerCommitInfo)
	require.Equal(t, blockData.Qc.GetRound(), highQCR)
	require.Equal(t, blockData.Round, highVR)
	// try to sign the same vote again
	vote, err = s.MakeVote(blockData, dummyRootHash, nil, tc)
	// only allowed to vote for monotonically increasing rounds
	require.ErrorContains(t, err, "not safe to vote")
	require.Nil(t, vote)
}

func TestSafetyModule_SignProposal(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, err)
	defer db.Close()
	s := initSafetyModule(t, "node1", db)
	// create a dummy proposal message
	proposal := &abdrc.ProposalMsg{
		Block: &drctypes.BlockData{
			Author:    "test",
			Round:     4,
			Epoch:     0,
			Timestamp: 10000,
			Payload:   nil,
			Qc:        nil,
		},
		LastRoundTc: nil,
	}
	// invalid block missing payload and QC
	require.ErrorContains(t, s.Sign(proposal.Block.Epoch, proposal), "missing payload")
	// add empty payload
	proposal.Block.Payload = &drctypes.Payload{Requests: nil}
	// still missing QC
	require.ErrorContains(t, s.Sign(proposal.Block.Epoch, proposal), "missing quorum certificate")
	// create dummy QC
	voteInfo := NewDummyVoteInfo(3, []byte{0, 1, 2, 3})
	qc, err := newQuorumCertificate(t, voteInfo, nil)
	require.NoError(t, err)
	// add some dummy signatures
	qc.Signatures = map[string]hex.Bytes{"1": {1, 2}, "2": {1, 2}, "3": {1, 2}}
	proposal.Block.Qc = qc
	require.NoError(t, s.Sign(proposal.Block.Epoch, proposal))
	require.Greater(t, len(proposal.Signature), 1)
}

func TestSafetyModuleRefusesDifferentProposalAfterRestart(t *testing.T) {
	for _, entry := range []string{"QC", "TC"} {
		t.Run(entry, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "root.db")
			db, err := storage.NewBoltStorage(path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			s := initSafetyModule(t, "node1", db)
			qc, err := newQuorumCertificate(t, NewDummyVoteInfo(3, []byte{1, 2, 3, 4}), nil)
			require.NoError(t, err)
			proposal := &abdrc.ProposalMsg{
				Block: &drctypes.BlockData{Author: s.peerID, Epoch: 1, Round: 4, Timestamp: 10000, Payload: &drctypes.Payload{}, Qc: qc},
			}
			if entry == "TC" {
				proposal.Block.Round = 5
				proposal.LastRoundTc = &drctypes.TimeoutCert{Timeout: drctypes.NewTimeout(4, proposal.Block.Epoch, qc)}
			}
			require.NoError(t, s.Sign(proposal.Block.Epoch, proposal))
			require.NotEmpty(t, proposal.Signature)
			require.NoError(t, db.Close())

			reopened, err := storage.NewBoltStorage(path)
			require.NoError(t, err)
			defer reopened.Close()
			restarted, err := NewSafetyModule(s.network, s.peerID, s.signer, reopened)
			require.NoError(t, err)
			replacement := &abdrc.ProposalMsg{Block: clone(t, proposal.Block), LastRoundTc: proposal.LastRoundTc}
			replacement.Block.Timestamp++
			require.ErrorIs(t, restarted.Sign(replacement.Block.Epoch, replacement), storage.ErrProposalAlreadyReserved)
			require.Empty(t, replacement.Signature)
			hash, err := proposal.Block.Hash(crypto.SHA256)
			require.NoError(t, err)
			record, err := restarted.proposalRecord()
			require.NoError(t, err)
			require.Equal(t, storage.ProposalRecord{Epoch: proposal.Block.Epoch, Round: proposal.Block.Round, Hash: [32]byte(hash)}, record)
		})
	}
}

type proposalWriteErrorStore struct {
	storage.BoltDB
	err error
}

func (s proposalWriteErrorStore) ReserveProposal(record storage.ProposalRecord) error {
	if err := s.BoltDB.ReserveProposal(record); err != nil {
		return err
	}
	return s.err
}

type proposalSigningSpy struct {
	abcrypto.Signer
	calls int
}

func (s *proposalSigningSpy) SignHash(hash []byte) ([]byte, error) {
	s.calls++
	return s.Signer.SignHash(hash)
}

func TestUncertainProposalReservationStopsBeforeSigning(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, err)
	defer db.Close()
	key, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	signer := &proposalSigningSpy{Signer: key}
	writeErr := errors.New("lost confirmation of proposal reservation")
	s, err := NewSafetyModule(types.NetworkLocal, "node1", signer, proposalWriteErrorStore{db, writeErr})
	require.NoError(t, err)
	qc, err := newQuorumCertificate(t, NewDummyVoteInfo(3, []byte{1, 2, 3, 4}), nil)
	require.NoError(t, err)
	proposal := &abdrc.ProposalMsg{
		Block: &drctypes.BlockData{Author: s.peerID, Epoch: 1, Round: 4, Timestamp: 10000, Payload: &drctypes.Payload{}, Qc: qc},
	}
	require.ErrorIs(t, s.Sign(1, proposal), writeErr)
	require.Zero(t, signer.calls)
	require.Empty(t, proposal.Signature)

	restarted, err := NewSafetyModule(types.NetworkLocal, "node1", signer, db)
	require.NoError(t, err)
	require.ErrorIs(t, restarted.Sign(1, proposal), storage.ErrProposalAlreadyReserved)
	require.Zero(t, signer.calls)
	require.Empty(t, proposal.Signature)
}

func TestSafetyModule_SignTimeout(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.Nil(t, err)
	hQcRound := uint64(2)
	hVotedRound := uint64(3)
	var newHVRound uint64
	db := mockSafetyStorage{
		getHighestVotedRound: func() uint64 { return hVotedRound },
		getHighestQcRound:    func() uint64 { return hQcRound },
		setHighestVotedRound: func(u uint64) error { newHVRound = u; return nil },
	}
	s := &SafetyModule{
		signer:  signer,
		storage: db,
	}
	require.NotNil(t, s)
	// previous round did not time out
	voteInfo := NewDummyVoteInfo(3, []byte{0, 1, 2, 3})
	qc, err := newQuorumCertificate(t, voteInfo, nil)
	require.NoError(t, err)
	qc.Signatures = map[string]hex.Bytes{"1": {1, 2}, "2": {1, 2}, "3": {1, 2}}
	tmoMsg := &abdrc.TimeoutMsg{
		Timeout: &drctypes.Timeout{
			Epoch:  drctypes.GenesisRootEpoch,
			Round:  3,
			HighQc: qc,
		},
		Author: "test",
	}
	require.ErrorContains(t, s.SignTimeout(tmoMsg, nil), "timeout message not valid, invalid timeout data: timeout round (3) must be greater than high QC round (3)")
	require.Nil(t, tmoMsg.Signature)
	require.Zero(t, newHVRound, "invalid TO msg mustn't have triggered SetHighestVotedRound call")
	tmoMsg.Timeout.Round = 4
	require.NoError(t, s.SignTimeout(tmoMsg, nil))
	require.NotNil(t, tmoMsg.Signature)
	require.Equal(t, tmoMsg.Timeout.Round, newHVRound, "new voted round should have been stored")
}

func TestSafetyModule_constructLedgerCommitInfo(t *testing.T) {
	type fields struct {
		highestVotedRound uint64
		highestQcRound    uint64
		signer            abcrypto.Signer
	}
	type args struct {
		block        *drctypes.BlockData
		voteInfoHash []byte
	}
	tests := []struct {
		name   string
		fields fields
		args   args
		want   *types.UnicitySeal
	}{
		{
			name:   "To be committed",
			fields: fields{highestVotedRound: 2, highestQcRound: 1, signer: nil},
			args: args{block: &drctypes.BlockData{
				Round: 3,
				Qc: &drctypes.QuorumCert{
					VoteInfo: &drctypes.RoundInfo{RoundNumber: 2, ParentRoundNumber: 1, CurrentRootHash: []byte{0, 1, 2, 3}},
				}},
				voteInfoHash: []byte{2, 2, 2, 2}},
			want: &types.UnicitySeal{Version: 1, PreviousHash: []byte{2, 2, 2, 2}, RootChainRoundNumber: 2, Hash: []byte{0, 1, 2, 3}},
		},
		{
			name:   "Not to be committed",
			fields: fields{highestVotedRound: 2, highestQcRound: 1, signer: nil},
			args: args{block: &drctypes.BlockData{
				Round: 3,
				Qc: &drctypes.QuorumCert{
					VoteInfo: &drctypes.RoundInfo{RoundNumber: 1, ParentRoundNumber: 0, CurrentRootHash: []byte{0, 1, 2, 3}},
				}},
				voteInfoHash: []byte{2, 2, 2, 2}},
			want: &types.UnicitySeal{Version: 1, PreviousHash: []byte{2, 2, 2, 2}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &SafetyModule{
				signer:  tt.fields.signer,
				storage: nil, // doesn't depend on the storage
			}
			if got := s.constructCommitInfo(tt.args.block, tt.args.voteInfoHash); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("constructCommitInfo() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSafetyModule_isCommitCandidate(t *testing.T) {
	type fields struct {
		highestVotedRound uint64
		highestQcRound    uint64
		signer            abcrypto.Signer
	}
	type args struct {
		block *drctypes.BlockData
	}
	tests := []struct {
		name   string
		fields fields
		args   args
		want   []byte
	}{
		{
			name:   "Is candidate",
			fields: fields{highestVotedRound: 2, highestQcRound: 1, signer: nil},
			args: args{block: &drctypes.BlockData{
				Round: 3,
				Qc: &drctypes.QuorumCert{
					VoteInfo: &drctypes.RoundInfo{RoundNumber: 2, CurrentRootHash: []byte{0, 1, 2, 3}},
				},
			}},
			want: []byte{0, 1, 2, 3},
		},
		{
			name:   "Not candidate, block round does not follow QC round",
			fields: fields{highestVotedRound: 2, highestQcRound: 1, signer: nil},
			args: args{block: &drctypes.BlockData{
				Round: 3,
				Qc: &drctypes.QuorumCert{
					VoteInfo: &drctypes.RoundInfo{RoundNumber: 1, CurrentRootHash: []byte{0, 1, 2, 3}},
				},
			}},
			want: nil,
		},
		{
			name:   "Not candidate, QC is nil",
			fields: fields{highestVotedRound: 2, highestQcRound: 1, signer: nil},
			args: args{block: &drctypes.BlockData{
				Round: 3,
				Qc:    nil,
			}},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &SafetyModule{
				signer:  tt.fields.signer,
				storage: nil, // doesn't depend on the storage
			}
			if tt.want == nil {
				require.Nil(t, s.isCommitCandidate(tt.args.block))
			} else {
				require.NotNil(t, s.isCommitCandidate(tt.args.block))
			}
		})
	}
}

func TestEpochAnchorVoteSealIsNoncommitting(t *testing.T) {
	s := &SafetyModule{}
	a := &drctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{1}, 32), Epoch: 2, Slot: 12, StateRoot: bytes.Repeat([]byte{2}, 32)}
	b := &drctypes.BlockData{Version: 3, Round: 13, Epoch: 2, Anchor: a, Payload: &drctypes.Payload{Version: 3}}
	require.Nil(t, s.isCommitCandidate(b))
	require.Zero(t, s.constructCommitInfo(b, bytes.Repeat([]byte{3}, 32)).RootChainRoundNumber)
}

func TestSafetyModule_isSafeToTimeout(t *testing.T) {
	t.Run("OK", func(t *testing.T) {
		s := &SafetyModule{
			storage: mockSafetyStorage{
				getHighestVotedRound: func() uint64 { return 2 },
				getHighestQcRound:    func() uint64 { return 1 },
			},
		}
		tc := &drctypes.TimeoutCert{
			Timeout: &drctypes.Timeout{Round: 2,
				HighQc: &drctypes.QuorumCert{
					VoteInfo: &drctypes.RoundInfo{RoundNumber: 1},
				}}}
		require.NoError(t, s.isSafeToTimeout(2, 1, tc))
	})

	t.Run("not safe - last round was not TC, but QC round is smaller than the QC we have seen", func(t *testing.T) {
		s := &SafetyModule{
			storage: mockSafetyStorage{
				getHighestVotedRound: func() uint64 { return 2 },
				getHighestQcRound:    func() uint64 { return 2 },
			},
		}
		require.ErrorContains(t, s.isSafeToTimeout(2, 1, nil), "qc round 1 is smaller than highest qc round 2 seen")
	})

	t.Run("ok - already voted for round 2 and can vote again for timeout", func(t *testing.T) {
		s := &SafetyModule{
			storage: mockSafetyStorage{
				getHighestVotedRound: func() uint64 { return 2 },
				getHighestQcRound:    func() uint64 { return 1 },
			},
		}
		require.NoError(t, s.isSafeToTimeout(2, 1, nil))
	})

	t.Run("not safe - timeout round is in past", func(t *testing.T) {
		s := &SafetyModule{
			storage: mockSafetyStorage{
				getHighestVotedRound: func() uint64 { return 2 },
				getHighestQcRound:    func() uint64 { return 1 },
			},
		}
		require.ErrorContains(t, s.isSafeToTimeout(2, 2, nil), "timeout round 2 is in the past, timeout msg high qc is for round 2")
	})

	t.Run("not safe - already signed vote for round", func(t *testing.T) {
		s := &SafetyModule{
			storage: mockSafetyStorage{
				getHighestVotedRound: func() uint64 { return 3 },
				getHighestQcRound:    func() uint64 { return 1 },
			},
		}
		require.ErrorContains(t, s.isSafeToTimeout(2, 1, nil), "timeout round 2 is in the past, already signed vote for round 3")
	})

	t.Run("not safe - round does not follow QC", func(t *testing.T) {
		s := &SafetyModule{
			storage: mockSafetyStorage{
				getHighestVotedRound: func() uint64 { return 2 },
				getHighestQcRound:    func() uint64 { return 2 },
			},
		}
		require.ErrorContains(t, s.isSafeToTimeout(4, 2, nil), "round 4 does not follow last qc round 2 or tc round 0")
	})

	t.Run("not safe - round does not follow TC", func(t *testing.T) {
		s := &SafetyModule{
			storage: mockSafetyStorage{
				getHighestVotedRound: func() uint64 { return 2 },
				getHighestQcRound:    func() uint64 { return 2 },
			},
		}
		lastRoundTC := &drctypes.TimeoutCert{
			Timeout: &drctypes.Timeout{Round: 3,
				HighQc: &drctypes.QuorumCert{
					VoteInfo: &drctypes.RoundInfo{RoundNumber: 2},
				}}}
		require.ErrorContains(t, s.isSafeToTimeout(5, 2, lastRoundTC), "round 5 does not follow last qc round 2 or tc round 3")
	})
}

type mockSafetyStorage struct {
	getHighestVotedRound func() uint64
	setHighestVotedRound func(uint64) error
	getHighestQcRound    func() uint64
	setHighestQcRound    func(qcRound, votedRound uint64) error
}

func (m mockSafetyStorage) GetHighestVotedRound() (uint64, error) {
	return m.getHighestVotedRound(), nil
}

func (m mockSafetyStorage) SetHighestVotedRound(round uint64) error {
	return m.setHighestVotedRound(round)
}

func (m mockSafetyStorage) GetHighestQcRound() (uint64, error) { return m.getHighestQcRound(), nil }

func (m mockSafetyStorage) SetHighestQcRound(qcRound, votedRound uint64) error {
	return m.setHighestQcRound(qcRound, votedRound)
}
