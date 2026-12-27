package consensus

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// The root is one commit ahead of the answering peer and needs a certified block two certificates above its own commit. Everything in the
// reply that could lead it elsewhere is changed in turn, where useful with full valid signatures of the live roots.
func TestRev2LowerReplies(t *testing.T) {
	for i, name := range []string{"peer at the anchor", "peer at the first block", "peer later"} {
		t.Run(name, func(t *testing.T) {
			revAhead(t, i, func(t *testing.T, live map[peer.ID]*anchorReplica, lag *anchorReplica, q *abdrc.ProposalMsg, _ int) (int, map[string]int) {
				ctx := t.Context()
				m := lag.manager
				signers := &anchorCluster{t: t, replicas: live}
				var peerRoot *anchorReplica
				for _, r := range live {
					if r != lag && r.manager.id.String() == q.Block.Author {
						peerRoot = r
					}
				}
				require.NotNil(t, peerRoot)
				floor := m.blockStore().CommittedRound()
				mid := q.Block.Qc.GetRound()
				// a second certified round, not consecutive, so nothing commits
				top := clone(t, q.Block)
				top.Round = mid + 2
				_, err := peerRoot.manager.blockStore().Add(top, peerRoot.manager.irReqVerifier)
				require.NoError(t, err)
				tb, err := peerRoot.manager.blockStore().Block(top.Round)
				require.NoError(t, err)
				qc := clone(t, q.Block.Qc)
				qc.VoteInfo.RoundNumber, qc.VoteInfo.ParentRoundNumber = top.Round, mid
				qc.VoteInfo.Timestamp, qc.VoteInfo.CurrentRootHash = top.Timestamp, slices.Clone(tb.RootHash)
				qc.LedgerCommitInfo.RootChainRoundNumber, qc.LedgerCommitInfo.Epoch, qc.LedgerCommitInfo.Timestamp, qc.LedgerCommitInfo.Hash = 0, 0, 0, nil
				revResign(t, signers, qc)

				reply := clone(t, revState(t, peerRoot.manager))
				require.Equal(t, floor-1, reply.CommittedHead.GetRound())
				m.recovery.Clear()
				require.NoError(t, m.sendRecoveryRequests(ctx, qc))
				require.Equal(t, top.Round, m.recovery.ToRound())
				before, beforeState := m.blockStore(), revBytes(t, revState(t, m))
				voted, lock := mustRound(t, m.safety.storage.GetHighestVotedRound), mustRound(t, m.safety.storage.GetHighestQcRound)
				at := func(s *abdrc.StateMsg, r uint64) *rctypes.BlockData {
					for _, b := range s.Pending {
						if b != nil && b.Round == r {
							return b
						}
					}
					t.Fatalf("no block %d", r)
					return nil
				}
				drop := func(s *abdrc.StateMsg, r uint64) {
					s.Pending = slices.DeleteFunc(s.Pending, func(b *rctypes.BlockData) bool { return b.Round == r })
				}
				edits := map[string]func(*abdrc.StateMsg){
					"the block between is missing":    func(s *abdrc.StateMsg) { drop(s, mid) },
					"the target is missing":           func(s *abdrc.StateMsg) { drop(s, top.Round) },
					"other time in the block between": func(s *abdrc.StateMsg) { at(s, mid).Timestamp++ },
					"other time in the target":        func(s *abdrc.StateMsg) { at(s, top.Round).Timestamp++ },
					"other payload in the block between": func(s *abdrc.StateMsg) {
						otherPayload(at(s, mid))
					},
					"other payload in the target": func(s *abdrc.StateMsg) {
						otherPayload(at(s, top.Round))
					},
					"signed: the block between certified with another state": func(s *abdrc.StateMsg) {
						c := at(s, top.Round).Qc
						c.VoteInfo.CurrentRootHash[0] ^= 1
						revResign(t, signers, c)
					},
					"signed: my own block certified with another state": func(s *abdrc.StateMsg) {
						c := at(s, mid).Qc
						c.VoteInfo.CurrentRootHash[0] ^= 1
						revResign(t, signers, c)
					},
					"signed: my own block certified with another time": func(s *abdrc.StateMsg) {
						c := at(s, mid).Qc
						c.VoteInfo.Timestamp++
						revResign(t, signers, c)
					},
					"signed: my own block certified with another parent": func(s *abdrc.StateMsg) {
						c := at(s, mid).Qc
						c.VoteInfo.ParentRoundNumber--
						revResign(t, signers, c)
					},
					"signed: the target hangs directly on my block": func(s *abdrc.StateMsg) {
						at(s, top.Round).Qc = clone(t, at(s, mid).Qc)
					},
					"the branch goes around my block": func(s *abdrc.StateMsg) {
						b := at(s, mid)
						if s.CommittedHead.Anchor != nil {
							b.Qc, b.Anchor = nil, s.CommittedHead.Anchor
						} else {
							b.Qc = clone(t, s.CommittedHead.Qc)
						}
					},
					"too few signatures for the block between": func(s *abdrc.StateMsg) {
						for id := range at(s, top.Round).Qc.Signatures {
							delete(at(s, top.Round).Qc.Signatures, id)
							break
						}
					},
					"broken signature for my block": func(s *abdrc.StateMsg) {
						for _, sig := range at(s, mid).Qc.Signatures {
							sig[3] ^= 1
						}
					},
					"no signatures for my block": func(s *abdrc.StateMsg) { at(s, mid).Qc.Signatures = map[string]hex.Bytes{} },
					"two different blocks between": func(s *abdrc.StateMsg) {
						b := clone(t, at(s, mid))
						b.Timestamp++
						s.Pending = append(s.Pending, b)
					},
					"two different targets": func(s *abdrc.StateMsg) {
						b := clone(t, at(s, top.Round))
						b.Timestamp++
						s.Pending = append([]*rctypes.BlockData{b}, s.Pending...)
					},
					"a block is its own parent": func(s *abdrc.StateMsg) { at(s, mid).Qc = clone(t, qc) },
					"block of another epoch":    func(s *abdrc.StateMsg) { at(s, mid).Epoch++ },
					"nil block":                 func(s *abdrc.StateMsg) { s.Pending = append(s.Pending, nil) },
					"no certificate between":    func(s *abdrc.StateMsg) { at(s, top.Round).Qc = nil },
					"empty certificate between": func(s *abdrc.StateMsg) { at(s, top.Round).Qc = &rctypes.QuorumCert{} },
					"no head":                   func(s *abdrc.StateMsg) { s.CommittedHead = nil },
					"head without a block":      func(s *abdrc.StateMsg) { s.CommittedHead.Block = nil },
				}
				if reply.CommittedHead.Anchor == nil {
					edits["the lower head has a broken certificate"] = func(s *abdrc.StateMsg) {
						for _, sig := range s.CommittedHead.Qc.Signatures {
							sig[3] ^= 1
						}
					}
				} else {
					edits["another anchor"] = func(s *abdrc.StateMsg) {
						s.CommittedHead.Anchor.StateRoot[0] ^= 1
						s.CommittedHead.Block.Anchor.StateRoot[0] ^= 1
					}
				}
				for n, edit := range edits {
					t.Run(n, func(t *testing.T) {
						bad := clone(t, reply)
						edit(bad)
						err := m.onStateResponse(ctx, bad)
						t.Log(err)
						require.Error(t, err)
						require.Same(t, before, m.blockStore())
						require.Equal(t, beforeState, revBytes(t, revState(t, m)))
						require.True(t, m.recovery.InRecovery())
						require.Equal(t, voted, mustRound(t, m.safety.storage.GetHighestVotedRound))
						require.Equal(t, lock, mustRound(t, m.safety.storage.GetHighestQcRound))
					})
				}

				// everything about the lower head's snapshot is forged: it must not matter
				forged := clone(t, reply)
				for i := range forged.CommittedHead.ShardInfo {
					forged.CommittedHead.ShardInfo[i].UC, forged.CommittedHead.ShardInfo[i].TR = nil, nil
					forged.CommittedHead.ShardInfo[i].T2Timeout = 1
				}
				head := revBytes(t, revState(t, m).CommittedHead)
				if err := m.onStateResponse(ctx, forged); err != nil {
					t.Log("forged snapshot refused:", err)
					require.NoError(t, m.onStateResponse(ctx, clone(t, reply)))
				}
				require.Equal(t, head, revBytes(t, revState(t, m).CommittedHead), "my own committed head stays byte for byte")
				require.Equal(t, floor, m.blockStore().CommittedRound())
				got, err := m.blockStore().Block(top.Round)
				require.NoError(t, err)
				require.Equal(t, []byte(tb.RootHash), []byte(got.RootHash))
				require.Equal(t, top.Round, m.blockStore().GetHighQc().GetRound())
				require.GreaterOrEqual(t, mustRound(t, m.safety.storage.GetHighestVotedRound), voted)
				require.GreaterOrEqual(t, mustRound(t, m.safety.storage.GetHighestQcRound), lock)
				return 0, nil
			})
		})
	}
}

// After taking a lower reply the root votes once for the proposal that started the recovery, never for a twin, and not at all when it was
// already done with that round.
func TestRev2LowerReplyNoSecondVote(t *testing.T) {
	for _, done := range []bool{false, true} {
		revAhead(t, 3, func(t *testing.T, live map[peer.ID]*anchorReplica, lag *anchorReplica, q *abdrc.ProposalMsg, _ int) (int, map[string]int) {
			ctx := t.Context()
			m := lag.manager
			require.True(t, m.recovery.InRecovery())
			if done {
				require.NoError(t, m.safety.storage.SetHighestVotedRound(q.Block.Round))
			}
			author, err := peer.Decode(q.Block.Author)
			require.NoError(t, err)
			lag.net.ResetSentMessages(network.ProtocolRootVote)
			t.Log(m.onStateResponse(ctx, clone(t, revState(t, live[author].manager))))
			require.False(t, m.recovery.InRecovery())
			n := len(lag.net.SentMessages(network.ProtocolRootVote))
			if done {
				require.Zero(t, n)
			} else {
				require.Equal(t, 1, n)
			}
			twin := clone(t, q)
			twin.Block.Timestamp++
			require.NoError(t, twin.Sign(live[author].manager.safety.signer))
			t.Log("twin:", m.onProposalMsg(ctx, twin))
			for _, v := range lag.net.SentMessages(network.ProtocolRootVote)[n:] {
				require.False(t, done)
				require.Equal(t, lag.net.SentMessages(network.ProtocolRootVote)[0].Message.(*abdrc.VoteMsg).VoteInfo, v.Message.(*abdrc.VoteMsg).VoteInfo)
			}
			return 0, nil
		})
	}
}

// otherPayload adds a shard timeout to the block, or takes it out when the block has it.
func otherPayload(b *rctypes.BlockData) {
	p := &rctypes.Payload{Version: b.Payload.Version}
	if len(b.Payload.Requests) == 0 {
		p.Requests = []*rctypes.IRChangeReq{{Partition: partitionID, Shard: shardID, CertReason: rctypes.T2Timeout}}
	}
	b.Payload = p
}

// The legacy profile, the managers' own Run from genesis: a leader alone collects a certificate and is cut off with its proposal unsent; as
// soon as the others hold a newer certificate one of them is cut off for good and the first is back.
func TestRev2LegacyProfile(t *testing.T) {
	cms, _ := createConsensusManagers(t, 4, nil)
	require.NotEqual(t, storage.ProfileHandoff, cms[0].params.NetworkProfileVersion)
	n := newSkewedNet(t)
	var mu sync.Mutex
	var phase int
	var ahead, gone peer.ID
	var round uint64
	n.setFilter(func(from, to peer.ID, msg any) bool {
		mu.Lock()
		defer mu.Unlock()
		p, _ := msg.(*abdrc.ProposalMsg)
		if phase == 0 && p != nil && p.Block.Round >= 9 && p.LastRoundTc == nil && p.Block.Round == p.Block.Qc.GetRound()+1 {
			phase, ahead, round = 1, from, p.Block.Round
		}
		if phase == 1 && p != nil && from != ahead && p.Block.Qc.GetRound() >= round {
			phase = 2
			for _, m := range cms {
				if m.id != ahead && m.id != from {
					gone = m.id
					break
				}
			}
		}
		switch phase {
		case 1:
			return (from == ahead || to == ahead) && from != to
		case 2:
			return from == gone || to == gone
		}
		return false
	})
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	for _, m := range cms {
		m.net = n.connect(m.id)
	}
	for _, m := range cms {
		wg.Add(1)
		go func() { defer wg.Done(); _ = m.Run(ctx) }()
	}
	require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return phase == 2 }, 60*time.Second, time.Millisecond)
	start := map[peer.ID]uint64{}
	for _, m := range cms {
		start[m.id] = m.blockStore().CommittedRound()
	}
	assert.Eventually(t, func() bool {
		for _, m := range cms {
			if m.id != gone && m.blockStore().CommittedRound() < round+3 {
				return false
			}
		}
		return true
	}, 40*time.Second, 50*time.Millisecond, "stuck")
	for _, m := range cms {
		t.Logf("ahead %v gone %v: committed %d -> %d, round %d, recovering %v", m.id == ahead, m.id == gone, start[m.id], m.blockStore().CommittedRound(), m.pacemaker.GetCurrentRound(), m.recovery.InRecovery())
	}
}
