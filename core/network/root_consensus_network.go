package network

import (
	"slices"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

const (
	ProtocolRootIrChangeReq     = "/ab/root-change-req/0.0.1"
	ProtocolRootProposal        = "/ab/root-proposal/0.0.1"
	ProtocolRootVote            = "/ab/root-vote/0.0.1"
	ProtocolRootTimeout         = "/ab/root-timeout/0.0.1"
	ProtocolRootStateReq        = "/ab/root-state-req/0.0.1"
	ProtocolRootStateResp       = "/ab/root-state-resp/0.0.1"
	ProtocolRootCommitCertReq   = "/ab/root-commit-cert-req/1.0.0"
	ProtocolRootCommitCertResp  = "/ab/root-commit-cert-resp/1.0.0"
	ProtocolRootHandoffApproval = "/ab/root-handoff-approval/1.0.0"
	ProtocolRootHandoffAbort    = "/ab/root-handoff-abort/1.0.0"
	ProtocolRootPosControl      = "/ab/root-pos-control/1.0.0"
	ProtocolRootLinkReport      = "/ab/root-link-report/1.0.0"
	ProtocolRootPassOnVote      = "/ab/root-pass-on-vote/1.0.0"
)

// MaxRootVoteFrame and MaxRootTimeoutFrame bound the wire frame of a received vote and timeout vote before anything is decoded (#1086 review):
// a vote or timeout carries a high QC (and a timeout the last TC) of at most q3format.MaxMembers signers, well below this.
const (
	MaxRootVoteFrame    = 4 << 20
	MaxRootTimeoutFrame = 4 << 20
	maxLinkReportFrame  = 256
)

// The ingress of root proposals (#1113). A proposal frame is bounded by abdrc.MaxProposalFrame, a validity rule the leader keeps when it
// builds the proposal, and refused before its payload is read when larger. Its bytes in flight and queued are reserved before they are read
// (IngressBudget), together with those of the shard requests the roots forward to the next leader: one peer at most one maximal frame, every peer together at most RootProposalIngressBytes, of which
// RootProposalIngressProtected is kept for the leaders of the current and the next round (RootConsensusGate.EligibleProposer), so the
// other admitted roots cannot fill it against them. Only roots of the installed committee, of its staged successor and of the stored
// committees of the adjacent epochs are admitted (RootConsensusGate.KnownRoot).
const (
	RootProposalIngressPerPeer   = abdrc.MaxProposalFrame
	RootProposalIngressProtected = 2 * abdrc.MaxProposalFrame
	RootProposalIngressBytes     = RootProposalIngressProtected + abdrc.MaxProposalFrame
	// RootProposalIngressShare is each root's own, on top of these bytes: a proposal of ordinary size that a member passes on (#1828)
	// arrives whatever the others hold.
	RootProposalIngressShare = 4 << 20
	// The first 64 KiB get 1.5 s. Later reads advance the deadline with
	// progress, up to the timeout of the round. The measured 125 KB frames
	// took up to 1.684 s. One that comes too late for a vote is still the
	// parent of the next proposal.
	//
	// Sending keeps to the same rate: a proposal, or a shard request on its way to the next leader, gets the time its size needs on top of
	// the send timeout, and all attempts together end with the timeout of the round.
	rootProposalGrace   = time.Second
	rootProposalMinRate = 128 << 10
)

const defaultRoundTimeout = drctypes.DefaultRoundTimeoutMillis * time.Millisecond

// OrdinaryProposalSize is what the slowest link the roots accept (rootProposalMinRate) carries in two thirds of a round's timeout. The rest is
// for execution and votes.
const OrdinaryProposalSize = uint64(rootProposalMinRate * drctypes.DefaultRoundTimeoutMillis * 2 / 3 / 1000)

// State answers (#1819). Only an answer of a root this node asked is read, one for each request. Every root has RootStateOwnBytes for its
// answer that no other root can use, enough for three blocks of about 2 MB each with room for other state. Beyond that they share
// RootStateSharedBytes (NewSharedBudget), where one root has room for an answer of the maximum size. The same limits hold for the
// answers this node sends. Reading and decoding a large answer can take several times its size in memory for a moment.
//
// A large answer needs time: it may take RootStateGrace and as long as it needs at RootStateMinRate bytes per second. A fixed deadline would
// keep a root out for good that is far from the others.
const (
	RootStateOwnBytes    = 16 << 20
	RootStateSharedBytes = 2 * abdrc.MaxStateFrame
	RootStateGrace       = 5 * time.Second
	RootStateMinRate     = 1 << 20
	// RootStateStrangers limits simultaneous answers to peers outside the known roots and configured followers.
	RootStateStrangers = 2
)

// RootConsensusGate is what the root consensus network asks the consensus manager about the authenticated sender of a frame, before
// reading it: KnownRoot, a root of the installed committee or of the staged successor; CurrentRoot, one of the installed committee, which
// alone forwards requests and has more time for a large frame; EligibleProposer, the leader of the current or the
// next round; AwaitsState, a root this node has asked for its state and that has not answered yet: a call that returns true uses the request
// up. All must be cheap and safe for concurrent use. Until a gate is set, no proposal, forwarded request or state answer is admitted.
type RootConsensusGate interface {
	KnownRoot(id peer.ID) bool
	CurrentRoot(id peer.ID) bool
	EligibleProposer(id peer.ID) bool
	AwaitsState(id peer.ID) bool
	// RoundTimeout is the timeout of the round this root is in, zero before its first round. It grows after repeated timeouts.
	RoundTimeout() time.Duration
}

type rootGate struct {
	gate      atomic.Pointer[RootConsensusGate]
	followers atomic.Pointer[[]peer.ID]
}

func (g *rootGate) knownStateRecipient(id peer.ID) bool {
	followers := g.followers.Load()
	return g.knownRoot(id) || followers != nil && slices.Contains(*followers, id)
}

func (g *rootGate) knownRoot(id peer.ID) bool {
	p := g.gate.Load()
	return p != nil && (*p).KnownRoot(id)
}

func (g *rootGate) currentRoot(id peer.ID) bool {
	p := g.gate.Load()
	return p != nil && (*p).CurrentRoot(id)
}

func (g *rootGate) eligibleProposer(id peer.ID) bool {
	p := g.gate.Load()
	return p != nil && (*p).EligibleProposer(id)
}

func (g *rootGate) awaitsState(id peer.ID) bool {
	p := g.gate.Load()
	return p != nil && (*p).AwaitsState(id)
}

// roundTimeout is that of the current round, or the initial one while no round is known.
func (g *rootGate) roundTimeout() time.Duration {
	if p := g.gate.Load(); p != nil {
		if t := (*p).RoundTimeout(); t > 0 {
			return t
		}
	}
	return defaultRoundTimeout
}

// SetRootConsensusGate sets the admission and priority of received proposals of a root consensus network (NewLibP2RootConsensusNetwork);
// it is a no-op on any other network.
func (n *LibP2PNetwork) SetRootConsensusGate(g RootConsensusGate) {
	if n.rootGate != nil && g != nil {
		n.rootGate.gate.Store(&g)
	}
}

// SetStateFollowers gives each configured follower its own place for outgoing state answers.
func (n *LibP2PNetwork) SetStateFollowers(ids []peer.ID) {
	if n.rootGate != nil {
		followers := slices.Clone(ids)
		n.rootGate.followers.Store(&followers)
	}
}

// consensusSendRetries is the number of repeats of an undelivered proposal, vote or timeout vote to a connected root (#982).
const consensusSendRetries = 2

func NewLibP2RootConsensusNetwork(self *Peer, capacity uint, sendTimeout time.Duration, obs Observability) (*LibP2PNetwork, error) {
	n, err := NewLibP2PNetwork(self, capacity, obs)
	if err != nil {
		return nil, err
	}
	n.rootGate = &rootGate{}
	proposalIngress := NewProtectedIngressBudget(RootProposalIngressBytes, RootProposalIngressProtected, RootProposalIngressPerPeer)
	proposalIngress.SetPriority(n.rootGate.eligibleProposer)
	proposalIngress.SetOwnShare(RootProposalIngressShare)
	approvalTimeout := sendTimeout
	if approvalTimeout < 5*time.Second {
		approvalTimeout = 5 * time.Second
	}
	roundTimeout := func() time.Duration { return max(sendTimeout, n.rootGate.roundTimeout()) }
	sendProtocolDescriptions := []SendProtocolDescription{
		{ProtocolID: ProtocolRootIrChangeReq, Timeout: sendTimeout, MinRate: rootProposalMinRate, MaxTime: roundTimeout, MsgType: abdrc.IrChangeReqMsg{}},
		// a lost proposal or vote has no other repair and stalls a round with exactly a quorum live; a lost timeout vote waits a local timeout
		{ProtocolID: ProtocolRootProposal, Timeout: sendTimeout, MinRate: rootProposalMinRate, MaxTime: roundTimeout, MsgType: abdrc.ProposalMsg{},
			Retries: consensusSendRetries},
		{ProtocolID: ProtocolRootVote, Timeout: sendTimeout, MsgType: abdrc.VoteMsg{}, Retries: consensusSendRetries},
		{ProtocolID: ProtocolRootTimeout, Timeout: sendTimeout, MsgType: abdrc.TimeoutMsg{}, Retries: consensusSendRetries},
		{ProtocolID: ProtocolRootStateReq, Timeout: sendTimeout, MsgType: abdrc.StateRequestMsg{}},
		{ProtocolID: ProtocolRootStateResp, Timeout: max(sendTimeout, RootStateGrace), MinRate: RootStateMinRate, MaxFrameSize: abdrc.MaxStateFrame,
			Limit: NewSendLimit(n.rootGate.knownStateRecipient, RootStateStrangers, NewSharedBudget(RootStateSharedBytes, RootStateOwnBytes)), MsgType: abdrc.StateMsg{}},
		{ProtocolID: ProtocolRootCommitCertReq, Timeout: sendTimeout, MsgType: abdrc.CommitCertRequestMsg{}},
		{ProtocolID: ProtocolRootCommitCertResp, Timeout: sendTimeout, MaxFrameSize: abdrc.MaxCommitCertFrame, MsgType: abdrc.CommitCertMsg{}},
		{ProtocolID: ProtocolRootHandoffApproval, Timeout: approvalTimeout, MsgType: abdrc.HandoffApprovalMsg{}},
		{ProtocolID: ProtocolRootHandoffAbort, Timeout: approvalTimeout, MsgType: abdrc.HandoffAbortApprovalMsg{}},
		{ProtocolID: ProtocolRootPosControl, Timeout: approvalTimeout, MsgType: abdrc.PosControlSubmissionMsg{}},
		{ProtocolID: ProtocolRootLinkReport, Timeout: sendTimeout, MsgType: abdrc.LinkReportMsg{}, Retries: consensusSendRetries},
		{ProtocolID: ProtocolRootPassOnVote, Timeout: sendTimeout, MsgType: abdrc.PassOnVoteMsg{}, Retries: consensusSendRetries},
	}
	if err = n.RegisterSendProtocols(sendProtocolDescriptions); err != nil {
		return nil, err
	}
	receiveProtocolDescriptions := []ReceiveProtocolDescription{
		{
			// a forwarded request goes into a proposal, so it is read like one and within the same budget; only members forward
			ProtocolID:     ProtocolRootIrChangeReq,
			TypeFn:         func() any { return &abdrc.IrChangeReqMsg{} },
			AdmitPeer:      n.rootGate.currentRoot,
			RevalidatePeer: n.rootGate.currentRoot,
			MaxFrameSize:   abdrc.MaxProposalFrame,
			Ingress:        proposalIngress,
			PacePeer:       n.rootGate.currentRoot,
			Grace:          rootProposalGrace,
			MinRate:        rootProposalMinRate,
			ReadLimit:      n.rootGate.roundTimeout,
		},
		{
			ProtocolID:     ProtocolRootProposal,
			TypeFn:         func() any { return &abdrc.ProposalMsg{} },
			AdmitPeer:      n.rootGate.knownRoot,
			RevalidatePeer: n.rootGate.knownRoot,
			MaxFrameSize:   abdrc.MaxProposalFrame,
			Ingress:        proposalIngress,
			PacePeer:       n.rootGate.currentRoot,
			Grace:          rootProposalGrace,
			MinRate:        rootProposalMinRate,
			ReadLimit:      n.rootGate.roundTimeout,
		},
		{
			ProtocolID:   ProtocolRootVote,
			TypeFn:       func() any { return &abdrc.VoteMsg{} },
			MaxFrameSize: MaxRootVoteFrame,
		},
		{
			ProtocolID:   ProtocolRootTimeout,
			TypeFn:       func() any { return &abdrc.TimeoutMsg{} },
			MaxFrameSize: MaxRootTimeoutFrame,
		},
		{
			ProtocolID:   ProtocolRootStateReq,
			TypeFn:       func() any { return &abdrc.StateRequestMsg{} },
			MaxFrameSize: abdrc.MaxStateRequestFrame,
		},
		{
			ProtocolID:   ProtocolRootStateResp,
			TypeFn:       func() any { return &abdrc.StateMsg{} },
			AdmitPeer:    n.rootGate.awaitsState,
			MaxFrameSize: abdrc.MaxStateFrame,
			Ingress:      NewSharedBudget(RootStateSharedBytes, RootStateOwnBytes),
			Grace:        RootStateGrace,
			MinRate:      RootStateMinRate,
			OneFrame:     true,
		},
		{
			ProtocolID:   ProtocolRootCommitCertReq,
			TypeFn:       func() any { return &abdrc.CommitCertRequestMsg{} },
			MaxFrameSize: abdrc.MaxStateRequestFrame,
		},
		{
			ProtocolID:   ProtocolRootCommitCertResp,
			TypeFn:       func() any { return &abdrc.CommitCertMsg{} },
			MaxFrameSize: abdrc.MaxCommitCertFrame,
		},
		{
			ProtocolID: ProtocolRootHandoffApproval,
			TypeFn:     func() any { return &abdrc.HandoffApprovalMsg{} },
		},
		{
			ProtocolID: ProtocolRootHandoffAbort,
			TypeFn:     func() any { return &abdrc.HandoffAbortApprovalMsg{} },
		},
		{
			ProtocolID: ProtocolRootPosControl,
			TypeFn:     func() any { return &abdrc.PosControlSubmissionMsg{} },
		},
		{
			ProtocolID:   ProtocolRootLinkReport,
			TypeFn:       func() any { return &abdrc.LinkReportMsg{} },
			AdmitPeer:    n.rootGate.knownRoot,
			MaxFrameSize: maxLinkReportFrame,
		},
		{
			ProtocolID:   ProtocolRootPassOnVote,
			TypeFn:       func() any { return &abdrc.PassOnVoteMsg{} },
			AdmitPeer:    n.rootGate.knownRoot,
			MaxFrameSize: MaxRootVoteFrame + 256,
		},
	}
	if err = n.RegisterReceiveProtocols(receiveProtocolDescriptions); err != nil {
		return nil, err
	}
	return n, nil
}
