package abdrc

import "github.com/libp2p/go-libp2p/core/peer"

// LinkReportMsg names the members of the epoch's committee whose messages do not reach the sender. The transport authenticates the sender,
// so the report is not signed, and nobody passes it on.
type LinkReportMsg struct {
	_       struct{} `cbor:",toarray"`
	Epoch   uint64
	Missing []byte // one bit per member, in the order of the node IDs
}

// PassOnVoteMsg is a vote that its author cannot send to the collector directly. The receiver sends the vote, unchanged, to To.
type PassOnVoteMsg struct {
	_    struct{} `cbor:",toarray"`
	To   peer.ID
	Vote *VoteMsg
}
