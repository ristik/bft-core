package abdrc

import (
	gocrypto "crypto"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	abdrc "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

var (
	errSignerIsNil = errors.New("signer is nil")
	// ErrRoundEvidence is returned for a proposal whose round is not the successor of the round of the certificate it carries. It is
	// checked before any signature or leader lookup: the weighted leader selector costs work proportional to the distance to the
	// round it is asked for, so a round must be justified by a certificate before it is looked up.
	ErrRoundEvidence = errors.New("proposal round does not follow its certificate")
)

// MaxProposalFrame is the largest CBOR encoding of a valid proposal (#1113). A leader leaves out of its payload the change requests that
// would make it larger, and every root refuses a larger proposal frame before reading its payload. It bounds the shards' certification
// requests a block carries, with their proofs, in aggregate: one request alone may be up to
// certification.MaxBlockCertificationRequestFrame, and a block holds up to a request per member of every shard it certifies.
const MaxProposalFrame = 128 << 20

type ProposalMsg struct {
	_           struct{}           `cbor:",toarray"`
	Block       *abdrc.BlockData   `json:"block"`       // Proposed change
	LastRoundTc *abdrc.TimeoutCert `json:"lastRoundTc"` // Last timeout certificate for block.round - 1 if block.qc.round != block.round - 1
	Signature   hex.Bytes          `json:"signature"`
}

func (x *ProposalMsg) getLastTcRound() uint64 {
	if x.LastRoundTc == nil || x.LastRoundTc.Timeout == nil {
		return 0
	}
	return x.LastRoundTc.Timeout.Round
}

func (x *ProposalMsg) IsValid() error {
	if x.Block == nil {
		return fmt.Errorf("block is nil")
	}
	if err := x.Block.IsValid(); err != nil {
		return fmt.Errorf("invalid block: %w", err)
	}
	// proposal round must follow last round Qc or Tc
	highestCertifiedRound := max(x.Block.GetParentRound(), x.getLastTcRound())
	if x.Block.Round-1 != highestCertifiedRound {
		return fmt.Errorf("proposed block round %d does not follow attached quorum certificate round %d: %w", x.Block.Round, highestCertifiedRound, ErrRoundEvidence)
	}
	// if previous round was timeout, then new proposal Block QC must be the same as TC high QC
	// this is the common round from where we will extend the blockchain. verify this too?
	return nil
}

func (x *ProposalMsg) Verify(tbs *trustbase.TrustBaseStore) error {
	if err := x.IsValid(); err != nil {
		return fmt.Errorf("validation failed: %w", err)
	}
	tb, err := tbs.GetByEpoch(x.Block.Epoch)
	if err != nil {
		return fmt.Errorf("failed to get trust base for block verification, epoch %d: %w", x.Block.Epoch, err)
	}
	// the block's QC is verified by the rule of its own epoch, in the wire form that epoch signs with
	if err := x.Block.VerifyWith(tbs); err != nil {
		return fmt.Errorf("block verification failed: %w", err)
	}
	bb, err := x.Block.Bytes()
	if err != nil {
		return fmt.Errorf("block serialization failed: %w", err)
	}
	if _, err := tb.VerifySignature(bb, x.Signature, x.Block.Author); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	// Optional timeout certificate
	if x.LastRoundTc != nil {
		if err := x.LastRoundTc.Verify(tbs); err != nil {
			return fmt.Errorf("invalid timeout certificate: %w", err)
		}
	}
	return nil
}

func (x *ProposalMsg) Sign(signer crypto.Signer) error {
	if signer == nil {
		return errSignerIsNil
	}
	if err := x.IsValid(); err != nil {
		return fmt.Errorf("invalid proposal: %w", err)
	}

	// Sign block hash
	hash, err := x.Block.Hash(gocrypto.SHA256)
	if err != nil {
		return fmt.Errorf("block hash failed: %w", err)
	}
	signature, err := signer.SignHash(hash)
	if err != nil {
		return fmt.Errorf("sign failed: %w", err)
	}
	x.Signature = signature
	return nil
}
