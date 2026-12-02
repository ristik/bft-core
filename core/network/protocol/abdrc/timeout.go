package abdrc

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
	"github.com/unicitynetwork/bft-go-base/util"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	abdrc "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

type TimeoutMsg struct {
	_         struct{}           `cbor:",toarray"`
	Timeout   *abdrc.Timeout     `json:"timeout"`
	Author    string             `json:"author"`
	Signature hex.Bytes          `json:"signature"`
	LastTC    *abdrc.TimeoutCert `json:"lastTc,omitempty"` // TC for Timeout.Round−1 if Timeout.HighQC.Round != Timeout.Round−1 (nil otherwise)
	// Scheme is the signing scheme of the wire form: 0 or 1 is the legacy form, 2 the domain-bound form [2, payload]. It is not
	// part of the legacy encoding; the epoch of the timeout decides which one a verifier accepts.
	Scheme uint64 `cbor:"-" json:"-"`

	// wire is the SHA-256 of the exact bytes the message was decoded from, set by UnmarshalCBOR and by nothing else; zero (hasWire false) for a
	// message built in memory. It is not part of any encoding. See TakeWireDigest.
	//
	// OWNERSHIP INVARIANT: the digest describes the message only while nothing has changed it since decoding, and the consensus cache skips the
	// verification of a message whose digest matches a verified one (#982). Nothing enforces this: the fields stay mutable. Any path that
	// decodes a message and then edits it (a field, a nested certificate, a map) must first call TakeWireDigest to drop the digest, so that
	// the edited message is encoded and verified as what it now is.
	wire    [sha256.Size]byte
	hasWire bool
}

type timeoutMsgWire TimeoutMsg

type timeoutMsgV2Wire struct {
	_       struct{} `cbor:",toarray"`
	Scheme  uint64
	Payload timeoutMsgWire
}

// MarshalCBOR writes the legacy array, or the scheme wrapper for a scheme 2 message.
func (x TimeoutMsg) MarshalCBOR() ([]byte, error) {
	if x.Scheme == votesig.SchemeDomainBound {
		return types.Cbor.Marshal(timeoutMsgV2Wire{Scheme: x.Scheme, Payload: timeoutMsgWire(x)})
	}
	return types.Cbor.Marshal(timeoutMsgWire(x))
}

// UnmarshalCBOR reads the legacy array or the scheme 2 wrapper; any other wrapper version is refused before anything is
// verified.
func (x *TimeoutMsg) UnmarshalCBOR(data []byte) error {
	wrapped, err := votesig.PeekWrapper(data)
	if err != nil {
		return err
	}
	if wrapped {
		var w timeoutMsgV2Wire
		if err := types.Cbor.Unmarshal(data, &w); err != nil {
			return err
		}
		*x = TimeoutMsg(w.Payload)
		x.Scheme = votesig.SchemeDomainBound
		x.wire, x.hasWire = sha256.Sum256(data), true
		return nil
	}
	var legacy timeoutMsgWire
	if err := types.Cbor.Unmarshal(data, &legacy); err != nil {
		return err
	}
	*x = TimeoutMsg(legacy)
	x.Scheme = 0
	x.wire, x.hasWire = sha256.Sum256(data), true
	return nil
}

// TakeWireDigest returns the SHA-256 of the exact bytes this message was decoded from and forgets it, so that it is returned at most once: ok is
// false for a message that was not decoded (built or signed in memory) or whose digest was already taken. Decoding is deterministic, so two
// messages with the same wire digest were decoded from the same bytes and have the same content; that is the only claim it supports, and only
// for a message that nothing changed after decoding. The consensus loop takes it when it first handles a received message, before anything
// else can touch the message; any later handling of the same object (a replay) encodes the message instead.
//
// A message without a digest is not written to: a message built in memory is shared by reference (the network loops a node's own vote
// back as the same object, and the node keeps and resends it), and its readers must not see a write from a receiver (#1191). Only the
// first take of a decoded message writes, and a decoded message has one owner (see the invariant on the wire field).
func (x *TimeoutMsg) TakeWireDigest() (digest [sha256.Size]byte, ok bool) {
	if !x.hasWire {
		return digest, false
	}
	digest = x.wire
	x.wire, x.hasWire = [sha256.Size]byte{}, false
	return digest, true
}

func (x *TimeoutMsg) signingScheme() uint64 {
	if x.Scheme == votesig.SchemeDomainBound {
		return votesig.SchemeDomainBound
	}
	return votesig.SchemeLegacy
}

// Preimage is the scheme 2 bytes this timeout signs (PT) under cfg.
func (x *TimeoutMsg) Preimage(cfg votesig.Config) ([]byte, error) {
	t := votesig.Timeout{Epoch: x.Timeout.Epoch, Round: x.Timeout.Round, HighQcRound: x.Timeout.GetHqcRound(), Author: x.Author}
	if a := x.Timeout.Anchor; a != nil {
		if len(a.GenesisID) != 32 {
			return nil, fmt.Errorf("%w: anchor genesis id is %d bytes", votesig.ErrStatement, len(a.GenesisID))
		}
		t.Anchor = &votesig.Anchor{Epoch: a.Epoch, Slot: a.Slot}
		copy(t.Anchor.GenesisID[:], a.GenesisID)
	}
	return cfg.TimeoutPreimage(t)
}

// SignDomainBound signs the scheme 2 preimage with the same key and marks the message as scheme 2.
func (x *TimeoutMsg) SignDomainBound(s crypto.Signer, cfg votesig.Config) error {
	if err := x.IsValid(); err != nil {
		return fmt.Errorf("timeout validation failed, %w", err)
	}
	pt, err := x.Preimage(cfg)
	if err != nil {
		return err
	}
	sig, err := s.SignBytes(pt)
	if err != nil {
		return fmt.Errorf("sign error, %w", err)
	}
	x.Signature, x.Scheme = sig, votesig.SchemeDomainBound
	return nil
}

// NewTimeoutMsg constructs a new atomic broadcast timeout message
func NewTimeoutMsg(timeout *abdrc.Timeout, author string, lastTC *abdrc.TimeoutCert) *TimeoutMsg {
	return &TimeoutMsg{Timeout: timeout, Author: author, LastTC: lastTC}
}

func (x *TimeoutMsg) Bytes() []byte {
	var b bytes.Buffer
	b.Write(util.Uint64ToBytes(x.Timeout.Round))
	b.Write(util.Uint64ToBytes(x.Timeout.Epoch))
	b.Write(util.Uint64ToBytes(x.Timeout.GetHqcRound()))
	if x.Timeout.Anchor != nil {
		b.WriteByte(1)
		b.Write(x.Timeout.Anchor.GenesisID)
		b.Write(util.Uint64ToBytes(x.Timeout.Anchor.Epoch))
		b.Write(util.Uint64ToBytes(x.Timeout.Anchor.Slot))
	}
	b.Write([]byte(x.Author))
	return b.Bytes()
}

func (x *TimeoutMsg) IsValid() error {
	if x.Timeout == nil {
		return fmt.Errorf("timeout info is nil")
	}
	if err := x.Timeout.IsValid(); err != nil {
		return fmt.Errorf("invalid timeout data: %w", err)
	}
	if x.Author == "" {
		return fmt.Errorf("timeout message is missing author")
	}

	// if highQC is not for previous round we must have TC for previous round
	if prevRound := x.GetRound() - 1; prevRound != x.Timeout.GetHqcRound() {
		if x.LastTC == nil {
			return fmt.Errorf("last TC is missing for round %d", prevRound)
		}
		if err := x.LastTC.IsValid(); err != nil {
			return fmt.Errorf("invalid timeout certificate: %w", err)
		}
		if prevRound != x.LastTC.GetRound() {
			return fmt.Errorf("last TC must be for round %d but is for round %d", prevRound, x.LastTC.GetRound())
		}
	}
	return nil
}

func (x *TimeoutMsg) Verify(tbs *trustbase.TrustBaseStore) error {
	if err := x.IsValid(); err != nil {
		return fmt.Errorf("validation failed: %w", err)
	}
	timeoutTrustBase, err := tbs.GetByEpoch(x.Timeout.Epoch)
	if err != nil {
		return fmt.Errorf("failed to get trust base for timeout verification, epoch %d: %w", x.Timeout.Epoch, err)
	}
	cfg, err := tbs.SigningConfig(x.Timeout.Epoch)
	if err != nil {
		return err
	}
	if x.signingScheme() != cfg.Scheme {
		return fmt.Errorf("%w: timeout is scheme %d, epoch %d requires scheme %d", votesig.ErrScheme, x.signingScheme(), x.Timeout.Epoch, cfg.Scheme)
	}
	signed := x.Bytes()
	if cfg.Scheme == votesig.SchemeDomainBound {
		if err := votesig.CheckSignatureShape(x.Signature); err != nil {
			return err
		}
		if signed, err = x.Preimage(cfg); err != nil {
			return err
		}
	}
	if _, err := timeoutTrustBase.VerifySignature(signed, x.Signature, x.Author); err != nil {
		return fmt.Errorf("signature verification failed: %w", votesig.BadSignature(err))
	}
	if err := x.Timeout.Verify(tbs); err != nil {
		return fmt.Errorf("timeout data verification failed: %w", err)
	}
	if x.LastTC != nil {
		if err := x.LastTC.Verify(tbs); err != nil {
			return fmt.Errorf("invalid last TC: %w", err)
		}
	}
	return nil
}

func (x *TimeoutMsg) Sign(s crypto.Signer) error {
	if err := x.IsValid(); err != nil {
		return fmt.Errorf("timeout validation failed, %w", err)
	}
	sig, err := s.SignBytes(x.Bytes())
	if err != nil {
		return fmt.Errorf("sign error, %w", err)
	}
	x.Signature = sig
	return nil
}

func (x *TimeoutMsg) GetRound() uint64 {
	if x == nil || x.Timeout == nil {
		return 0
	}
	return x.Timeout.Round
}
