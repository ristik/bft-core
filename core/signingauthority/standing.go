package signingauthority

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

// Standing consent (#1511 Part C). The validator's EVM key signs the standing statement (vrregistration.StandingDigest) of one exact
// binding, as it signs a registration digest: typed inputs only, the digest computed inside the authority from the pinned standing
// deployment and the request, for this authority's own enrolled node and key, and only for an offer the operator authorized. Operator
// channel only.

// StandingAuthorization is one standing offer the operator authorized this authority to sign: the owner, the identity, the custody
// generation, the binding version, the action nonce and action, the root node binding and the payee. The EVM node and key are always the
// authority's own and are not part of the authorization.
type StandingAuthorization struct {
	Owner             [20]byte
	ID                uint64
	CustodyGeneration uint64
	Version           uint64
	Nonce             uint64
	Action            vrregistration.StandingAction
	RootNodeID        string
	RootKey           []byte
	Payee             [20]byte
}

// StandingRequest asks for the EVM key's signature of one standing statement.
type StandingRequest struct {
	Offer        vrregistration.StandingOffer
	Registration vrregistration.Registration
}

// genesisStandingOffer is the offer shape of a genesis seat (vr-genesis standing-request).
func genesisStandingOffer(o vrregistration.StandingOffer) bool {
	return o.Action == vrregistration.StandingEnroll && o.Version == 1 && o.Nonce == 0
}

func validStandingAction(a vrregistration.StandingAction) bool {
	return a == vrregistration.StandingEnroll || a == vrregistration.StandingReplace || a == vrregistration.StandingResume
}

// checkStandingDeployment requires a complete standing pin that names the registration pin's deployment (one VR deployment per authority).
func checkStandingDeployment(reg RegistrationDeployment, d vrregistration.StandingDeployment) error {
	switch {
	case d.RootNetwork == 0 || d.RootGenesis == [32]byte{}:
		return fmt.Errorf("the standing deployment pin needs the root network and the root genesis")
	case [32]byte(d.Network) != reg.Network || [32]byte(d.ChainID) != reg.ChainID || d.Registry != reg.Registry:
		return fmt.Errorf("%w: the standing deployment names another network word, chain id or registry than the registration pin", ErrRegistrationDeployment)
	case (d.Custody == [20]byte{}) != (d.Election == [20]byte{}):
		return fmt.Errorf("the standing deployment pins both custody and election (PoS) or neither (PoA)")
	}
	return nil
}

func copyStandingAuthorizations(in []StandingAuthorization) ([]StandingAuthorization, error) {
	var out []StandingAuthorization
	for _, x := range in {
		switch {
		case !validStandingAction(x.Action):
			return nil, fmt.Errorf("%w: standing policy entry action %d", ErrRegistrationDomain, x.Action)
		case x.ID == 0 || x.Version == 0:
			return nil, fmt.Errorf("standing policy entry: the identity id and the binding version are nonzero")
		case len(x.RootNodeID) < 1 || len(x.RootNodeID) > 128:
			return nil, fmt.Errorf("standing policy entry: the root node id is 1..128 bytes")
		case x.Owner == [20]byte{} || x.Payee == [20]byte{}:
			return nil, fmt.Errorf("standing policy entry: the owner and the payee are nonzero addresses")
		}
		if _, err := abcrypto.NewVerifierSecp256k1(x.RootKey); err != nil || len(x.RootKey) != 33 {
			return nil, fmt.Errorf("standing policy entry: the root key is not a 33-byte compressed point of the curve")
		}
		x.RootKey = bytes.Clone(x.RootKey)
		out = append(out, x)
	}
	return out, nil
}

// ReloadStandingAuthorizations replaces the authorized standing offers of a running authority (an identity's id, version and nonce are
// known only when the owner allocates or rotates). The caller names the standing deployment its list is for; it must equal the pin from
// startup. Nothing else changes. An authority started without a standing pin refuses it. Operator channel only.
func (a *Authority) ReloadStandingAuthorizations(expect vrregistration.StandingDeployment, list []StandingAuthorization) error {
	auth, err := copyStandingAuthorizations(list)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.registration == nil || a.registration.Standing == nil {
		return fmt.Errorf("%w: this authority was started without a standing deployment pin", ErrRegistrationUnauthorized)
	}
	if expect != *a.registration.Standing {
		return fmt.Errorf("%w: the standing policy is for another deployment than this authority's pin", ErrRegistrationDeployment)
	}
	p := *a.registration
	p.StandingAuthorized = auth
	a.registration = &p
	return nil
}

// SignStanding signs vrregistration.StandingDigest as low-s r||s||v with v 27/28, after it checked: a standing pin is configured; the
// action is enroll, replace or resume; the registration is well formed with both keys on the curve; its EVM node and key are exactly this
// authority's enrolled node and key; and a policy entry authorizes exactly this owner, identity, custody generation, version, nonce,
// action, root binding and payee.
//
// A pre-genesis authority (WithFencePending) signs only the genesis offer (enroll, version 1, nonce 0): the execution genesis commits to the
// genesis seats' standing consent, so its hash, which the fence pins, cannot exist before these signatures do. The statement itself is bound
// to the pinned root genesis, network word, chain and registry. That exception signs exactly one statement per authority directory: the
// first one is recorded durably (WithStandingRecord) before it is signed, only that same statement is signed again (a retry, also after a
// policy reload or a restart), and the exception closes for good when a fence is provisioned. Every other offer waits for the fence.
func (a *Authority) SignStanding(req StandingRequest) ([]byte, error) {
	if _, err := a.fenceGate(); err != nil && (!errors.Is(err, ErrFencePending) || !genesisStandingOffer(req.Offer)) {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	preFence := a.fencePending // read under mu: a fence provisioned since the gate makes this the ordinary, fenced path
	if a.registration == nil || a.registration.Standing == nil {
		return nil, fmt.Errorf("%w: this authority was started without a standing deployment pin", ErrRegistrationUnauthorized)
	}
	o, r := req.Offer, req.Registration
	if !validStandingAction(o.Action) {
		return nil, fmt.Errorf("%w: standing action %d", ErrRegistrationDomain, o.Action)
	}
	hs, pub, err := a.ethSigner()
	if err != nil {
		return nil, err
	}
	if err := r.ValidShape(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrContextMismatch, err)
	}
	for _, k := range [][]byte{r.RootKey, r.EVMKey} {
		if _, err := abcrypto.NewVerifierSecp256k1(k); err != nil {
			return nil, fmt.Errorf("%w: a key is not a point of the curve", ErrContextMismatch)
		}
	}
	if r.EVMNodeID != a.enroll.NodeID || !bytes.Equal(r.EVMKey, pub) {
		return nil, fmt.Errorf("%w: the standing offer names another EVM node or key than this authority's", ErrContextMismatch)
	}
	ok := false
	for _, x := range a.registration.StandingAuthorized {
		if x.Owner == o.Owner && x.ID == o.ID && x.CustodyGeneration == o.CustodyGeneration && x.Version == o.Version && x.Nonce == o.Nonce &&
			x.Action == o.Action && x.RootNodeID == r.RootNodeID && bytes.Equal(x.RootKey, r.RootKey) && x.Payee == r.Payee {
			ok = true
			break
		}
	}
	if !ok {
		return nil, fmt.Errorf("%w: no standing policy entry for this owner, identity, generation, version, nonce, action, root binding and payee", ErrRegistrationUnauthorized)
	}
	digest := vrregistration.StandingDigest(*a.registration.Standing, o, r)
	if preFence {
		if err := a.recordStandingGenesisLocked(o.ID, digest); err != nil {
			return nil, err
		}
	}
	return ethSign(hs, digest)
}

// ErrStandingGenesisRecorded refuses a pre-fence standing statement other than the one this authority directory already recorded, or any
// once the record was closed by a provisioned fence.
var ErrStandingGenesisRecorded = errors.New("signing-standing-genesis-recorded")

const standingGenesisRecordFormat = "unicity.signing-authority.standing-genesis/v1"

// standingGenesisRecord is the durable record of the pre-fence standing exception: the identity and the statement digest it signed (none
// yet: empty), and whether a fence has closed the exception.
type standingGenesisRecord struct {
	Format string `json:"format"`
	ID     uint64 `json:"id,omitempty"`
	Digest string `json:"digest,omitempty"`
	Closed bool   `json:"closed,omitempty"`
}

// WithStandingRecord names the file in the authority's directory that records the one genesis standing statement it may sign before its
// fence (SignStanding). A record from an earlier lifetime in the same directory is read and kept: its statement stays the only one, and a
// closed record keeps the exception closed. Without this option no standing statement is signed before the fence.
func WithStandingRecord(path string) Option {
	return func(a *Authority) error {
		if path == "" {
			return errors.New("no standing record path")
		}
		a.standingRecordPath = path
		raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied authority directory
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading the standing record %s: %w", path, err)
		}
		var rec standingGenesisRecord
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil || rec.Format != standingGenesisRecordFormat {
			return fmt.Errorf("the standing record %s is not a %s record", path, standingGenesisRecordFormat)
		}
		a.standingRecord = &rec
		return nil
	}
}

// recordStandingGenesisLocked admits a pre-fence standing signature of digest for identity id: the first one is written durably before it
// is signed; afterwards only the same statement is admitted, and nothing once the record is closed.
func (a *Authority) recordStandingGenesisLocked(id uint64, digest vrword.Word) error {
	if a.standingRecordPath == "" {
		return fmt.Errorf("%w: this authority keeps no standing record, so it signs no standing statement before its fence", ErrFencePending)
	}
	want := fmt.Sprintf("%x", digest[:])
	if rec := a.standingRecord; rec != nil && (rec.Closed || rec.Digest != "") {
		if rec.Closed || rec.Digest != want || rec.ID != id {
			return fmt.Errorf("%w: before its fence this authority signs only the genesis statement it recorded (identity %d)", ErrStandingGenesisRecorded, rec.ID)
		}
		return nil
	}
	rec := standingGenesisRecord{Format: standingGenesisRecordFormat, ID: id, Digest: want}
	if err := writeDurable(a.standingRecordPath, rec); err != nil {
		return fmt.Errorf("recording the genesis standing statement: %w", err)
	}
	a.standingRecord = &rec
	return nil
}

// closeStandingGenesisLocked closes the pre-fence exception durably (ProvisionFence).
func (a *Authority) closeStandingGenesisLocked() error {
	if a.standingRecordPath == "" || (a.standingRecord != nil && a.standingRecord.Closed) {
		return nil
	}
	rec := standingGenesisRecord{Format: standingGenesisRecordFormat, Closed: true}
	if a.standingRecord != nil {
		rec.ID, rec.Digest = a.standingRecord.ID, a.standingRecord.Digest
	}
	if err := writeDurable(a.standingRecordPath, rec); err != nil {
		return err
	}
	a.standingRecord = &rec
	return nil
}

// writeDurable replaces path with v's JSON: a synced temporary file renamed over it, then the directory synced.
func writeDurable(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir) // #nosec G304 -- the record's own directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// checkStandingLineage requires a standing pin to name the authority's own pinned root lineage: its network and its genesis id.
func (a *Authority) checkStandingLineage() error {
	if a.registration == nil || a.registration.Standing == nil {
		return nil
	}
	d := a.registration.Standing
	if a.lineage == nil {
		return fmt.Errorf("%w: a standing deployment pin needs the authority's root lineage pin (--lineage-genesis-trust-base) to compare with", ErrRegistrationDeployment)
	}
	h := a.lineage.History()
	if h.Network() != d.RootNetwork || h.Genesis() != [32]byte(d.RootGenesis) {
		return fmt.Errorf("%w: the standing deployment names root network %d genesis %x, the authority's lineage is network %d genesis %x",
			ErrRegistrationDeployment, d.RootNetwork, d.RootGenesis[:], h.Network(), h.Genesis())
	}
	return nil
}
