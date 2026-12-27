package signingauthority

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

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
// action, root binding and payee. A retired authority signs a RESUME only, and only while it may return.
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
	hs, pub, err := a.ethSigner(o.Action == vrregistration.StandingResume)
	if err != nil {
		return nil, err
	}
	if err := checkStandingBinding(r, a.enroll.NodeID, pub); err != nil {
		return nil, err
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
		release, err := a.recordStandingGenesisLocked(o.ID, digest)
		if err != nil {
			return nil, err
		}
		defer release() // the record and the signature are one decision: another lifetime waits until both are done
	}
	return ethSign(hs, digest)
}

// checkStandingBinding is the binding check SignStanding and StandingReady share: r is well formed, both keys are points of the curve, and its
// EVM node and key are this authority's enrolled node and key.
func checkStandingBinding(r vrregistration.Registration, node string, pub []byte) error {
	if err := r.ValidShape(); err != nil {
		return fmt.Errorf("%w: %v", ErrContextMismatch, err)
	}
	for _, k := range [][]byte{r.RootKey, r.EVMKey} {
		if _, err := abcrypto.NewVerifierSecp256k1(k); err != nil {
			return fmt.Errorf("%w: a key is not a point of the curve", ErrContextMismatch)
		}
	}
	if r.EVMNodeID != node || !bytes.Equal(r.EVMKey, pub) {
		return fmt.Errorf("%w: the standing offer names another EVM node or key than this authority's", ErrContextMismatch)
	}
	return nil
}

// StandingReady answers, without signing, recording or changing anything, whether SignStanding would sign offer o of binding r once the
// offer is authorized: the standing pin is expect; the action is valid; the key is held, healthy and not retired (one that may return
// signs a RESUME: ethSigner); r names this
// authority's enrolled EVM node and key; and the fence admits it: a fenced authority signs any offer; one waiting for its fence only the
// genesis offer, and only while its standing record is open and either empty or holding this very statement. An offer whose identity is
// not known yet (o.ID 0: before the allocation) passes the record only while it is empty. The policy entry is not checked: the operator
// authorizes the exact offer right before it asks for the signature. Operator channel only.
func (a *Authority) StandingReady(expect vrregistration.StandingDeployment, o vrregistration.StandingOffer, r vrregistration.Registration) error {
	_, gateErr := a.fenceGate()
	if gateErr != nil && (!errors.Is(gateErr, ErrFencePending) || !genesisStandingOffer(o)) {
		return gateErr
	}
	a.mu.Lock()
	preFence := a.fencePending
	var pin *vrregistration.StandingDeployment
	if a.registration != nil {
		pin = a.registration.Standing
	}
	_, pub, err := a.ethSigner(o.Action == vrregistration.StandingResume)
	node, path := a.enroll.NodeID, a.standingRecordPath
	a.mu.Unlock()
	switch {
	case pin == nil:
		return fmt.Errorf("%w: this authority was started without a standing deployment pin", ErrRegistrationUnauthorized)
	case expect != *pin:
		return fmt.Errorf("%w: the standing deployment is not this authority's pin", ErrRegistrationDeployment)
	case !validStandingAction(o.Action):
		return fmt.Errorf("%w: standing action %d", ErrRegistrationDomain, o.Action)
	case err != nil:
		return err
	}
	if err := checkStandingBinding(r, node, pub); err != nil {
		return err
	}
	switch {
	case !preFence:
		return nil
	case path == "":
		return fmt.Errorf("%w: this authority keeps no standing record, so it signs no standing statement before its fence", ErrFencePending)
	}
	rec, err := readStandingRecord(path)
	if err != nil {
		return err
	}
	if rec == nil || (!rec.Closed && rec.Digest == "") {
		return nil
	}
	digest := vrregistration.StandingDigest(*pin, o, r)
	if rec.Closed || o.ID == 0 || rec.ID != o.ID || rec.Digest != fmt.Sprintf("%x", digest[:]) {
		return fmt.Errorf("%w: before its fence this authority directory signs only the genesis statement it recorded (identity %d)", ErrStandingGenesisRecorded, rec.ID)
	}
	return nil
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
// fence (SignStanding). A record from an earlier (or a concurrent) lifetime in the same directory binds this one: its statement stays the
// only one, and a closed record keeps the exception closed. The record is read, decided on and written under an exclusive lock on
// <path>.lock, at the moment of signing or closing, never from a copy read earlier. Without this option no standing statement is signed
// before the fence.
func WithStandingRecord(path string) Option {
	return func(a *Authority) error {
		if path == "" {
			return errors.New("no standing record path")
		}
		// an unreadable record stops the authority at start rather than at the ceremony; the decision itself re-reads it under the lock
		if _, err := readStandingRecord(path); err != nil {
			return err
		}
		a.standingRecordPath = path
		return nil
	}
}

// standingRecordLockWait bounds how long a lifetime waits for another one's record decision.
var standingRecordLockWait = 10 * time.Second

// lockStandingRecord takes the exclusive lock that serializes the record's read, decision and write across the lifetimes (processes) that
// share the authority directory.
func lockStandingRecord(path string) (func(), error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the record's own lock file
	if err != nil {
		return nil, fmt.Errorf("opening the standing record lock: %w", err)
	}
	deadline := time.Now().Add(standingRecordLockWait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil // closing releases the lock
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("locking the standing record %s: %w", path, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// readStandingRecord reads the record (nil: none yet).
func readStandingRecord(path string) (*standingGenesisRecord, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied authority directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the standing record %s: %w", path, err)
	}
	var rec standingGenesisRecord
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil || rec.Format != standingGenesisRecordFormat {
		return nil, fmt.Errorf("the standing record %s is not a %s record", path, standingGenesisRecordFormat)
	}
	return &rec, nil
}

// recordStandingGenesisLocked admits a pre-fence standing signature of digest for identity id. Under the record lock it reads the record:
// the first statement is written durably; afterwards only the same statement is admitted, and nothing once the record is closed. On
// success the lock is still held and release frees it: the caller signs first.
func (a *Authority) recordStandingGenesisLocked(id uint64, digest vrword.Word) (release func(), err error) {
	if a.standingRecordPath == "" {
		return nil, fmt.Errorf("%w: this authority keeps no standing record, so it signs no standing statement before its fence", ErrFencePending)
	}
	unlock, err := lockStandingRecord(a.standingRecordPath)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			unlock()
		}
	}()
	rec, err := readStandingRecord(a.standingRecordPath)
	if err != nil {
		return nil, err
	}
	want := fmt.Sprintf("%x", digest[:])
	if rec != nil && (rec.Closed || rec.Digest != "") {
		if rec.Closed || rec.Digest != want || rec.ID != id {
			return nil, fmt.Errorf("%w: before its fence this authority directory signs only the genesis statement it recorded (identity %d)", ErrStandingGenesisRecorded, rec.ID)
		}
		// a retry of the recorded statement: the record it relies on is made durable before the signature
		if err := syncStandingRecord(a.standingRecordPath); err != nil {
			return nil, fmt.Errorf("making the recorded genesis standing statement durable: %w", err)
		}
		return unlock, nil
	}
	if err := writeDurable(a.standingRecordPath, standingGenesisRecord{Format: standingGenesisRecordFormat, ID: id, Digest: want}); err != nil {
		return nil, fmt.Errorf("recording the genesis standing statement: %w", err)
	}
	return unlock, nil
}

// closeStandingGenesisLocked closes the pre-fence exception durably (ProvisionFence), under the record lock.
func (a *Authority) closeStandingGenesisLocked() error {
	if a.standingRecordPath == "" {
		return nil
	}
	unlock, err := lockStandingRecord(a.standingRecordPath)
	if err != nil {
		return err
	}
	defer unlock()
	rec, err := readStandingRecord(a.standingRecordPath)
	if err != nil {
		return err
	}
	if rec != nil && rec.Closed {
		return syncStandingRecord(a.standingRecordPath) // a visible closure is relied on only once it is durable
	}
	closed := standingGenesisRecord{Format: standingGenesisRecordFormat, Closed: true}
	if rec != nil {
		closed.ID, closed.Digest = rec.ID, rec.Digest
	}
	return writeDurable(a.standingRecordPath, closed)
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
	return standingSyncDir(dir)
}

// standingSyncDir syncs a directory (a variable so that a test can make it fail).
var standingSyncDir = func(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the record's own directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// syncStandingRecord makes a record that is already visible durable before anything relies on it: a rename whose directory sync failed
// (in this lifetime or an earlier one) is visible but may not survive a crash. The file, then its directory.
func syncStandingRecord(path string) error {
	f, err := os.Open(path) // #nosec G304 -- operator supplied authority directory
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return standingSyncDir(filepath.Dir(path))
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
