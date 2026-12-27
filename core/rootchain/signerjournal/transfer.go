package signerjournal

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

// A transfer package moves custody to one destination home. It is the complete signing state of the key (every record set, each listed in
// full), the source's position, the transfer's nonce and destination, and the consensus private key sealed to the destination's receiving key;
// the whole package is signed by the consensus key itself. Import verifies that signature over the exact bytes before anything is written, so a
// package with a record removed, a set missing or another destination is refused; the destination's fence consumes the nonce, so a package is
// imported once. The source erases the key when it seals it.

const (
	packageVersion = 3
	packageDomain  = "unicity/signer-transfer/3"
	sealInfo       = "unicity/signer-transfer/3/seal"
)

// EpochMarks are the marks of one epoch.
type EpochMarks struct {
	_     struct{} `cbor:",toarray"`
	Epoch uint64
	Marks Marks
}

// Decision is one recorded signing decision.
type Decision struct {
	_            struct{} `cbor:",toarray"`
	Kind         DecisionKind
	Epoch, Round uint64
	Statement    []byte
	Message      []byte
}

// RawEntry is one recorded consensus signature.
type RawEntry struct {
	_      struct{} `cbor:",toarray"`
	Digest [32]byte
	Record RawSignature
}

// ViewEntry is the readiness decision of one view.
type ViewEntry struct {
	_      struct{} `cbor:",toarray"`
	Intent [32]byte
	View   uint64
	Record ViewRecord
}

// AssemblyEntry is the assembly of one view.
type AssemblyEntry struct {
	_      struct{} `cbor:",toarray"`
	Intent [32]byte
	Slot   uint64
	Record AssemblyRecord
}

// EnrollmentEntry is one enrollment decision at its slot.
type EnrollmentEntry struct {
	_      struct{} `cbor:",toarray"`
	Slot   [32]byte
	Record EnrollmentRecord
}

// Source is where a package comes from: a journal at its identity, position and session, or a fenced root store.
type Source struct {
	_         struct{} `cbor:",toarray"`
	JournalID [16]byte
	Seq       uint64
	Session   uint64
	Home      [32]byte
	RootStore bool
}

type sealed struct {
	_          struct{} `cbor:",toarray"`
	Ephemeral  []byte
	Ciphertext []byte
}

// Package is the content of a transfer package.
type Package struct {
	_             struct{} `cbor:",toarray"`
	Version       uint32
	Binding       Binding
	Source        Source
	Transfer      Transfer
	Mode          Mode
	Evidence      [32]byte
	AdmittedEpoch uint64
	MaxEpoch      uint64
	Marks         []EpochMarks
	Proposal      Proposal
	Decisions     []Decision
	Raw           []RawEntry
	Views         []ViewEntry
	Assemblies    []AssemblyEntry
	Enrollments   []EnrollmentEntry
	Sealed        sealed
	RoundTC       []byte
}

type signedPackage struct {
	_         struct{} `cbor:",toarray"`
	Package   []byte
	Signature []byte
}

func packageMessage(pkg []byte) []byte {
	return append(append([]byte(packageDomain), 0), pkg...)
}

// Commitment is the digest that identifies a package: of its exact signed bytes.
func Commitment(raw []byte) [32]byte { return sha256.Sum256(raw) }

func sealKey(priv []byte, destination, nonce [32]byte, pub []byte) (sealed, error) {
	dest, err := ecdh.X25519().NewPublicKey(destination[:])
	if err != nil {
		return sealed{}, fmt.Errorf("%w: destination home: %w", ErrTransferDestination, err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return sealed{}, err
	}
	shared, err := eph.ECDH(dest)
	if err != nil {
		return sealed{}, err
	}
	gcm, err := sealCipher(shared, eph.PublicKey().Bytes(), destination)
	if err != nil {
		return sealed{}, err
	}
	ct := gcm.Seal(nil, make([]byte, gcm.NonceSize()), priv, append(nonce[:], pub...))
	return sealed{Ephemeral: eph.PublicKey().Bytes(), Ciphertext: ct}, nil
}

func sealCipher(shared, ephemeral []byte, destination [32]byte) (cipher.AEAD, error) {
	salt := append(bytes.Clone(ephemeral), destination[:]...)
	k, err := hkdf.Key(sha256.New, shared, salt, sealInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func openKey(s sealed, receive []byte, destination, nonce [32]byte, pub []byte) ([]byte, error) {
	recv, err := ecdh.X25519().NewPrivateKey(receive)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().NewPublicKey(s.Ephemeral)
	if err != nil {
		return nil, fmt.Errorf("%w: sealed key: %w", ErrNotATransfer, err)
	}
	shared, err := recv.ECDH(eph)
	if err != nil {
		return nil, fmt.Errorf("%w: sealed key: %w", ErrNotATransfer, err)
	}
	gcm, err := sealCipher(shared, s.Ephemeral, destination)
	if err != nil {
		return nil, err
	}
	priv, err := gcm.Open(nil, make([]byte, gcm.NonceSize()), s.Ciphertext, append(nonce[:], pub...))
	if err != nil {
		return nil, fmt.Errorf("%w: the sealed key does not open with this home's receiving key", ErrTransferDestination)
	}
	return priv, nil
}

// sign seals the key into p, signs the package with it and encodes it.
func signPackage(p Package, key abcrypto.Signer) ([]byte, error) {
	shared, err := key.MarshalPrivateKey()
	if err != nil {
		return nil, err
	}
	priv := bytes.Clone(shared) // the signer may return its own key bytes: only this copy is wiped
	defer clear(priv)
	if p.Sealed, err = sealKey(priv, p.Transfer.Destination, p.Transfer.Nonce, p.Binding.Key); err != nil {
		return nil, err
	}
	raw, err := types.Cbor.Marshal(p)
	if err != nil {
		return nil, err
	}
	sig, err := key.SignBytes(packageMessage(raw))
	if err != nil {
		return nil, err
	}
	return types.Cbor.Marshal(signedPackage{Package: raw, Signature: sig})
}

// readPackage decodes and authenticates a package: the signature of the binding's key over the exact package bytes, and every record set.
func readPackage(raw []byte) (Package, error) {
	var s signedPackage
	if err := types.Cbor.Unmarshal(raw, &s); err != nil {
		return Package{}, fmt.Errorf("%w: %w", ErrNotATransfer, err)
	}
	var p Package
	if err := types.Cbor.Unmarshal(s.Package, &p); err != nil {
		// Older packages have fewer fields than the current fixed-length array.
		var fields []cbor.RawMessage
		if types.Cbor.Unmarshal(s.Package, &fields) != nil || len(fields) == 0 || types.Cbor.Unmarshal(fields[0], &p.Version) != nil || p.Version == packageVersion {
			return Package{}, fmt.Errorf("%w: %w", ErrNotATransfer, err)
		}
	}
	if p.Version != packageVersion {
		return Package{}, fmt.Errorf("%w: transfer package version %d is unsupported. Import requires version %d.", ErrNotATransfer, p.Version, packageVersion)
	}
	if err := p.Binding.valid(); err != nil {
		return Package{}, fmt.Errorf("%w: %w", ErrNotATransfer, err)
	}
	v, err := abcrypto.NewVerifierSecp256k1(p.Binding.Key)
	if err != nil {
		return Package{}, fmt.Errorf("%w: key: %w", ErrNotATransfer, err)
	}
	if err := v.VerifyBytes(s.Signature, packageMessage(s.Package)); err != nil {
		return Package{}, fmt.Errorf("%w: the package is not signed by its key: %w", ErrNotATransfer, err)
	}
	if err := p.check(); err != nil {
		return Package{}, err
	}
	return p, nil
}

// check refuses records the package cannot hold: a decision above its epoch's mark, a signature in an epoch past the package's history,
// duplicate or unordered records, empty statements or signatures.
func (p Package) check() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrNotATransfer, fmt.Sprintf(format, args...))
	}
	if p.Transfer.Destination == ([32]byte{}) || p.Transfer.Nonce == ([32]byte{}) {
		return bad("no destination or nonce")
	}
	if p.Mode != ModeFirstUse && p.Mode != ModeReturning {
		return bad("mode %d", p.Mode)
	}
	marks := map[uint64]Marks{}
	var last uint64
	for i, m := range p.Marks {
		if i > 0 && m.Epoch <= last {
			return bad("marks out of order")
		}
		last = m.Epoch
		marks[m.Epoch] = m.Marks
	}
	var prev []byte
	for _, d := range p.Decisions {
		k := decisionKey(d.Kind, d.Epoch, d.Round)
		if prev != nil && bytes.Compare(prev, k) >= 0 {
			return bad("decisions out of order")
		}
		prev = k
		if (d.Kind != DecisionVote && d.Kind != DecisionTimeout) || len(d.Statement) == 0 || len(d.Message) == 0 {
			return bad("an empty or unknown decision at epoch %d round %d", d.Epoch, d.Round)
		}
		if d.Epoch > p.MaxEpoch || d.Round > marks[d.Epoch].Voted {
			return bad("a decision at epoch %d round %d beyond the package's marks", d.Epoch, d.Round)
		}
	}
	prev = nil
	for _, r := range p.Raw {
		if prev != nil && bytes.Compare(prev, r.Digest[:]) >= 0 {
			return bad("raw signatures out of order")
		}
		prev = r.Digest[:]
		if len(r.Record.Signature) == 0 || r.Record.Epoch > p.MaxEpoch {
			return bad("a raw signature without a signature or past the package's history")
		}
	}
	prev = nil
	for _, v := range p.Views {
		k := viewKey(v.Intent, v.View)
		if prev != nil && bytes.Compare(prev, k) >= 0 {
			return bad("views out of order")
		}
		prev = k
		if v.Record.CandidateDigest == ([32]byte{}) || (len(v.Record.Readiness) == 0 && len(v.Record.Support) == 0) {
			return bad("an empty view record")
		}
	}
	prev = nil
	for _, a := range p.Assemblies {
		k := viewKey(a.Intent, a.Slot)
		if prev != nil && bytes.Compare(prev, k) >= 0 {
			return bad("assemblies out of order")
		}
		prev = k
		if a.Record.CandidateDigest == ([32]byte{}) || len(a.Record.Signature) == 0 {
			return bad("an empty assembly record")
		}
	}
	prev = nil
	for _, e := range p.Enrollments {
		k := enrollmentKey(e.Record.Kind, e.Slot)
		if prev != nil && bytes.Compare(prev, k) >= 0 {
			return bad("enrollments out of order")
		}
		prev = k
		if e.Record.Kind < EnrollStanding || e.Record.Kind > EnrollCustodyRegister || len(e.Record.Statement) == 0 || e.Record.Digest == ([32]byte{}) {
			return bad("an empty or unknown enrollment record")
		}
	}
	if p.Proposal.Round != 0 && p.Proposal.Epoch > p.MaxEpoch {
		return bad("a proposal reservation past the package's history")
	}
	return nil
}

// readState reads every record of a journal in one transaction.
func readState(tx *bbolt.Tx, p *Package) error {
	if err := checkBuckets(tx); err != nil {
		return err
	}
	var err error
	p.RoundTC = readRoundTC(tx)
	if p.Proposal, err = readProposal(tx); err != nil {
		return err
	}
	if err := tx.Bucket(bucketMarks).ForEach(func(k, v []byte) error {
		if len(k) != 8 {
			return fmt.Errorf("%w: marks key", ErrCorrupt)
		}
		e := EpochMarks{Epoch: beUint64(k)}
		if err := types.Cbor.Unmarshal(v, &e.Marks); err != nil {
			return fmt.Errorf("%w: marks: %w", ErrCorrupt, err)
		}
		p.Marks = append(p.Marks, e)
		return nil
	}); err != nil {
		return err
	}
	if err := tx.Bucket(bucketDecisions).ForEach(func(k, v []byte) error {
		if len(k) != 17 {
			return fmt.Errorf("%w: decision key", ErrCorrupt)
		}
		st, msg, err := splitDecision(v)
		if err != nil {
			return err
		}
		p.Decisions = append(p.Decisions, Decision{Kind: DecisionKind(k[0]), Epoch: beUint64(k[1:9]), Round: beUint64(k[9:]), Statement: st, Message: msg})
		return nil
	}); err != nil {
		return err
	}
	if err := tx.Bucket(bucketRaw).ForEach(func(k, v []byte) error {
		if len(k) != 32 {
			return fmt.Errorf("%w: raw key", ErrCorrupt)
		}
		e := RawEntry{Digest: [32]byte(k)}
		if err := types.Cbor.Unmarshal(v, &e.Record); err != nil {
			return fmt.Errorf("%w: raw: %w", ErrCorrupt, err)
		}
		p.Raw = append(p.Raw, e)
		return nil
	}); err != nil {
		return err
	}
	if err := tx.Bucket(bucketViews).ForEach(func(k, v []byte) error {
		if len(k) != 40 {
			return fmt.Errorf("%w: view key", ErrCorrupt)
		}
		e := ViewEntry{Intent: [32]byte(k[:32]), View: beUint64(k[32:])}
		if err := types.Cbor.Unmarshal(v, &e.Record); err != nil {
			return fmt.Errorf("%w: view: %w", ErrCorrupt, err)
		}
		p.Views = append(p.Views, e)
		return nil
	}); err != nil {
		return err
	}
	if err := tx.Bucket(bucketAssemblies).ForEach(func(k, v []byte) error {
		if len(k) != 40 {
			return fmt.Errorf("%w: assembly key", ErrCorrupt)
		}
		e := AssemblyEntry{Intent: [32]byte(k[:32]), Slot: beUint64(k[32:])}
		if err := types.Cbor.Unmarshal(v, &e.Record); err != nil {
			return fmt.Errorf("%w: assembly: %w", ErrCorrupt, err)
		}
		p.Assemblies = append(p.Assemblies, e)
		return nil
	}); err != nil {
		return err
	}
	return tx.Bucket(bucketEnrollments).ForEach(func(k, v []byte) error {
		if len(k) != 33 {
			return fmt.Errorf("%w: enrollment key", ErrCorrupt)
		}
		e := EnrollmentEntry{Slot: [32]byte(k[1:])}
		if err := types.Cbor.Unmarshal(v, &e.Record); err != nil {
			return fmt.Errorf("%w: enrollment: %w", ErrCorrupt, err)
		}
		if e.Record.Kind != EnrollmentKind(k[0]) {
			return fmt.Errorf("%w: an enrollment record under another kind", ErrCorrupt)
		}
		p.Enrollments = append(p.Enrollments, e)
		return nil
	})
}

func beUint64(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v
}

// writeState writes a package's records into a new journal.
func writeState(tx *bbolt.Tx, p Package) error {
	if _, err := keepRoundTC(tx, MarkRaise{TC: p.RoundTC}, 0); err != nil {
		return err
	}
	for _, m := range p.Marks {
		if err := writeMarks(tx, m.Epoch, m.Marks); err != nil {
			return err
		}
	}
	if p.Proposal.Round != 0 {
		if err := writeProposal(tx, p.Proposal); err != nil {
			return err
		}
	}
	for _, d := range p.Decisions {
		if err := tx.Bucket(bucketDecisions).Put(decisionKey(d.Kind, d.Epoch, d.Round), decisionValue(d.Statement, d.Message)); err != nil {
			return err
		}
	}
	put := func(bucket, key []byte, v any) error {
		raw, err := types.Cbor.Marshal(v)
		if err != nil {
			return err
		}
		return tx.Bucket(bucket).Put(key, raw)
	}
	for _, r := range p.Raw {
		if err := put(bucketRaw, r.Digest[:], r.Record); err != nil {
			return err
		}
	}
	for _, v := range p.Views {
		if err := put(bucketViews, viewKey(v.Intent, v.View), v.Record); err != nil {
			return err
		}
	}
	for _, a := range p.Assemblies {
		if err := put(bucketAssemblies, viewKey(a.Intent, a.Slot), a.Record); err != nil {
			return err
		}
	}
	for _, e := range p.Enrollments {
		if err := put(bucketEnrollments, enrollmentKey(e.Record.Kind, e.Slot), e.Record); err != nil {
			return err
		}
	}
	return nil
}

// ExportTransfer transfers a home's custody out to one destination home and returns the package. It waits for the signing operations in
// flight, fences the journal (it signs nothing more), builds and signs the package with the key sealed to the destination, and erases the key
// from the fence. An interrupted export is resumed by calling it again with the same destination; another destination is refused, since the
// first package may already have been delivered.
func ExportTransfer(dir string, b Binding, destination [32]byte) ([]byte, error) {
	if destination == ([32]byte{}) {
		return nil, fmt.Errorf("%w: no destination home", ErrTransferDestination)
	}
	f, err := openFence(dir)
	if err != nil {
		return nil, err
	}
	r, err := f.read()
	if err != nil {
		_ = f.close()
		return nil, err
	}
	if r.State == FenceTransferredOut {
		defer f.close()
		if len(b.Key) != 0 && !equalKey(r.Pub, b.Key) {
			return nil, ErrBinding
		}
		if r.OutgoingTo != destination || len(r.Outgoing) == 0 {
			return nil, fmt.Errorf("%w: custody was transferred out to another home", ErrTransferDestination)
		}
		if err := f.compact(); err != nil {
			return nil, err
		}
		return bytes.Clone(r.Outgoing), nil
	}
	j, err := openWith(dir, f, b)
	if err != nil {
		_ = f.close()
		return nil, err
	}
	defer j.Close()
	j.sections.Lock()
	defer j.sections.Unlock()
	var t Transfer
	if err := j.write(func(h Header) error {
		if destination == h.Home {
			return fmt.Errorf("%w: the destination is this home", ErrTransferDestination)
		}
		switch h.State {
		case StateActive:
			return nil
		case StateTransferred:
			if h.Transfer == nil || h.Transfer.Destination != destination {
				return fmt.Errorf("%w: the journal was fenced for another home", ErrTransferDestination)
			}
			return nil
		}
		return h.Usable()
	}, func(_ *bbolt.Tx, h *Header) error {
		if h.State == StateActive {
			nt := Transfer{Session: h.Session, Destination: destination}
			if _, err := rand.Read(nt.Nonce[:]); err != nil {
				return err
			}
			h.State, h.Transfer, h.Gate = StateTransferred, &nt, Gate{}
		}
		t = *h.Transfer
		return nil
	}); err != nil {
		return nil, err
	}
	var p Package
	if err := j.db.View(func(tx *bbolt.Tx) error {
		h, err := readHeader(tx)
		if err != nil {
			return err
		}
		p = Package{Version: packageVersion, Binding: h.Binding, Source: Source{JournalID: h.ID, Seq: h.Seq, Session: h.Session, Home: h.Home},
			Transfer: t, Mode: h.Mode, Evidence: h.Evidence, AdmittedEpoch: h.AdmittedEpoch, MaxEpoch: h.MaxEpoch}
		return readState(tx, &p)
	}); err != nil {
		return nil, err
	}
	raw, err := signPackage(p, j.key)
	if err != nil {
		return nil, err
	}
	if err := j.fence.eraseKey(func(r *fenceRecord) error {
		r.State, r.Outgoing, r.OutgoingTo = FenceTransferredOut, raw, destination
		return nil
	}); err != nil {
		return nil, err
	}
	j.key = nil
	return raw, nil
}

// SigningState is a key's authoritative signing state as a root store holds it, for a transfer out of a root store: the epoch of its safety
// record and the marks there (with the lock QC), the proposal reservation, every recorded decision, and the readiness decisions the root's
// handoff member made.
type SigningState struct {
	Epoch     uint64
	Marks     Marks
	RoundTC   []byte
	Proposal  Proposal
	Decisions []Decision
	Views     []ViewEntry
}

// BuildTransfer builds the transfer package of a key whose signing state a root store held, sealed to the destination home and signed by the
// key. The caller fenced the root store first and erases the key from the source home once the package is durable.
func BuildTransfer(b Binding, key abcrypto.Signer, st SigningState, destination [32]byte) ([]byte, error) {
	if err := b.valid(); err != nil {
		return nil, err
	}
	if pub, err := publicKey(key); err != nil || !bytes.Equal(pub, b.Key) {
		return nil, fmt.Errorf("%w: the key is not the binding's", ErrBinding)
	}
	t := Transfer{Session: 1, Destination: destination}
	if _, err := rand.Read(t.Nonce[:]); err != nil {
		return nil, err
	}
	p := Package{Version: packageVersion, Binding: b, Source: Source{RootStore: true}, Transfer: t, Mode: ModeReturning, AdmittedEpoch: st.Epoch,
		MaxEpoch: st.Epoch, Proposal: st.Proposal, RoundTC: st.RoundTC}
	marks := map[uint64]Marks{}
	if st.Epoch != 0 {
		marks[st.Epoch] = st.Marks
	}
	for _, d := range st.Decisions {
		p.MaxEpoch = max(p.MaxEpoch, d.Epoch)
		m := marks[d.Epoch]
		m.Voted = max(m.Voted, d.Round)
		marks[d.Epoch] = m
	}
	if st.Proposal.Round != 0 {
		p.MaxEpoch = max(p.MaxEpoch, st.Proposal.Epoch)
	}
	for e, m := range marks {
		p.Marks = append(p.Marks, EpochMarks{Epoch: e, Marks: m})
	}
	slices.SortFunc(p.Marks, func(a, b EpochMarks) int { return cmp.Compare(a.Epoch, b.Epoch) })
	p.Decisions = append(p.Decisions, st.Decisions...)
	slices.SortFunc(p.Decisions, func(a, b Decision) int {
		return bytes.Compare(decisionKey(a.Kind, a.Epoch, a.Round), decisionKey(b.Kind, b.Epoch, b.Round))
	})
	p.Views = append(p.Views, st.Views...)
	slices.SortFunc(p.Views, func(a, b ViewEntry) int { return bytes.Compare(viewKey(a.Intent, a.View), viewKey(b.Intent, b.View)) })
	if err := p.check(); err != nil {
		return nil, err
	}
	return signPackage(p, key)
}

// ReadPackage authenticates a package and returns its content (the key stays sealed).
func ReadPackage(raw []byte) (Package, error) { return readPackage(raw) }

func (p Package) verifyRoundTC(verify func(*rctypes.TimeoutCert) error) error {
	var tc rctypes.TimeoutCert
	if err := types.Cbor.Unmarshal(p.RoundTC, &tc); err != nil {
		return err
	}
	if err := tc.IsValid(); err != nil {
		return err
	}
	// A later vote can leave an earlier certificate in the journal.
	epoch := tc.Timeout.Epoch
	for _, m := range p.Marks {
		if m.Epoch == epoch && epoch <= p.MaxEpoch && tc.GetRound() < m.Marks.Voted {
			if verify == nil {
				return fmt.Errorf("a trusted verifier is required")
			}
			return verify(&tc)
		}
	}
	return fmt.Errorf("epoch %d round %d does not precede a recorded vote or timeout", epoch, tc.GetRound())
}

// Import installs a transfer package as the custody of the home: the package must be authentic and complete, name this home, be sealed to
// its receiving key and not have been imported here before, and its binding must be b (b.Key may be left empty to take the package's key).
// The imported journal continues past the transferred session.
func Import(dir string, raw []byte, b Binding) (*Journal, error) {
	return ImportWithRoundTC(dir, raw, b, nil)
}

// ImportWithRoundTC verifies a carried timeout certificate against the destination's
// trusted history before consuming the prepared import.
func ImportWithRoundTC(dir string, raw []byte, b Binding, verify func(*rctypes.TimeoutCert) error) (*Journal, error) {
	p, err := readPackage(raw)
	if err != nil {
		return nil, err
	}
	if len(b.Key) == 0 {
		b.Key = p.Binding.Key
	}
	if !p.Binding.Equal(b) {
		return nil, fmt.Errorf("%w: the package is of another deployment, identity or key", ErrBinding)
	}
	if p.RoundTC != nil {
		if err := p.verifyRoundTC(verify); err != nil {
			return nil, fmt.Errorf("%w: timeout certificate: %w", ErrNotATransfer, err)
		}
	}
	f, err := openFence(dir)
	if err != nil {
		return nil, err
	}
	r, err := f.read()
	_ = f.close()
	if err != nil {
		return nil, err
	}
	if r.consumed(p.Transfer.Nonce) {
		return nil, ErrConsumed
	}
	// the package is sealed to the one-time receiving key of this home's prepared import
	dest, ok := r.pending()
	if !ok {
		return nil, fmt.Errorf("%w: this home prepared no import (`signer-custody import-prepare`)", ErrTransferDestination)
	}
	if p.Transfer.Destination != dest {
		return nil, ErrTransferDestination
	}
	priv, err := openKey(p.Sealed, r.Pending, dest, p.Transfer.Nonce, p.Binding.Key)
	if err != nil {
		return nil, err
	}
	defer clear(priv)
	key, err := abcrypto.NewInMemorySecp256K1SignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("%w: sealed key: %w", ErrNotATransfer, err)
	}
	if pub, err := publicKey(key); err != nil || !bytes.Equal(pub, p.Binding.Key) {
		return nil, fmt.Errorf("%w: the sealed key is not the package's key", ErrNotATransfer)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	from := p.Transfer
	h := Header{Version: formatVersion, ID: id, Seq: 1, Binding: p.Binding, Mode: ModeReturning, Evidence: Commitment(raw),
		AdmittedEpoch: p.AdmittedEpoch, MaxEpoch: p.MaxEpoch, Session: max(p.Source.Session, from.Session) + 1, State: StateActive, ImportedFrom: &from}
	if err := install(dir, h, priv, &p.Transfer.Nonce, func(tx *bbolt.Tx) error { return writeState(tx, p) }); err != nil {
		return nil, err
	}
	return Open(dir, b)
}
