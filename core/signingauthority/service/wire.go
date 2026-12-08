package service

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/unicitynetwork/bft-core/core/signingauthority"
	"github.com/unicitynetwork/bft-go-base/types"
)

// protocolVersion is the version of this message set. A frame naming any other version is refused
// as signing-unsupported-version: nothing is coerced to fit, and there is no negotiation, because a
// profile that changed what a request means would change what the authority signs.
const protocolVersion uint64 = 1

/*
MaxFrameBytes bounds one message on the wire, and is refused BEFORE the body is read.

It is derived rather than chosen: a reserve message carries the complete proposed request, which the
authority bounds at MaxUnsignedRequestBytes, plus the certificate and the technical record that
authorize it. Those are small in every profile this serves, and the allowance below is generous
rather than tight, because the bound that decides what is signed is the authority's own. This one
decides what a listening process is willing to read.
*/
const MaxFrameBytes = 2*signingauthority.MaxUnsignedRequestBytes + 64*1024

// CredentialBytes is the length of a client or operator credential. They are bearer secrets drawn
// from the system random source, compared in constant time, and never derived from anything an
// operator names.
const CredentialBytes = 32

// errFrameTooLarge is the transport's own refusal, distinct from the authority's ErrRequestTooLarge:
// this one is decided on a length that has been read and a body that has not.
var errFrameTooLarge = errors.New("signing-frame-too-large")

// errWrongEndpoint is an operation asked of the endpoint that does not serve it: a client asking to
// replace a session, or an operator asking to sign. Endpoints do not fall back to each other.
var errWrongEndpoint = errors.New("signing-operation-not-served-here")

// ErrWrongEndpoint is the refusal a caller receives when an operation is not served on the endpoint it reached (for example a
// possession proof requested on the shard node's client socket).
var ErrWrongEndpoint = errWrongEndpoint

// errOperatorUnauthenticated is an operator-endpoint call without the operator credential.
var errOperatorUnauthenticated = errors.New("signing-operator-unauthenticated")

// errMalformed is a frame that decodes into nothing this protocol defines.
var errMalformed = errors.New("signing-malformed-message")

type op uint64

const (
	opReserve        op = 1
	opSign           op = 2
	opRetainResponse op = 3
	opRelease        op = 4
	opRestoreStatus  op = 5

	opReplaceSession op = 101
	opStatus         op = 102
	opEnrollment     op = 103
	// opCompleteEnrollment states a pending authority's shard configuration. It carries the whole
	// configuration, never a hash, because the authority checks the configuration names its own key.
	opCompleteEnrollment op = 104
	opAdvanceEpoch       op = 105
	// opSignHandoffPoP asks for the handoff possession proof the authority's own key owes a coupled handoff. Operator channel only.
	opSignHandoffPoP op = 106
	// opSignElectionPoP and opSignDelegationPossession ask for the two EVM possession signatures of the P85 contracts. Operator channel only.
	opSignElectionPoP          op = 107
	opSignDelegationPossession op = 108
	// opAdvanceWithProof is the proof-verified advance (#1085): one root activation bundle, which the authority verifies against its own
	// lineage. Operator channel only. It is bounded by the frame like every message: one activation per call.
	opAdvanceWithProof op = 109
	// opSignRegistration asks for the EVM possession signature of VR.register / VR.proposeBinding (VT-10). Operator channel only.
	opSignRegistration op = 110
	// opReloadRegistrationPolicy replaces the authorized registrations of a running authority; the deployment pin, key and record are
	// untouched. Operator channel only.
	opReloadRegistrationPolicy op = 111
	// opSignPosPoP asks for the P85 assignment possession proof of the pinned election; opSetPosPolicy pins that election once (#1216).
	// Operator channel only.
	opSignPosPoP      op = 112
	opSetPosPolicy    op = 113
	opPublishSession  op = 114
	opPosPolicyStatus op = 115
	// opSignStanding asks for the EVM key's signature of a standing-consent statement (#1511 Part C); opReloadStandingPolicy replaces the
	// authorized standing offers. Operator channel only.
	opSignStanding         op = 116
	opReloadStandingPolicy op = 117
	// opStandingReady asks, read-only, whether the authority would sign a standing offer once it is authorized (StandingReady).
	opStandingReady op = 118
)

// MaxAdvanceProofBytes is the largest activation bundle one opAdvanceWithProof can carry: the frame less an allowance for the request's
// own fields. It is the bound in force for a signing authority (activationproof.MaxBundleBytes, the envelope's own 16 MiB, is looser); a
// root's one-activation bundle of a committee of the profile's 16 members is a small fraction of it. The operator CLI checks a proof file
// against it before reading the file.
const MaxAdvanceProofBytes = MaxFrameBytes - 4*1024

func (o op) servedToClient() bool {
	switch o {
	case opReserve, opSign, opRetainResponse, opRelease, opRestoreStatus:
		return true
	}
	return false
}

// servedToPoP is the whole of the automated member's channel: the handoff possession proof and nothing else.
func (o op) servedToPoP() bool { return o == opSignHandoffPoP }

func (o op) servedToOperator() bool {
	switch o {
	case opReplaceSession, opStatus, opEnrollment, opCompleteEnrollment, opAdvanceEpoch, opSignHandoffPoP, opSignElectionPoP, opSignDelegationPossession,
		opAdvanceWithProof, opSignRegistration, opReloadRegistrationPolicy, opSignPosPoP, opSetPosPolicy, opPublishSession, opPosPolicyStatus,
		opSignStanding, opReloadStandingPolicy, opStandingReady:
		return true
	}
	return false
}

func (o op) String() string {
	switch o {
	case opReserve:
		return "reserve"
	case opSign:
		return "sign"
	case opRetainResponse:
		return "retain-response"
	case opRelease:
		return "release"
	case opRestoreStatus:
		return "restore-status"
	case opReplaceSession:
		return "replace-session"
	case opPublishSession:
		return "publish-session"
	case opStatus:
		return "status"
	case opPosPolicyStatus:
		return "pos-policy-status"
	case opEnrollment:
		return "enrollment"
	case opCompleteEnrollment:
		return "complete-enrollment"
	case opAdvanceEpoch:
		return "advance-epoch"
	case opSignHandoffPoP:
		return "sign-handoff-pop"
	case opSignElectionPoP:
		return "sign-election-pop"
	case opSignDelegationPossession:
		return "sign-delegation-possession"
	case opAdvanceWithProof:
		return "advance-with-proof"
	case opSignRegistration:
		return "sign-registration"
	case opReloadRegistrationPolicy:
		return "reload-registration-policy"
	case opSignPosPoP:
		return "sign-pos-pop"
	case opSetPosPolicy:
		return "set-pos-policy"
	case opSignStanding:
		return "sign-standing"
	case opReloadStandingPolicy:
		return "reload-standing-policy"
	case opStandingReady:
		return "standing-ready"
	}
	return fmt.Sprintf("unknown(%d)", uint64(o))
}

type publishSessionRequest struct {
	_       struct{} `cbor:",toarray"`
	Target  string
	Replace bool
}

type publishSessionResult struct {
	_               struct{} `cbor:",toarray"`
	Managed         bool
	Issued          bool
	ActiveAlternate string
}

type wireRequest struct {
	_          struct{} `cbor:",toarray"`
	Version    uint64
	Op         uint64
	Credential []byte
	Payload    []byte
}

type wireResponse struct {
	_       struct{} `cbor:",toarray"`
	Version uint64
	// Refusal is the contract's name for the outcome, empty on success. It is a name rather than a
	// sentence so the client can map it back to the same error values an in-process caller sees, and
	// so a round's non-voting reason says the same thing either way.
	Refusal string
	Payload []byte
}

type reservePayload struct {
	_         struct{} `cbor:",toarray"`
	UC        []byte
	Technical []byte
	Proposed  []byte
}

type authorizationPayload struct {
	_              struct{} `cbor:",toarray"`
	AssignedRound  uint64
	AssignedEpoch  uint64
	ID             []byte
	Unsigned       []byte
	UnsignedDigest []byte
}

type releasePayload struct {
	_      struct{} `cbor:",toarray"`
	Round  uint64
	Digest []byte
}

type statusPayload struct {
	_                struct{} `cbor:",toarray"`
	Generation       uint64
	ReservedRound    uint64
	HasReservation   bool
	ResponseRetained bool
	Faulted          bool
	KeyLost          bool
	RootEpoch        uint64
	ShardEpoch       uint64
	// the proof-verified advance (#1085); an authority before it answers statusPayloadV2
	LineagePinned bool
	LineageEpoch  uint64
	Retired       bool
	SessionIssued bool
}

// statusPayloadV2 is the layout with the epochs and before the lineage fields.
type statusPayloadV2 struct {
	_                struct{} `cbor:",toarray"`
	Generation       uint64
	ReservedRound    uint64
	HasReservation   bool
	ResponseRetained bool
	Faulted          bool
	KeyLost          bool
	RootEpoch        uint64
	ShardEpoch       uint64
}

func statusPayloadOf(st signingauthority.Status) statusPayload {
	return statusPayload{RootEpoch: st.RootEpoch, ShardEpoch: st.ShardEpoch, Generation: st.Generation, ReservedRound: st.ReservedRound,
		HasReservation: st.HasReservation, ResponseRetained: st.ResponseRetained, Faulted: st.Faulted, KeyLost: st.KeyLost,
		LineagePinned: st.LineagePinned, LineageEpoch: st.LineageEpoch, Retired: st.Retired, SessionIssued: st.SessionIssued}
}

// advanceResultPayload answers opAdvanceWithProof.
type advanceResultPayload struct {
	_            struct{} `cbor:",toarray"`
	Epoch        uint64
	Replay       bool
	Advanced     bool
	Retired      bool
	RootEpoch    uint64
	ShardEpoch   uint64
	LineageEpoch uint64
}

// statusPayloadV1 is the first status layout, before the root and shard epochs were added: the six fields an authority built before
// that change answers with. A status is a read-only operator view, neither authenticated nor stored, so unlike the stored and
// authenticated formats (F6e, F7: no unknown trailing items) a client accepts exactly the two layouts it knows and refuses every
// other length. A client therefore reads an old authority's status (the epochs it never sent decode as zero: root epochs start at 1,
// so a zero RootEpoch means "not reported"); an old client cannot read a new authority's status, because toarray decoding refuses a
// longer array. Upgrade the clients (shard nodes, the operator CLI) before the authorities.
type statusPayloadV1 struct {
	_                struct{} `cbor:",toarray"`
	Generation       uint64
	ReservedRound    uint64
	HasReservation   bool
	ResponseRetained bool
	Faulted          bool
	KeyLost          bool
}

// decodeStatus reads a status in either known layout.
func decodeStatus(raw []byte) (statusPayload, error) {
	var current statusPayload
	currentErr := types.Cbor.Unmarshal(raw, &current)
	if currentErr == nil {
		return current, nil
	}
	var v2 statusPayloadV2
	if err := types.Cbor.Unmarshal(raw, &v2); err == nil {
		return statusPayload{Generation: v2.Generation, ReservedRound: v2.ReservedRound, HasReservation: v2.HasReservation, ResponseRetained: v2.ResponseRetained,
			Faulted: v2.Faulted, KeyLost: v2.KeyLost, RootEpoch: v2.RootEpoch, ShardEpoch: v2.ShardEpoch}, nil
	}
	var v1 statusPayloadV1
	if err := types.Cbor.Unmarshal(raw, &v1); err != nil {
		return statusPayload{}, currentErr // neither layout: report the current one
	}
	return statusPayload{Generation: v1.Generation, ReservedRound: v1.ReservedRound, HasReservation: v1.HasReservation,
		ResponseRetained: v1.ResponseRetained, Faulted: v1.Faulted, KeyLost: v1.KeyLost}, nil
}

type enrollmentPayload struct {
	_          struct{} `cbor:",toarray"`
	Enrollment []byte
	PublicKey  []byte
}

// handoffPoPPayload is the structured request of opSignHandoffPoP: the domain tag, the attempt context, the successor binding and
// the node. Nothing in it is bytes to be signed.
type handoffPoPPayload struct {
	_           struct{} `cbor:",toarray"`
	Domain      string
	Network     uint64
	Attempt     uint64
	Predecessor []byte
	Successor   []byte
	NodeID      string
	// Identities is the digest of the successor's frozen identity records (operator payees included) the proof signs.
	Identities []byte
}

// electionPoPPayload is the structured request of opSignElectionPoP: the primary candidate (canonical encoding), the election deployment
// and the attempt. The digest is recomputed by the authority.
type electionPoPPayload struct {
	_           struct{} `cbor:",toarray"`
	Candidate   []byte
	NetworkWord []byte
	ChainID     []byte
	Custody     []byte
	Election    []byte
	Attempt     uint64
}

// registrationPayload is the structured request of opSignRegistration: the domain, the owner, the identity and the registration. The digest
// is computed by the authority; the deployment is pinned there.
type registrationPayload struct {
	_          struct{} `cbor:",toarray"`
	Domain     string
	Owner      []byte
	ID         uint64
	RootNodeID string
	RootKey    []byte
	EVMNodeID  string
	EVMKey     []byte
	Payee      []byte
	Nonce      uint64
}

// registrationPolicyPayload is the structured request of opReloadRegistrationPolicy: the authorized registrations, never a deployment.
type registrationPolicyPayload struct {
	_ struct{} `cbor:",toarray"`
	// the deployment the list is for: expected to equal the authority's pin
	Network, ChainID, Registry []byte
	Authorized                 []authorizedRegistration
}

type authorizedRegistration struct {
	_          struct{} `cbor:",toarray"`
	Domain     string
	Owner      []byte
	ID         uint64
	RootNodeID string
	RootKey    []byte
	Payee      []byte
}

// standingPayload is the structured request of opSignStanding: the offer and the registration it authorizes. The digest is computed by
// the authority; the standing deployment is pinned there.
type standingPayload struct {
	_                 struct{} `cbor:",toarray"`
	Owner             []byte
	ID                uint64
	CustodyGeneration uint64
	Version           uint64
	Nonce             uint64
	Action            uint8
	RootNodeID        string
	RootKey           []byte
	EVMNodeID         string
	EVMKey            []byte
	Payee             []byte
}

// standingPolicyPayload is the structured request of opReloadStandingPolicy: the standing deployment the list is for (expected to equal
// the authority's pin) and the authorized offers.
type standingPolicyPayload struct {
	_                             struct{} `cbor:",toarray"`
	RootNetwork                   uint64
	RootGenesis, Network, ChainID []byte
	Registry, Custody, Election   []byte
	Authorized                    []authorizedStanding
}

// standingReadyPayload is the request of opStandingReady: the standing deployment the operator expects (the authority's pin) and the offer
// in opSignStanding's form.
type standingReadyPayload struct {
	_                             struct{} `cbor:",toarray"`
	RootNetwork                   uint64
	RootGenesis, Network, ChainID []byte
	Registry, Custody, Election   []byte
	Offer                         standingPayload
}

type authorizedStanding struct {
	_                 struct{} `cbor:",toarray"`
	Owner             []byte
	ID                uint64
	CustodyGeneration uint64
	Version           uint64
	Nonce             uint64
	Action            uint8
	RootNodeID        string
	RootKey           []byte
	Payee             []byte
}

// delegationPayload is the structured request of opSignDelegationPossession: the admitDelegation payload and the election it is for.
type delegationPayload struct {
	_               struct{} `cbor:",toarray"`
	Network         []byte
	Chain           []byte
	Election        []byte
	Id              uint64
	Generation      uint64
	RootNodeID      []byte
	RootKey         []byte
	EvmNodeID       []byte
	EvmKey          []byte
	OperatorPayee   []byte
	RoleNonce       uint64
	DelegationNonce uint64
	Expiry          uint64
}

// posPoPPayload is the structured request of opSignPosPoP: the frozen result's fields; the election, chain and network are the authority's pin.
type posPoPPayload struct {
	_                                struct{} `cbor:",toarray"`
	ResultID, AssignmentID, Snapshot []byte
	Attempt, ID, Generation          uint64
}

// posPolicyPayload is the structured request of opSetPosPolicy.
type posPolicyPayload struct {
	_                          struct{} `cbor:",toarray"`
	Network, ChainID, Election []byte
	IDs                        []uint64
}

type advanceEpochPayload struct {
	_             struct{} `cbor:",toarray"`
	Configuration []byte
	TrustBase     []byte
}

// writeFrame writes one length-prefixed CBOR message.
func writeFrame(w io.Writer, msg any) error {
	body, err := types.Cbor.Marshal(msg)
	if err != nil {
		return fmt.Errorf("encoding message: %w", err)
	}
	if len(body) > MaxFrameBytes {
		return fmt.Errorf("%w: %d bytes", errFrameTooLarge, len(body))
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(body)))
	if _, err := w.Write(header[:]); err != nil {
		return fmt.Errorf("writing frame header: %w", err)
	}
	if _, err := w.Write(body); err != nil {
		return fmt.Errorf("writing frame: %w", err)
	}
	return nil
}

/*
readFrame reads one length-prefixed CBOR message.

An oversize frame is refused on its header, before its body is read: the reader neither allocates the
body nor decodes it. The connection is not usable afterwards, because the unread body would be taken
for the next frame, so every caller of this closes the connection on errFrameTooLarge. That is why
the error is distinguishable rather than folded into a decode failure.
*/
func readFrame(r io.Reader, msg any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 {
		return fmt.Errorf("%w: empty frame", errMalformed)
	}
	if uint64(size) > MaxFrameBytes {
		return fmt.Errorf("%w: %d bytes announced", errFrameTooLarge, size)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	if err := types.Cbor.Unmarshal(body, msg); err != nil {
		return fmt.Errorf("%w: %v", errMalformed, err)
	}
	return nil
}
