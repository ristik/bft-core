package engineapi

// The node's side of the paired-execution restart admission (ureth#52): reading what the execution client retained for its head, and the
// node's own re-derivation of that head from it. The client's claims are only ever compared with the node's derivation, never trusted.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ImportAdmission is what an execution client retains for an imported block beyond what the block's hash covers, and what the restart admission
// compares: the import binding and the two witnesses. Its JSON is the input of ureth's `checkpoint-import --admission`.
type ImportAdmission struct {
	PairBinding data   `json:"pairBinding"`
	Witnesses   []data `json:"witnesses"`
}

// ImportAdmission derives both for a block from its certified root input (rootinput.CertifiedInput), as AdmitHead and an ordinary import do.
func (c *PairConfig) ImportAdmission(derived rootinput.ResultV2, parentHash [32]byte, parentNumber uint64, block [32]byte) (ImportAdmission, error) {
	b, err := c.newPairBinding(derived, pairParent{Hash: parentHash, Number: parentNumber}, PairImport, block)
	if err != nil {
		return ImportAdmission{}, err
	}
	raw, err := b.Encode()
	if err != nil {
		return ImportAdmission{}, err
	}
	witnesses, err := encodeSealCompanionWitnesses(derived.Observation.Certificate(), derived.Observation.TechnicalRecord())
	if err != nil {
		return ImportAdmission{}, err
	}
	return ImportAdmission{PairBinding: raw, Witnesses: witnesses}, nil
}

// RetainedBlock is what the execution client holds for a block: the header fields that decide its root input, and the retained companion's root
// input and witnesses. Only the header fields are covered by the block's hash.
type RetainedBlock struct {
	Number          uint64
	ParentHash      [32]byte
	Extra           []byte
	RootInput       []byte
	Certificate     *types.UnicityCertificate
	TechnicalRecord *certification.TechnicalRecord
}

// Retained reads it. ErrPairCompanion and ErrCompanionWitnesses mean that the client holds no usable companion of the block.
func (a *Adapter) Retained(ctx context.Context, block [32]byte) (RetainedBlock, error) {
	name := "0x" + hex.EncodeToString(block[:])
	h, err := a.eth.headerByHash(ctx, name)
	if err != nil {
		return RetainedBlock{}, err
	}
	var r RetainedBlock
	if r.Number, err = hexUint(h.Number); err != nil {
		return RetainedBlock{}, err
	}
	parent, err := hexBytes(h.ParentHash, 32)
	if err != nil {
		return RetainedBlock{}, err
	}
	r.ParentHash = [32]byte(parent)
	if r.Extra, err = hexBytes(h.ExtraData, -1); err != nil {
		return RetainedBlock{}, err
	}
	rootInput, _, witnesses, err := a.eth.companionWithWitnesses(ctx, name)
	if err != nil {
		return RetainedBlock{}, err
	}
	r.RootInput = rootInput
	if r.Certificate, r.TechnicalRecord, err = decodeSealCompanionWitnesses(witnesses); err != nil {
		return RetainedBlock{}, err
	}
	return r, nil
}

// AdmitImported presents the binding of the client's head to it, before EnablePair: c is the configuration that the node will run with. The client
// answers from what it retained, and the call can be repeated. ErrAdmissionRefused is the client's own refusal.
func (a *Adapter) AdmitImported(ctx context.Context, c *PairConfig, admission ImportAdmission) error {
	var got sealConfigWire
	if err := a.engine.call(ctx, "engine_sealConfigV1", []any{}, &got); err != nil {
		return fmt.Errorf("%w: %v", ErrSealConfigUnavailable, err)
	}
	if err := c.checkPins(got.pairConfigWire); err != nil {
		return err
	}
	return a.admitParent(ctx, admission.PairBinding)
}

type pairHeader struct {
	Number                string            `json:"number"`
	Hash                  string            `json:"hash"`
	ParentHash            string            `json:"parentHash"`
	StateRoot             string            `json:"stateRoot"`
	MixHash               string            `json:"mixHash"`
	Miner                 string            `json:"miner"`
	Timestamp             string            `json:"timestamp"`
	ExtraData             string            `json:"extraData"`
	ParentBeaconBlockRoot string            `json:"parentBeaconBlockRoot"`
	Withdrawals           []json.RawMessage `json:"withdrawals"`
}

func hexBytes(s string, size int) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || (size >= 0 && len(raw) != size) {
		return nil, fmt.Errorf("engineapi: %q is not a %d-byte hex value", s, size)
	}
	return raw, nil
}

func hexUint(s string) (uint64, error) { return strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64) }

func (c *EthClient) header(ctx context.Context, tag string) (pairHeader, error) {
	var h pairHeader
	var raw json.RawMessage
	if err := c.call(ctx, "eth_getBlockByNumber", []any{tag, false}, &raw); err != nil {
		return h, err
	}
	if isJSONNull(raw) {
		return h, fmt.Errorf("engineapi: the execution client has no block %s", tag)
	}
	return h, json.Unmarshal(raw, &h)
}

type pairCompanionLookup struct {
	Status    string `json:"status"`
	Companion struct {
		RootInput   string   `json:"rootInput"`
		PairBinding string   `json:"pairBinding"`
		Witnesses   []string `json:"witnesses"`
		// B1Update and Records are the canonical B1 update and root-record import companion the root input commits to (fresh B1 profile); a
		// historical companion has neither.
		B1Update string `json:"b1Update"`
		Records  string `json:"records"`
	} `json:"companion"`
}

// ErrPairCompanion is returned when the execution client holds no companion for a block.
var ErrPairCompanion = errors.New("engineapi: the execution client retains no companion for the block")

func (c *EthClient) companion(ctx context.Context, hash string) (rootInput, binding []byte, err error) {
	rootInput, binding, _, err = c.companionWithWitnesses(ctx, hash)
	return rootInput, binding, err
}

// retainedBuild is what a pair retained for a block that a rebuild of it must carry: the root input, the commitments' companions and the binding.
type retainedBuild struct {
	RootInput, Binding, B1Update, Records []byte
}

func (c *EthClient) retainedBuild(ctx context.Context, hash string) (retainedBuild, error) {
	var l pairCompanionLookup
	if err := c.call(ctx, "unicity_getSealCompanionV1", []any{hash}, &l); err != nil {
		return retainedBuild{}, err
	}
	if l.Status != "found" {
		return retainedBuild{}, fmt.Errorf("%w: %s (%s)", ErrPairCompanion, hash, l.Status)
	}
	var r retainedBuild
	var err error
	if r.RootInput, err = hexBytes(l.Companion.RootInput, -1); err != nil {
		return retainedBuild{}, err
	}
	if r.Binding, err = hexBytes(l.Companion.PairBinding, -1); err != nil {
		return retainedBuild{}, err
	}
	if l.Companion.B1Update != "" {
		if r.B1Update, err = hexBytes(l.Companion.B1Update, -1); err != nil {
			return retainedBuild{}, err
		}
	}
	if l.Companion.Records != "" {
		if r.Records, err = hexBytes(l.Companion.Records, -1); err != nil {
			return retainedBuild{}, err
		}
	}
	return r, nil
}

// storedCompanionRecord is everything the client retains under a block's exact hash.
type storedCompanionRecord struct {
	RootInput, Binding, B1Update, Records []byte
	Witnesses                             []data
}

// storedCompanion reads the companion retained under the exact hash in ONE lookup and decodes every field from that single response: the client may
// replace the record under a hash between two lookups, and the checks of a held block must see one record (bft-core#1502).
func (c *EthClient) storedCompanion(ctx context.Context, hash string) (storedCompanionRecord, error) {
	var out storedCompanionRecord
	var l pairCompanionLookup
	if err := c.call(ctx, "unicity_getSealCompanionV1", []any{hash}, &l); err != nil {
		return out, err
	}
	if l.Status != "found" {
		return out, fmt.Errorf("%w: %s (%s)", ErrPairCompanion, hash, l.Status)
	}
	var err error
	if out.RootInput, err = hexBytes(l.Companion.RootInput, -1); err != nil {
		return out, err
	}
	if out.Binding, err = hexBytes(l.Companion.PairBinding, -1); err != nil {
		return out, err
	}
	if l.Companion.B1Update != "" {
		if out.B1Update, err = hexBytes(l.Companion.B1Update, -1); err != nil {
			return out, err
		}
	}
	if l.Companion.Records != "" {
		if out.Records, err = hexBytes(l.Companion.Records, -1); err != nil {
			return out, err
		}
	}
	for _, w := range l.Companion.Witnesses {
		raw, err := hexBytes(w, -1)
		if err != nil {
			return out, err
		}
		out.Witnesses = append(out.Witnesses, data(raw))
	}
	return out, nil
}

func (c *EthClient) companionWithWitnesses(ctx context.Context, hash string) (rootInput, binding []byte, witnesses []data, err error) {
	var l pairCompanionLookup
	if err := c.call(ctx, "unicity_getSealCompanionV1", []any{hash}, &l); err != nil {
		return nil, nil, nil, err
	}
	if l.Status != "found" {
		return nil, nil, nil, fmt.Errorf("%w: %s (%s)", ErrPairCompanion, hash, l.Status)
	}
	if rootInput, err = hexBytes(l.Companion.RootInput, -1); err != nil {
		return nil, nil, nil, err
	}
	if binding, err = hexBytes(l.Companion.PairBinding, -1); err != nil {
		return nil, nil, nil, err
	}
	for _, w := range l.Companion.Witnesses {
		raw, err := hexBytes(w, -1)
		if err != nil {
			return nil, nil, nil, err
		}
		witnesses = append(witnesses, data(raw))
	}
	return rootInput, binding, witnesses, nil
}

func (c *EthClient) headerByHash(ctx context.Context, hash string) (pairHeader, error) {
	var h pairHeader
	var raw json.RawMessage
	if err := c.call(ctx, "eth_getBlockByHash", []any{hash, false}, &raw); err != nil {
		return h, err
	}
	if isJSONNull(raw) {
		return h, fmt.Errorf("engineapi: the execution client has no block %s", hash)
	}
	return h, json.Unmarshal(raw, &h)
}

// EnablePair turns the paired-execution binding on for this adapter, before it runs: every build and import then carries the binding this
// node derives, and the execution client's reported pins must be these. A nil config leaves it off.
func (a *Adapter) EnablePair(cfg *PairConfig) { a.pair = cfg }

// PairEnabled reports whether builds and imports carry the pair binding.
func (a *Adapter) PairEnabled() bool { return a.pair != nil }

// ErrAdmissionVerifier is returned when restart admission is asked of an adapter that holds no verifier context: the head is re-derived from
// this node's own trust, never from the execution client's claims, so without it nothing can be admitted.
var ErrAdmissionVerifier = errors.New("engineapi: restart admission requires the verifier context")

// ErrAdmissionInput is returned when the root input the execution client retained for its head is not the one this node derives from the
// witnesses retained with it.
var ErrAdmissionInput = errors.New("engineapi: the retained root input is not this node's own derivation of the head's authorizing certificate")

// AdmitHead is the node's restart admission of its execution client's canonical head, from the node's own verification and nothing the
// client asserts: the certificate and technical record retained with the head's companion are authenticated again against this node's
// trust (as a historical observation: they may belong to an earlier root epoch), the head's canonical root input is derived from them
// and the parent's registry witness, and the client's retained root input must be exactly that derivation. Only then is the binding of
// that derivation presented to the client (engine_admitParentV1), which re-checks it against everything it retained. A client with no
// block beyond genesis has nothing to admit.
func (a *Adapter) AdmitHead(ctx context.Context) error {
	if a.pair == nil {
		return fmt.Errorf("%w: pair binding is not configured", ErrPairBinding)
	}
	if a.verifier == nil {
		return ErrAdmissionVerifier
	}
	head, err := a.eth.header(ctx, "latest")
	if err != nil {
		return err
	}
	number, err := hexUint(head.Number)
	if err != nil {
		return err
	}
	if number == 0 {
		return nil
	}
	return a.admitHead(ctx, head, number)
}

// buildParentAdmission lets the round reauthenticate the parent outside its finality gate.
type buildParentAdmission struct {
	error
	adapter *Adapter
	parent  shardnode.BlockRef
}

func (e *buildParentAdmission) Unwrap() error { return e.error }

func (e *buildParentAdmission) ReadmitBuildParent(ctx context.Context) bool {
	return e.adapter.readmitRoundParent(ctx, e.parent)
}

// readmitRoundParent handles an execution-only restart at an already certified head.
// No journal replay runs at that head, so a live SYNCING reply is the first indication
// that accounting may need to be restored. Historical recovery has its own admission.
func (a *Adapter) readmitRoundParent(ctx context.Context, parent shardnode.BlockRef) bool {
	historical, _ := ctx.Value(historicalReplayKey{}).(bool)
	if a.pair == nil || a.verifier == nil || historical || parent.Number == 0 {
		return false
	}
	head, err := a.eth.header(ctx, "latest")
	if err != nil {
		return false
	}
	number, err := hexUint(head.Number)
	if err != nil || number != parent.Number || !strings.EqualFold(head.Hash, "0x"+hex.EncodeToString(parent.Hash)) ||
		!strings.EqualFold(head.StateRoot, "0x"+hex.EncodeToString(parent.StateRoot)) {
		return false
	}
	// Give historical derivation its own proof telemetry so the caller still
	// reports the witness used for the current round.
	if err := a.admitHead(shardnode.WithProofEvidence(ctx), head, number); err != nil {
		if a.log != nil {
			a.log.WarnContext(ctx, "execution client could not readmit the live round parent", slog.Uint64("head", parent.Number), slog.String("error", err.Error()))
		}
		return false
	}
	if a.log != nil {
		a.log.InfoContext(ctx, "execution client readmitted the live round parent", slog.Uint64("head", parent.Number), slog.String("headHash", head.Hash))
	}
	return true
}

func (a *Adapter) admitHead(ctx context.Context, head pairHeader, number uint64) error {
	rootInput, _, witnesses, err := a.eth.companionWithWitnesses(ctx, head.Hash)
	if err != nil {
		return err
	}
	uc, tr, err := decodeSealCompanionWitnesses(witnesses)
	if err != nil {
		return err
	}
	parent, err := a.eth.headerByHash(ctx, head.ParentHash)
	if err != nil {
		return err
	}
	parentHash, err := hexBytes(head.ParentHash, 32)
	if err != nil {
		return err
	}
	parentRoot, err := hexBytes(parent.StateRoot, 32)
	if err != nil {
		return err
	}
	headHash, err := hexBytes(head.Hash, 32)
	if err != nil {
		return err
	}
	params := shardnode.RoundParams{Round: tr.Round, Parent: shardnode.BlockRef{Number: number - 1, Hash: parentHash, StateRoot: parentRoot},
		AuthorizingCertificate: uc, AuthorizingTechnicalRecord: tr}
	derived, err := a.deriveV2(a.HistoricalContext(ctx), params, uc, tr)
	if err != nil {
		return fmt.Errorf("engineapi: re-deriving the head's root input: %w", err)
	}
	if !bytes.Equal(derived.Encoded, rootInput) {
		return fmt.Errorf("%w: block %d", ErrAdmissionInput, number)
	}
	return a.AdmitRecoveredHead(ctx, derived, [32]byte(parentHash), number-1, [32]byte(headHash))
}
