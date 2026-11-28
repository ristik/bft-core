package vrclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// TxGeneration identifies the intended generation and the contract that proves it.
// For a re-bond Number is the generation the bond will open.
type TxGeneration struct {
	Contract common.Address `json:"contract"`
	ID       uint64         `json:"id"`
	Number   uint64         `json:"number"`
	Registry bool           `json:"registry,omitempty"`
}

func generationOperation(method string) bool {
	switch method {
	case "bond", "requestRetirement", "mature", "admitDelegation", "proposeBinding",
		MethodSubmitApplication, MethodWithdrawApplication, MethodRequestExit, MethodRejoin:
		return true
	default:
		return false
	}
}

func txPurpose(tx Tx) string {
	family := txFamily(tx)
	if tx.Generation != nil {
		return fmt.Sprintf("%s:%d", family, tx.Generation.Number)
	}
	return family
}

// Identify the call by its subject. Amounts, nonces, signatures, bindings and
// batches of lots are inputs to an operation and can change on a replan.
func txFamily(tx Tx) string {
	if tx.Purpose != "" {
		return "operation:" + tx.Purpose
	}
	call, err := DecodeCall(tx.Data)
	if err != nil {
		return fmt.Sprintf("%s/%x", tx.To, tx.Data[:min(4, len(tx.Data))])
	}
	name := fmt.Sprintf("%s/%s", tx.To, call.Method)
	if tx.Generation != nil {
		return fmt.Sprintf("%s:%d", name, tx.Generation.ID)
	}
	if len(call.Args) == 0 {
		return name
	}
	switch call.Method {
	case "claim":
		return fmt.Sprintf("%s:%s", name, call.Args[1].Value)
	case "admitDelegation":
		r := abi.ConvertType(call.Args[0].Value, new(DelegationRequest)).(*DelegationRequest)
		return fmt.Sprintf("%s:%d", name, r.Id)
	}
	switch subject := call.Args[0].Value.(type) {
	case uint64:
		return fmt.Sprintf("%s:%d", name, subject)
	case [32]byte:
		return fmt.Sprintf("%s:%x", name, subject)
	}
	return name
}

type consumedTx struct {
	path  string
	entry pendingTx
}

func (s Sender) consumedOperations() ([]consumedTx, error) {
	j := s.journal
	dir := filepath.Dir(j.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var found []consumedTx
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), filepath.Base(j.path)+".consumed-") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		var p pendingTx
		if err := readJournalJSON(path, &p); err != nil {
			return nil, fmt.Errorf("reading archived transaction %s: %w", path, err)
		}
		if p.Family == "" { // Older archives identify the subject through the original signed call.
			txs, err := s.decodeAttempts(&p)
			if err != nil {
				return nil, err
			}
			original := Tx{To: *txs[0].To(), Data: txs[0].Data()}
			if purpose, ok := strings.CutPrefix(p.Purpose, "operation:"); ok {
				original.Purpose = purpose
			}
			p.Family = txFamily(original)
		}
		found = append(found, consumedTx{path: path, entry: p})
	}
	return found, nil
}

func (s Sender) checkConsumed(tx Tx) error {
	if tx.Generation != nil {
		floor, err := s.PositionFloor(*tx.Generation)
		if err != nil {
			return err
		}
		if tx.Generation.Number < floor.Generation {
			return fmt.Errorf("operation generation %d is older than verified generation %d", tx.Generation.Number, floor.Generation)
		}
	}
	archives, err := s.consumedOperations()
	if err != nil {
		return err
	}
	family := txFamily(tx)
	for _, archived := range archives {
		p := archived.entry
		// Legacy maturity batches did not carry an identity. Fence them for the custody as a whole.
		if p.Family != family && !(p.Scope == nil && p.Family == tx.To.Hex()+"/mature" && strings.HasPrefix(family, p.Family+":")) {
			continue
		}
		if p.ResolvedAt != nil && p.Scope != nil && tx.Generation != nil && tx.Generation.Number > p.Scope.Number {
			continue
		}
		return fmt.Errorf("a finalized nonce was consumed without a tracked receipt for this operation; check its effect and the saved evidence in %s, then use ubft validator tx resolve", archived.path)
	}
	return nil
}

func (s Sender) resolveConsumed(ctx context.Context) (string, error) {
	archives, err := s.consumedOperations()
	if err != nil {
		return "", err
	}
	var status strings.Builder
	status.WriteString("no outstanding transaction\n")
	var view *Client
	var block uint64
	for _, archived := range archives {
		p := archived.entry
		if p.ResolvedAt != nil {
			continue
		}
		if p.Scope == nil || p.ConsumedAt == nil {
			fmt.Fprintf(&status, "%s: outcome unknown, no recorded generation to reconcile\n", p.Purpose)
			continue
		}
		if view == nil {
			view, block, err = New(s.RPC, common.Address{}).PinCanonical(ctx, "finalized")
			if err != nil {
				return "", err
			}
		}
		if block < *p.ConsumedAt {
			fmt.Fprintf(&status, "%s: waiting for a finalized view at or after block %d\n", p.Purpose, *p.ConsumedAt)
			continue
		}
		scope := *p.Scope
		var generation uint64
		if scope.Registry {
			registry := *view
			registry.Registry = scope.Contract
			id, err := registry.Identity(ctx, scope.ID)
			if err != nil {
				return "", err
			}
			generation = id.Generation
		} else {
			var position CustodyPosition
			if err := view.CallPosMulti(ctx, scope.Contract, CustodyABI, "positions", &position, scope.ID); err != nil {
				return "", err
			}
			generation = position.Generation
		}
		if generation <= scope.Number {
			fmt.Fprintf(&status, "%s: outcome unknown at generation %d\n", p.Purpose, generation)
			continue
		}
		scope.Number = generation
		if err := s.RecordPositionFloor(scope, block, false); err != nil {
			return "", err
		}
		p.ResolvedAt = &block
		if err := writePending(archived.path, &p); err != nil {
			return "", err
		}
		if err := syncDirectory(filepath.Dir(archived.path)); err != nil {
			return "", err
		}
		fmt.Fprintf(&status, "%s: generation advanced to %d at finalized block %d; later generations can proceed\n", p.Purpose, generation, block)
	}
	return status.String(), nil
}

// PositionFloor is the newest confirmed custody or registry view for an identity.
type PositionFloor struct {
	Block            uint64 `json:"block"`
	Generation       uint64 `json:"generation"`
	BondedGeneration uint64 `json:"bondedGeneration,omitempty"`
}

func (j *txJournal) positionPath(scope TxGeneration) string {
	key := fmt.Sprintf("%s/%d/%t", scope.Contract, scope.ID, scope.Registry)
	return j.path + ".position-" + crypto.Keccak256Hash([]byte(key)).Hex()
}

func (s Sender) PositionFloor(scope TxGeneration) (PositionFloor, error) {
	var floor PositionFloor
	if s.journal == nil {
		return floor, nil
	}
	err := readJournalJSON(s.journal.positionPath(scope), &floor)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return floor, err
}

// RecordPositionFloor prevents a later command from planning from an older
// position after a confirmed bond or after resolving an earlier generation.
func (s Sender) RecordPositionFloor(scope TxGeneration, block uint64, bonded bool) error {
	if s.journal == nil {
		return nil
	}
	floor, err := s.PositionFloor(scope)
	if err != nil {
		return err
	}
	floor.Block, floor.Generation = max(floor.Block, block), max(floor.Generation, scope.Number)
	if bonded {
		floor.BondedGeneration = max(floor.BondedGeneration, scope.Number)
	}
	path := s.journal.positionPath(scope)
	if err := writePending(path, &floor); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func readJournalJSON(path string, value any) error {
	raw, err := os.ReadFile(path) // #nosec G304 -- derived from the operator's journal directory
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, value)
}
