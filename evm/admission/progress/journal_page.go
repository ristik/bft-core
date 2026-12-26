package configuredprogress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"

	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

// pageTx carries the one open Bolt transaction of a catch-up page. The existing
// journal functions use it instead of opening their own transaction, so the
// page applies exactly the same rules as the per-block path.
type pageTx struct {
	tx    *bolt.Tx
	b     *bolt.Bucket
	jx    *journalTx
	state *durableImage
}

type pageCtxKey struct{}

func pageFrom(ctx context.Context) *pageTx {
	p, _ := ctx.Value(pageCtxKey{}).(*pageTx)
	return p
}

func (s *Store) loadState(ctx context.Context, c Context) (State, error) {
	if p := pageFrom(ctx); p != nil {
		return State{i: p.state}, nil
	}
	st, _, err := s.Load(ctx, c)
	return st, err
}

func (s *Store) updatePage(page *pageTx, fn func(*bolt.Tx) error) error {
	if page != nil {
		return fn(page.tx)
	}
	return s.db.Update(fn)
}

func (s *Store) updateTx(ctx context.Context, fn func(*bolt.Tx) error) error {
	return s.updatePage(pageFrom(ctx), fn)
}

func (s *Store) journalTxFor(page *pageTx, tx *bolt.Tx, b *bolt.Bucket) (*journalTx, error) {
	if page != nil {
		return page.jx, nil
	}
	return s.journalTx(tx, b)
}

func (p *pageTx) observe(pair *verifiedPair, nextControl []byte) {
	cw := p.state.control
	cw.Revision++
	cw.Observed = &pair.wire
	if pair.observation.Class() != observation.OriginBootstrapV2 && cw.First == nil {
		w := pair.wire
		cw.First = &w
		p.state.first = pair
	}
	p.state.control = cw
	p.state.controlRaw = nextControl
	p.state.observed = pair
}

// FetchedJournalEntry is one certified block fetched by a catch-up page.
type FetchedJournalEntry struct {
	Candidate JournalCandidate
	ResultUC  *types.UnicityCertificate
	ResultTR  *certification.TechnicalRecord
}

// FetchedEntryBytes is the journal byte budget one page entry needs, including
// both keys and encoded records (#1867).
func FetchedEntryBytes(v JournalCandidate, resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord) (int64, error) {
	if resultUC == nil || resultTR == nil || v.AuthorizingUC == nil || v.AuthorizingTR == nil {
		return 0, ErrUntrusted
	}
	if len(v.Hash) != sha256.Size || len(v.StateRoot) != sha256.Size || len(v.ParentHash) != sha256.Size || len(v.ParentState) != sha256.Size ||
		len(v.Raw) == 0 || len(v.Raw) > MaxCandidateBytes || v.Number == 0 || v.Round == 0 || v.Number != v.ParentNumber+1 {
		return 0, ErrBounds
	}
	u, t, err := pairBytes(v.AuthorizingUC, v.AuthorizingTR)
	if err != nil {
		return 0, err
	}
	ru, rt, err := pairBytes(resultUC, resultTR)
	if err != nil {
		return 0, err
	}
	var dd [32]byte
	w := journalCandidateWire{Version: journalQualityVersion, Descriptor: dd[:], Status: 1, Round: v.Round, Number: v.Number, ParentNumber: v.ParentNumber,
		Hash: v.Hash, StateRoot: v.StateRoot, ParentHash: v.ParentHash, ParentState: v.ParentState, Raw: v.Raw, BlockSize: v.BlockSize, StateSize: v.StateSize,
		LocallyBuilt: v.LocallyBuilt, AuthorizingUC: u, AuthorizingTR: t, AuthorizingQuality: len(v.AuthorizingTR.QualityPair) != 0,
		ResultingUC: ru, ResultingTR: rt, ResultingQuality: len(resultTR.QualityPair) != 0}
	raw, err := encodeCandidate(w)
	if err != nil {
		return 0, err
	}
	o := journalObservationWire{Version: journalQualityVersion, Descriptor: dd[:], Round: v.Round, RootRound: resultUC.GetRootRoundNumber(),
		TargetHash: v.Hash, UC: ru, TR: rt, Quality: len(resultTR.QualityPair) != 0}
	oraw, err := encodeObservation(o)
	if err != nil {
		return 0, err
	}
	return int64(len(journalCandidateKey(v.Hash)) + len(raw) + len(journalEpochObservationKey(resultUC.GetRootEpoch(), resultUC.GetRootRoundNumber(), resultUC.GetRoundNumber())) + len(oraw)), nil
}

// CommitFetchedPage applies PutHistoricalCertifiedJournalCandidate and the
// observation admission (BackfillJournalObservation or PrepareObservation plus
// CommitObservation) for every entry in one Bolt transaction. Either the whole
// page is durable or none of it is.
func (s *Store) CommitFetchedPage(ctx context.Context, c Context, limits JournalLimits, entries []FetchedJournalEntry, advance bool) error {
	if !s.journal {
		return fmt.Errorf("%w: journal not enabled", ErrSettings)
	}
	if err := limits.check(); err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	state, err := s.loadState(ctx, c)
	if err != nil {
		return err
	}
	update := func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if !imageMatches(b, state.i) {
			return ErrStale
		}
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		jx, err := s.journalTx(tx, b)
		if err != nil {
			return err
		}
		page := &pageTx{tx: tx, b: b, jx: jx, state: state.i}
		pctx := context.WithValue(ctx, pageCtxKey{}, page)
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.PutHistoricalCertifiedJournalCandidate(pctx, c, limits, e.Candidate, e.ResultUC, e.ResultTR); err != nil {
				return err
			}
			if advance {
				o, err := rootinput.AuthenticateHistoricalObservationV2(pctx, c.Observation, e.ResultUC, e.ResultTR)
				if err != nil {
					return err
				}
				prepared, _, err := s.PrepareObservation(pctx, c, o)
				if err != nil {
					return err
				}
				if _, _, err := s.commitObservation(prepared, page); err != nil {
					return err
				}
			} else if err := s.BackfillJournalObservation(pctx, c, limits, e.ResultUC, e.ResultTR); err != nil {
				return err
			}
		}
		return nil
	}
	return s.updatePage(pageFrom(ctx), update)
}
