package cmd

import (
	"bytes"
	"context"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/types"
)

// Bound cumulative wire bytes as well as each response. Retain the verified
// entries for checking the epoch of each execution seal.
const progressHistoryByteBudget = 32 << 20

func readProgressTrustHistory(ctx context.Context, base string, pin [32]byte, budget int) ([]*types.RootTrustBaseV2, error) {
	var history []*types.RootTrustBaseV2
	var end, from uint64 = 0, 1
	var endID []byte
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if budget <= 0 {
			return nil, fmt.Errorf("trust history exceeds the cumulative byte budget")
		}
		query := fmt.Sprintf("from=%d&maxEntries=%d", from, types.DefaultTrustBaseMaxEntries)
		if endID != nil {
			query += fmt.Sprintf("&snapshotEnd=%d&snapshotEntryId=0x%x", end, endID)
		}
		limit := min(budget, types.DefaultTrustBaseMaxResponse)
		page, entries, size, err := readUTBHistoryPage(ctx, base, "", query, limit)
		if err != nil {
			return nil, fmt.Errorf("read trust history starting at epoch %d within the remaining %d byte budget: %w", from, budget, err)
		}
		budget -= size
		if page.FromEpoch != from || len(entries) == 0 {
			return nil, fmt.Errorf("trust history did not advance from epoch %d", from)
		}
		if endID == nil {
			end, endID = page.EffectiveEnd, bytes.Clone(page.EndEntryID)
		} else if page.EffectiveEnd != end || !bytes.Equal(page.EndEntryID, endID) {
			return nil, fmt.Errorf("trust history snapshot changed at epoch %d", from)
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if len(history) == 0 {
				if err := types.VerifyTrustBaseBundle(&types.TrustBaseBundle{Entries: []*types.RootTrustBaseV2{e}}, pin); err != nil {
					return nil, err
				}
			} else if err := e.VerifySuccessor(history[len(history)-1]); err != nil {
				return nil, fmt.Errorf("verify trust history epoch %d: %w", e.Epoch, err)
			}
			history = append(history, e)
		}
		last := history[len(history)-1]
		if page.NextEpoch == nil {
			id, err := last.EntryID()
			if err != nil || last.Epoch != end || !bytes.Equal(id[:], endID) {
				return nil, fmt.Errorf("trust history did not reach the advertised snapshot at epoch %d", end)
			}
			return history, ctx.Err()
		}
		if *page.NextEpoch != last.Epoch+1 || *page.NextEpoch <= from || *page.NextEpoch > end {
			return nil, fmt.Errorf("invalid trust history cursor after epoch %d", last.Epoch)
		}
		from = *page.NextEpoch
	}
}
