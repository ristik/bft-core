package cmd

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/trustbase/pinage"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
)

// ErrSourcesDisagree is returned by utb-compare when sources at the same epoch name different entries or networks.
var ErrSourcesDisagree = errors.New("the sources disagree about the entry of this epoch")

// utbPageFunc fetches one page, from..to (to 0: open-ended), from a source (GET <base>/api/v1/trustbases) and reports what the source answered.
type utbPageFunc func(ctx context.Context, source string, from, to uint64) (*types.TrustBaseResponse, [][]byte, error)

func httpUTBPage(client *http.Client) utbPageFunc {
	return func(ctx context.Context, base string, from, to uint64) (*types.TrustBaseResponse, [][]byte, error) {
		url := fmt.Sprintf("%s/api/v1/trustbases?from=%d&maxEntries=%d", strings.TrimSuffix(base, "/"), from, types.DefaultTrustBaseMaxEntries)
		if to != 0 {
			url += fmt.Sprintf("&to=%d", to)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, int64(types.DefaultTrustBaseMaxResponse)+1))
		if err != nil {
			return nil, nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		page, _, err := types.DecodeTrustBaseResponse(body, types.TrustBasePageLimits)
		if err != nil {
			return nil, nil, err
		}
		ents := make([][]byte, len(page.Entries))
		for i, e := range page.Entries {
			ents[i] = e
		}
		return page, ents, nil
	}
}

type sourceResult struct {
	Source  string
	Status  string // ok, behind, unavailable
	Detail  string
	Network types.NetworkID
	EntryID [types.TrustBaseV2IDLen]byte
	Entry   []byte
	Start   uint64
	Members int
}

type compareOptions struct {
	Epoch            uint64
	ExpectID         *[types.TrustBaseV2IDLen]byte
	Network          *uint64
	MinSources       int
	AllowUnavailable bool
	// Seal, when given, is a committee seal of the epoch: it dates the entry. Its time is authenticated by the entry's own committee.
	Seal *types.UnicitySeal
	Now  time.Time
}

type compareReport struct {
	Results []sourceResult
	Agreed  *sourceResult
	Age     string
}

// compareSources asks every source for the entry of one epoch and checks that the sources that answered name the same network and the same EntryID.
// A disagreement, or an answer that is not the strictly valid entry of the epoch, is an error and never averaged away: the pin must come from
// sources that agree. A source that is behind or unreachable is an error too unless AllowUnavailable is set, and fewer than MinSources agreeing
// sources is always an error.
func compareSources(ctx context.Context, sources []string, fetch utbPageFunc, o compareOptions) (*compareReport, error) {
	rep := &compareReport{}
	for _, src := range sources {
		r := sourceResult{Source: src}
		resp, ents, err := fetch(ctx, src, o.Epoch, o.Epoch)
		switch {
		case err != nil:
			r.Status, r.Detail = "unavailable", err.Error()
		case resp.Status == types.TrustBaseStatusNotYetAvailable:
			r.Status, r.Detail = "behind", fmt.Sprintf("its tip is epoch %d (an advertised tip carries no authority)", resp.EffectiveEnd)
		case resp.Status != types.TrustBaseStatusOK:
			r.Status, r.Detail = "unavailable", resp.Status.String()
		case len(ents) != 1 || resp.FromEpoch != o.Epoch:
			r.Status, r.Detail = "unavailable", "the page is not the one entry asked for"
		default:
			e, derr := types.DecodeRootTrustBaseV2(ents[0])
			switch {
			case derr != nil:
				r.Status, r.Detail = "invalid", derr.Error()
			case e.Epoch != o.Epoch:
				r.Status, r.Detail = "invalid", fmt.Sprintf("the entry is epoch %d", e.Epoch)
			default:
				id, _ := e.EntryID()
				r.Status, r.Network, r.EntryID, r.Entry, r.Start, r.Members = "ok", e.NetworkID, id, ents[0], e.EpochStart, len(e.RootNodes)
				if resp.Network != e.NetworkID {
					r.Status, r.Detail = "invalid", fmt.Sprintf("the response names network %d, the entry network %d", resp.Network, e.NetworkID)
				}
			}
		}
		rep.Results = append(rep.Results, r)
	}
	var first *sourceResult
	agree, bad := 0, 0
	for i := range rep.Results {
		r := &rep.Results[i]
		switch r.Status {
		case "ok":
			if first == nil {
				first = r
			} else if r.EntryID != first.EntryID || r.Network != first.Network {
				return rep, fmt.Errorf("%w: epoch %d: %s says network %d, entry 0x%x; %s says network %d, entry 0x%x", ErrSourcesDisagree, o.Epoch,
					first.Source, first.Network, first.EntryID, r.Source, r.Network, r.EntryID)
			}
			agree++
		case "invalid":
			return rep, fmt.Errorf("source %s served an invalid entry: %s", r.Source, r.Detail)
		default:
			bad++
		}
	}
	if bad > 0 && !o.AllowUnavailable {
		return rep, fmt.Errorf("%d of %d sources did not serve epoch %d (use --allow-unavailable to go on with the others)", bad, len(sources), o.Epoch)
	}
	if first == nil || agree < o.MinSources {
		return rep, fmt.Errorf("%d agreeing source(s) answered for epoch %d, at least %d are required", agree, o.Epoch, o.MinSources)
	}
	if o.Network != nil && uint64(first.Network) != *o.Network {
		return rep, fmt.Errorf("the sources are on network %d, expected %d", first.Network, *o.Network)
	}
	if o.ExpectID != nil && first.EntryID != *o.ExpectID {
		return rep, fmt.Errorf("the sources agree on entry 0x%x, not on the expected 0x%x", first.EntryID, *o.ExpectID)
	}
	rep.Agreed = first
	rep.Age = "unknown: an entry carries no authenticated time (give --seal, a committee seal of this epoch)"
	if o.Seal != nil {
		e, err := types.DecodeRootTrustBaseV2(first.Entry)
		if err != nil {
			return rep, err
		}
		if o.Seal.Epoch != e.Epoch || o.Seal.RootChainRoundNumber < e.EpochStart {
			return rep, errors.New("the seal is not a seal of the compared epoch")
		}
		if err := o.Seal.Verify(e); err != nil {
			return rep, fmt.Errorf("the seal does not verify under the compared entry: %w", err)
		}
		a, err := pinage.Assess(pinage.Policy{}, o.Seal.Timestamp, 0, o.Now)
		if err != nil {
			return rep, err
		}
		rep.Age = fmt.Sprintf("at least %s (authenticated seal time %s)", a.Age, time.Unix(int64(o.Seal.Timestamp), 0).UTC().Format(time.RFC3339)) // #nosec G115
	}
	return rep, nil
}

func trustBaseUTBCompareCmd() *cobra.Command {
	var sources []string
	var epoch, network uint64
	var expectID, entryOut, sealFile string
	var minSources int
	var allowUnavailable bool
	var timeout time.Duration
	cmd := &cobra.Command{Use: "utb-compare",
		Short: "Compare the signed trust-base entry of one epoch across several independent sources before pinning it",
		Long: "Asks every --source (the base URL of a root or gateway serving GET /api/v1/trustbases) for the entry of --epoch and shows network, epoch, EntryID, " +
			"start round, member count and age. Sources that disagree, serve an invalid entry, are behind or unreachable are an error (exit status non-zero). " +
			"An entry carries no authenticated time: the age is shown only with --seal, a committee-signed unicity seal of that epoch. --entry-out writes the " +
			"agreed entry for --utb-pin-entry; pass the EntryID you obtained independently as --expect-id and then as --utb-pin-id.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if epoch == 0 || len(sources) == 0 {
				return errors.New("--epoch and at least one --source are required")
			}
			o := compareOptions{Epoch: epoch, MinSources: minSources, AllowUnavailable: allowUnavailable, Now: time.Now()}
			if cmd.Flags().Changed("network") {
				o.Network = &network
			}
			if expectID != "" {
				b, err := hex.DecodeString(strings.TrimPrefix(expectID, "0x"))
				if err != nil || len(b) != types.TrustBaseV2IDLen {
					return fmt.Errorf("--expect-id must be a 0x-prefixed %d-byte hex string", types.TrustBaseV2IDLen)
				}
				var id [types.TrustBaseV2IDLen]byte
				copy(id[:], b)
				o.ExpectID = &id
			}
			if sealFile != "" {
				raw, err := readBounded(sealFile, maxPinFileBytes)
				if err != nil {
					return err
				}
				var seal types.UnicitySeal
				if err := types.Cbor.Unmarshal(raw, &seal); err != nil {
					return fmt.Errorf("the seal file: %w", err)
				}
				o.Seal = &seal
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			rep, err := compareSources(ctx, sources, httpUTBPage(&http.Client{Timeout: timeout}), o)
			out := cmd.OutOrStdout()
			for _, r := range rep.Results {
				if r.Status == "ok" {
					fmt.Fprintf(out, "%-8s %s: network %d, epoch %d, entry 0x%x, starts at round %d, %d members\n", r.Status, r.Source, r.Network, epoch, r.EntryID, r.Start, r.Members)
				} else {
					fmt.Fprintf(out, "%-8s %s: %s\n", r.Status, r.Source, r.Detail)
				}
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "agreed: network %d, epoch %d, entry 0x%x; age %s\n", rep.Agreed.Network, epoch, rep.Agreed.EntryID, rep.Age)
			if entryOut != "" {
				if err := os.WriteFile(entryOut, rep.Agreed.Entry, 0o644); err != nil { // #nosec G306 -- a public signed entry
					return err
				}
				fmt.Fprintf(out, "wrote the entry to %s\n", entryOut)
			}
			return nil
		}}
	cmd.Flags().StringArrayVar(&sources, "source", nil, "base URL of a source (repeat for each independent source)")
	cmd.Flags().Uint64Var(&epoch, "epoch", 0, "the epoch whose entry is compared (all sources are asked for exactly this epoch)")
	cmd.Flags().Uint64Var(&network, "network", 0, "the expected network ID")
	cmd.Flags().StringVar(&expectID, "expect-id", "", "the EntryID obtained independently (0x-prefixed); a different agreed entry is an error")
	cmd.Flags().StringVar(&entryOut, "entry-out", "", "write the agreed entry (canonical bytes) here, for --utb-pin-entry")
	cmd.Flags().StringVar(&sealFile, "seal", "", "a committee-signed unicity seal (tagged CBOR) of this epoch: dates the entry")
	cmd.Flags().IntVar(&minSources, "min-sources", 2, "the least number of agreeing sources")
	cmd.Flags().BoolVar(&allowUnavailable, "allow-unavailable", false, "go on when some sources are behind or unreachable (they are still listed)")
	cmd.Flags().DurationVar(&timeout, "timeout", 30*time.Second, "bound for the whole comparison")
	return cmd
}

// trustBaseUTBSyncCmd extends a pinned entry store from a served history, page by page from the pin forward. Every entry is verified by the store
// from the entry before it, every page is durable, and a restart continues from the tip. The source's advertised end carries no authority.
func trustBaseUTBSyncCmd(base *baseFlags) *cobra.Command {
	var sf utbStoreFlags
	var pf utbPinFlags
	var urls []string
	var timeout time.Duration
	cmd := &cobra.Command{Use: "utb-sync",
		Short: "Extend a pinned UTB entry store from served pages, from the pin forward (bounded, resumable)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pin, err := pf.pin()
			if err != nil {
				return err
			}
			if pin == nil {
				return errors.New("--utb-pin-epoch and --utb-pin-id are required")
			}
			f := sf.runFlags(base)
			store, closeStore, err := openUTBEntryStoreAt(base, f.UTBGenesisFile, f.UTBGenesisID, f.UTBEntriesDBFile, shardUTBEntriesDBFileName, nil, pin)
			if err != nil {
				return err
			}
			defer closeStore()
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			added, err := syncPinnedFromURLs(ctx, store, urls, httpUTBPage(&http.Client{Timeout: 30 * time.Second}))
			fmt.Fprintf(cmd.OutOrStdout(), "added %d entries; tip epoch %d (pin %d)\n", added, store.Tip().Epoch, pin.Epoch)
			return err
		}}
	sf.add(cmd)
	pf.add(cmd)
	cmd.Flags().StringArrayVar(&urls, "source", nil, "base URL of a source serving GET /api/v1/trustbases (repeat; each is tried in turn)")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Minute, "bound for the whole sync")
	_ = cmd.MarkFlagRequired("source")
	return cmd
}

// syncPinnedFromURLs appends the entries after the store's tip one page at a time. The loop ends when a source has nothing newer; an entry the store
// refuses ends that source's turn and is reported if no source makes progress.
func syncPinnedFromURLs(ctx context.Context, store *utbstore.Store, urls []string, fetch utbPageFunc) (int, error) {
	added := 0
	var last error
	for _, u := range urls {
		for {
			if err := ctx.Err(); err != nil {
				return added, err
			}
			next := store.Tip().Epoch + 1
			resp, ents, err := fetch(ctx, u, next, 0)
			if err != nil {
				last = fmt.Errorf("%s: %w", u, err)
				break
			}
			if resp.Status == types.TrustBaseStatusNotYetAvailable {
				break // nothing newer here; an advertised tip is not trusted either way
			}
			if resp.Status != types.TrustBaseStatusOK || resp.FromEpoch != next || len(ents) == 0 {
				last = fmt.Errorf("%s: status %s", u, resp.Status)
				break
			}
			refused := false
			for _, raw := range ents {
				if _, err := store.Append(raw); err != nil {
					last, refused = fmt.Errorf("%s: %w", u, err), true
					break
				}
				added++
			}
			if refused {
				break
			}
		}
	}
	if added == 0 && last != nil {
		return added, last
	}
	return added, nil
}
