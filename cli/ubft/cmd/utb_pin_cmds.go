package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-go-base/types"
	"golang.org/x/net/idna"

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
}

type compareReport struct {
	Results []sourceResult
	Agreed  *sourceResult
}

// utbSourceOrigin is only a comparison key. The request keeps the operator's URL and its path.
func utbSourceOrigin(source string) (string, error) {
	u, err := url.Parse(source)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("source must be an HTTP(S) URL with a host")
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else {
		// Match net/http's IDNA lookup for Unicode hostnames and its ASCII fast path.
		if strings.IndexFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 {
			host, err = idna.Lookup.ToASCII(host)
			if err != nil {
				return "", fmt.Errorf("invalid source hostname: %w", err)
			}
		}
		host = strings.TrimSuffix(strings.ToLower(host), ".")
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	} else {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return "", fmt.Errorf("invalid source port: %w", err)
		}
		port = strconv.FormatUint(number, 10)
	}
	return u.Scheme + "://" + net.JoinHostPort(host, port), nil
}

// compareSources asks one source per HTTP origin for the entry of one epoch and checks that the answers name the same network and EntryID.
// Its HTTP caller disables redirects, so an origin that redirects cannot contribute another answer from the same responder.
// A disagreement, or an answer that is not the strictly valid entry of the epoch, is an error and never averaged away: the pin must come from
// sources that agree. A source that is behind or unreachable is an error too unless AllowUnavailable is set, and fewer than MinSources agreeing
// sources is always an error.
func compareSources(ctx context.Context, sources []string, fetch utbPageFunc, o compareOptions) (*compareReport, error) {
	rep := &compareReport{}
	seen := map[string]struct{}{}
	for _, src := range sources {
		key, err := utbSourceOrigin(src)
		if err != nil {
			rep.Results = append(rep.Results, sourceResult{Source: src, Status: "unavailable", Detail: err.Error()})
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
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
	if first == nil || agree < o.MinSources {
		return rep, fmt.Errorf("%d agreeing source(s) answered for epoch %d, at least %d are required by --min-sources (use 1 only together with an independently obtained --expect-id)", agree, o.Epoch, o.MinSources)
	}
	if bad > 0 && !o.AllowUnavailable {
		return rep, fmt.Errorf("%d of %d sources did not serve epoch %d (use --allow-unavailable to go on with the others)", bad, len(rep.Results), o.Epoch)
	}
	if o.Network != nil && uint64(first.Network) != *o.Network {
		return rep, fmt.Errorf("the sources are on network %d, expected %d", first.Network, *o.Network)
	}
	if o.ExpectID != nil && first.EntryID != *o.ExpectID {
		return rep, fmt.Errorf("the sources agree on entry 0x%x but --expect-id requires 0x%x", first.EntryID, *o.ExpectID)
	}
	rep.Agreed = first
	return rep, nil
}

func trustBaseUTBCompareCmd() *cobra.Command {
	var sources []string
	var epoch, network uint64
	var expectID, entryOut, confirmationOut string
	var minSources int
	var allowUnavailable bool
	var timeout time.Duration
	cmd := &cobra.Command{Use: "utb-compare",
		Short: "Compare the signed trust-base entry of one epoch across several independent sources before pinning it",
		Long: "Asks independently operated mirrors for the entry of --epoch and shows network, epoch, EntryID, start round and member count. " +
			"Use the direct base URL of an aggregator's signed trust-base pages (GET /api/v1/trustbases) or a gateway that forwards them unchanged. A root's own route serves V1 trust bases in another format. " +
			"The comparison counts each normalized HTTP origin once and does not follow redirects. By default, two origins must agree. Set --min-sources 1 when you have an independently obtained --expect-id and only one source. " +
			"Sources that disagree or serve an invalid entry cause an error. Behind or unreachable sources also cause an error unless --allow-unavailable is set and enough sources agree. " +
			"An entry carries no authenticated time, so no age is shown: take a recent epoch. --entry-out writes the " +
			"agreed entry for --utb-pin-entry; pass the EntryID you obtained independently as --expect-id and then as --utb-pin-id.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if epoch == 0 || len(sources) == 0 {
				return errors.New("--epoch and at least one --source are required")
			}
			if confirmationOut != "" && (expectID == "" || minSources < 2) {
				return errors.New("--confirmation-out requires an independent --expect-id and at least two agreeing sources")
			}
			o := compareOptions{Epoch: epoch, MinSources: minSources, AllowUnavailable: allowUnavailable}
			if cmd.Flags().Changed("network") {
				o.Network = &network
			}
			if cmd.Flags().Changed("expect-id") {
				b, err := hex.DecodeString(strings.TrimPrefix(expectID, "0x"))
				if err != nil || len(b) != types.TrustBaseV2IDLen {
					return fmt.Errorf("--expect-id must be a %d-byte hex string, with an optional 0x prefix", types.TrustBaseV2IDLen)
				}
				var id [types.TrustBaseV2IDLen]byte
				copy(id[:], b)
				o.ExpectID = &id
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			rep, err := compareSources(ctx, sources, httpUTBPage(client), o)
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
			fmt.Fprintf(out, "agreed: network %d, epoch %d, entry 0x%x (an entry carries no authenticated time: its age is not shown; take a recent epoch)\n", rep.Agreed.Network, epoch, rep.Agreed.EntryID)
			if entryOut != "" {
				if err := os.WriteFile(entryOut, rep.Agreed.Entry, 0o644); err != nil { // #nosec G306 -- a public signed entry
					return err
				}
				fmt.Fprintf(out, "wrote the entry to %s\n", entryOut)
			}
			if confirmationOut != "" {
				if err := writeUTBConfirmation(confirmationOut, rep.Agreed.Network, epoch, rep.Agreed.EntryID); err != nil {
					return err
				}
				fmt.Fprintf(out, "wrote the independent confirmation to %s\n", confirmationOut)
			}
			return nil
		}}
	cmd.Flags().StringArrayVar(&sources, "source", nil, "direct aggregator or gateway base URL for signed trust-base pages (repeat for each independently operated mirror)")
	cmd.Flags().Uint64Var(&epoch, "epoch", 0, "the epoch whose entry is compared (all sources are asked for exactly this epoch)")
	cmd.Flags().Uint64Var(&network, "network", 0, "the expected network ID")
	cmd.Flags().StringVar(&expectID, "expect-id", "", "independently obtained EntryID (32-byte hex); a different agreed entry is an error")
	cmd.Flags().StringVar(&entryOut, "entry-out", "", "write the agreed entry (canonical bytes) here, for --utb-pin-entry")
	cmd.Flags().StringVar(&confirmationOut, "confirmation-out", "", "write a local timestamped confirmation of the compared EntryID")
	cmd.Flags().IntVar(&minSources, "min-sources", 2, "minimum number of distinct agreeing HTTP origins")
	cmd.Flags().BoolVar(&allowUnavailable, "allow-unavailable", false, "go on when some sources are behind or unreachable (they are still listed)")
	cmd.Flags().DurationVar(&timeout, "timeout", 30*time.Second, "bound for the whole comparison")
	return cmd
}

func writeUTBConfirmation(path string, network types.NetworkID, epoch uint64, entryID [types.TrustBaseV2IDLen]byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".utb-confirmation-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(struct {
		Network     types.NetworkID `json:"network"`
		Epoch       uint64          `json:"epoch"`
		EntryID     string          `json:"entryId"`
		ConfirmedAt int64           `json:"confirmedAt"`
	}{network, epoch, fmt.Sprintf("0x%x", entryID), time.Now().Unix()})
	if err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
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
				return errors.New("--utb-pin-id is required")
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
			fmt.Fprintf(cmd.OutOrStdout(), "added %d entries; tip epoch %d\n", added, store.Tip().Epoch)
			return err
		}}
	sf.add(cmd)
	cmd.Flags().Lookup("utb-entries-db").Usage = "the pinned UTB entries database (default: $UBFT_HOME/" + shardUTBEntriesDBFileName + ")"
	pf.add(cmd)
	cmd.Flags().StringArrayVar(&urls, "source", nil, "base URL of a source of signed trust-base pages: an aggregator or a gateway forwarding its GET /api/v1/trustbases, not a root's own route (repeat; each is tried in turn)")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Minute, "bound for the whole sync")
	_ = cmd.MarkFlagRequired("source")
	return cmd
}

// syncPinnedFromURLs appends the entries after the store's tip one page at a time. The loop ends when a source has nothing newer. An entry the store
// refuses ends that source's turn and is always reported, also when another source added entries: a source on a conflicting history is a finding.
func syncPinnedFromURLs(ctx context.Context, store *utbstore.Store, urls []string, fetch utbPageFunc) (int, error) {
	added := 0
	var problems []error
	for _, u := range urls {
		for {
			if err := ctx.Err(); err != nil {
				return added, err
			}
			next := store.Tip().Epoch + 1
			resp, ents, err := fetch(ctx, u, next, 0)
			if err != nil {
				problems = append(problems, fmt.Errorf("%s: %w", u, err))
				break
			}
			if resp.Status == types.TrustBaseStatusNotYetAvailable {
				break // nothing newer here; an advertised tip is not trusted either way
			}
			if resp.Status != types.TrustBaseStatusOK || resp.FromEpoch != next || len(ents) == 0 {
				problems = append(problems, fmt.Errorf("%s: status %s", u, resp.Status))
				break
			}
			refused := false
			for _, raw := range ents {
				if _, err := store.Append(raw); err != nil {
					err = fmt.Errorf("%w%s", err, conflictHint(store))
					problems = append(problems, fmt.Errorf("%s: %w", u, err))
					refused = true
					break
				}
				added++
			}
			if refused {
				break
			}
		}
	}
	problems = append(problems, checkSourcesAgainstStore(ctx, store, urls, fetch)...)
	return added, errors.Join(problems...)
}

// followsTip reports whether raw is a valid successor of the store's current tip entry.
func followsTip(store *utbstore.Store, raw []byte) error {
	e, err := types.DecodeRootTrustBaseV2(raw)
	if err != nil {
		return err
	}
	tip, err := store.Entry(store.Tip().Epoch)
	if err != nil {
		return err
	}
	return e.VerifySuccessor(tip)
}

// conflictHint tells the operator what a conflict between sources means: the store keeps the first history it received.
func conflictHint(store *utbstore.Store) string {
	return fmt.Sprintf("; the store holds the first history it received and may already have followed the conflicting one (its tip is epoch %d): if the genuine source is not the one that "+
		"was followed, start again with an empty database and compare the sources with utb-compare first", store.Tip().Epoch)
}

// checkSourcesAgainstStore asks every source once more for what follows the store's tip. A source that has nothing newer answers with its own end epoch
// and the EntryID of that end entry: if the store holds that epoch, the entries must be the same. This catches a source whose history is not newer
// than the store's (equal, shorter, or leaving the store's history) and that the page loop therefore never compared. A source whose final answer carries entries is checked against the tip, any other
// status is reported as not comparable.
func checkSourcesAgainstStore(ctx context.Context, store *utbstore.Store, urls []string, fetch utbPageFunc) []error {
	var problems []error
	followed := conflictHint(store)
	for _, u := range urls {
		tip := store.Tip().Epoch
		resp, ents, err := fetch(ctx, u, tip+1, 0)
		switch {
		case err != nil:
			problems = append(problems, fmt.Errorf("%s: could not compare its end with the store: %w", u, err))
			continue
		case resp.Status == types.TrustBaseStatusOK && len(ents) > 0:
			// the source moved on since its pages were read (or has entries the loop never saw): its first entry must follow the store's tip, whatever
			// its status said before. An honest source that moved forward passes; one on another history does not.
			if err := followsTip(store, ents[0]); err != nil {
				problems = append(problems, fmt.Errorf("%s: conflicting history: its entry after the store's tip (epoch %d) does not follow it: %w%s", u, tip, err, followed))
			}
			continue
		case resp.Status != types.TrustBaseStatusNotYetAvailable:
			problems = append(problems, fmt.Errorf("%s: could not compare its end with the store: status %s", u, resp.Status))
			continue
		}
		end := resp.EffectiveEnd
		if end < store.GenesisEpoch() {
			continue // below the pinned base: nothing to compare
		}
		held, err := store.Entry(end)
		if err != nil {
			continue
		}
		id, err := held.EntryID()
		if err != nil {
			problems = append(problems, err)
			continue
		}
		if !bytes.Equal(id[:], resp.EndEntryID) {
			problems = append(problems, fmt.Errorf("%s: conflicting history: its end is epoch %d, entry 0x%x, the store holds 0x%x for that epoch%s", u, end, resp.EndEntryID, id, followed))
		}
	}
	return problems
}
