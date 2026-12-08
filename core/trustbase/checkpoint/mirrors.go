package checkpoint

import (
	"context"
	"errors"
	"fmt"
	"sort"
)

// Choosing an evidence source and bounding what one audit session fetches (design §3 step 1): a list of mirrors is not a set of independent
// sources, one publisher is one source, and a same-epoch conflict or a source that advertises another deployment pin stops selection rather than
// picking a winner. A source that is merely unavailable is allowed within policy, and is named in the report.

var (
	// ErrConflict: two independent sources name different entries for one epoch, or different epochs for one request.
	ErrConflict = errors.New("utb checkpoint: evidence sources disagree")
	// ErrPinned: a source advertises a deployment identity that is not the operator's pin.
	ErrPinned = errors.New("utb checkpoint: an evidence source is of another deployment")
	// ErrBudget: the session has fetched as much as its budget allows.
	ErrBudget = errors.New("utb checkpoint: the audit session's budget is spent")
)

// Observation is one source's claim about the successor entry it would serve: the request is by deployment, protocol and EntryID, and the claim is
// what the source says before any evidence is fetched. Fetch is called only for a source that was selected, with the byte bound the session still
// allows: a transport reads at most that much, so an endless stream costs the budget and not the auditor's memory.
type Observation struct {
	Name      string // an endpoint or file name, for the report
	Publisher string // mirrors run by one publisher are one source
	// Pins are the deployment identity the source advertises; both must be the operator's.
	Pins    Pins
	Epoch   uint64
	EntryID [hashLen]byte
	// Unavailable is set when the source could not be reached or has no object for the request; such a source claims nothing.
	Unavailable error
	Fetch       func(ctx context.Context, limit int64) ([]byte, error)
}

// Expected is what the operator asks for: its own pins, and the entry it wants. A source that agrees with another source but not with the operator is
// refused: agreement between mirrors is not authority.
type Expected struct {
	Pins    Pins
	Epoch   uint64
	EntryID [hashLen]byte
}

// Selection is the sources that agree, and whether they are independent of one publisher.
type Selection struct {
	Epoch       uint64
	EntryID     [hashLen]byte
	Sources     []Observation
	Publishers  int
	Independent bool // at least two publishers agree
	Unavailable []string
}

// SelectMirrors picks the sources that agree on the entry the operator asked for. allowUnavailable is how many sources may be unavailable before the
// selection fails: an operator may accept that some mirrors are down, not that none answered. Every selected source must confirm the operator's own
// pins and entry, so two mirrors that agree on a foreign deployment cannot be selected at all.
func SelectMirrors(observations []Observation, want Expected, allowUnavailable int) (Selection, error) {
	sel := Selection{}
	if want.Pins.GenesisEntryID == [hashLen]byte{} || want.Pins.ConfigID == [hashLen]byte{} {
		return Selection{}, fmt.Errorf("%w: the operator's expected pins are required", ErrPinned)
	}
	var available []Observation
	for _, o := range observations {
		if o.Publisher == "" {
			o.Publisher = o.Name // an unnamed publisher is its own source
		}
		if o.Unavailable != nil {
			sel.Unavailable = append(sel.Unavailable, fmt.Sprintf("%s: %v", o.Name, o.Unavailable))
			continue
		}
		available = append(available, o)
	}
	if len(available) == 0 {
		return Selection{}, fmt.Errorf("%w: no evidence source is available", ErrConflict)
	}
	if len(sel.Unavailable) > allowUnavailable {
		return Selection{}, fmt.Errorf("%w: %d sources are unavailable, the policy allows %d: %v", ErrConflict, len(sel.Unavailable),
			allowUnavailable, sel.Unavailable)
	}
	sel.Epoch, sel.EntryID = want.Epoch, want.EntryID
	publishers := map[string]bool{}
	for _, o := range available {
		if o.Pins != want.Pins {
			return Selection{}, fmt.Errorf("%w: %s advertises pins %x/%x, the operator's are %x/%x", ErrPinned, o.Name, o.Pins.GenesisEntryID,
				o.Pins.ConfigID, want.Pins.GenesisEntryID, want.Pins.ConfigID)
		}
		if o.Epoch != want.Epoch || o.EntryID != want.EntryID {
			return Selection{}, fmt.Errorf("%w: %s names epoch %d entry %x, %s names epoch %d entry %x", ErrConflict, available[0].Name,
				available[0].Epoch, available[0].EntryID, o.Name, o.Epoch, o.EntryID)
		}
		publishers[o.Publisher] = true
	}
	sel.Sources = available
	sel.Publishers = len(publishers)
	sel.Independent = sel.Publishers >= 2
	sort.Slice(sel.Sources, func(i, j int) bool { return sel.Sources[i].Name < sel.Sources[j].Name })
	return sel, nil
}

// Budget bounds one audit session: how many objects it may fetch and how many bytes it may read. It is a session bound, not a clock: a caller that
// wants a rate limit over time runs one session per window and reports the remainder.
type Budget struct {
	MaxObjects int
	MaxBytes   int64
	objects    int
	bytes      int64
}

// NewBudget is a session budget; both bounds must be positive.
func NewBudget(maxObjects int, maxBytes int64) (*Budget, error) {
	if maxObjects <= 0 || maxBytes <= 0 {
		return nil, fmt.Errorf("%w: the budget needs a positive object and byte bound", ErrBudget)
	}
	return &Budget{MaxObjects: maxObjects, MaxBytes: maxBytes}, nil
}

// Attempt reserves one object of the session before a transfer starts, so a spent object budget stops the next transport instead of being noticed
// after it has been paid for. It is refused without touching the budget when the session has no object left.
func (b *Budget) Attempt() error {
	if b == nil {
		return nil
	}
	if b.objects+1 > b.MaxObjects {
		return fmt.Errorf("%w: %d objects would exceed %d objects", ErrBudget, b.objects+1, b.MaxObjects)
	}
	b.objects++
	return nil
}

// Charge records bytes that a transfer actually read, including the bytes of a transfer that failed after reading part of an object. It refuses the
// bytes that would exceed the session's byte bound.
func (b *Budget) Charge(size int64) error {
	if b == nil || size <= 0 {
		return nil
	}
	if b.bytes+size > b.MaxBytes {
		return fmt.Errorf("%w: %d bytes would exceed %d bytes", ErrBudget, b.bytes+size, b.MaxBytes)
	}
	b.bytes += size
	return nil
}

// Used is what the session has taken so far.
func (b *Budget) Used() (objects int, bytes int64) { return b.objects, b.bytes }

// remainingBytes is the most one transport may read; it is never more than the object limit a caller may hand on.
func (b *Budget) remainingBytes() int64 {
	ceiling := int64(DefaultLimits().MaxTotal)
	if b == nil {
		return ceiling
	}
	if left := b.MaxBytes - b.bytes; left < ceiling {
		return left
	}
	return ceiling
}

// FetchSelected fetches one sidecar from the selected sources, within the session budget and the object limits, and returns only an object the caller
// accepted. accept is where the object is opened against the operator's pin and expected entry; a source whose bytes do not open costs its budget and
// is named, and the next one is tried, so a mirror that answers first with a well-formed but unauthentic object does not end the session. An attempt is
// reserved before its transport starts and the bytes it read are charged as it read them, so a spent budget stops the next fetch rather than being
// noticed after it.
func FetchSelected(ctx context.Context, sel Selection, limits Limits, budget *Budget, accept func(raw []byte) error) (Evidence, [hashLen]byte, string, error) {
	if accept == nil {
		return Evidence{}, [hashLen]byte{}, "", fmt.Errorf("%w: the fetcher must be given the check that opens the object", ErrConflict)
	}
	var errs []error
	for _, o := range sel.Sources {
		if o.Fetch == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return Evidence{}, [hashLen]byte{}, "", err
		}
		if err := budget.Attempt(); err != nil {
			return Evidence{}, [hashLen]byte{}, "", err
		}
		raw, err := o.Fetch(ctx, budget.remainingBytes())
		if err != nil {
			// a transfer that failed after reading part of an object still costs what it read
			if err := budget.Charge(int64(len(raw))); err != nil {
				return Evidence{}, [hashLen]byte{}, "", err
			}
			errs = append(errs, fmt.Errorf("%s: %w", o.Name, err))
			continue
		}
		if err := budget.Charge(int64(len(raw))); err != nil {
			return Evidence{}, [hashLen]byte{}, "", err
		}
		e, err := Import(raw, limits)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", o.Name, err))
			continue
		}
		if err := accept(raw); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", o.Name, err))
			continue
		}
		return e, Digest(raw), o.Name, nil
	}
	if len(errs) == 0 {
		return Evidence{}, [hashLen]byte{}, "", fmt.Errorf("%w: no selected source offers a fetch", ErrConflict)
	}
	return Evidence{}, [hashLen]byte{}, "", fmt.Errorf("%w: no selected source answered with evidence: %v", ErrConflict, errors.Join(errs...))
}
