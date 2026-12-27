package b1gen

// The fresh flag of CERT_BATCH_V2 (docs/design/nb2-fresh-seals-block-history.md section 2). The corpus is separate from
// b1-vectors-anyage.json, whose bytes stay. Its vectors have the same layout and three more fields.

// FreshFormat identifies the layout.
const FreshFormat = "nb2-fresh-history/flag-v1"

// FreshSeed is the seed of the published corpus.
const FreshSeed = "nb2-fresh-history-v1"

// FreshVector is a CERT_BATCH_V2 vector of a builtin that knows the flag.
type FreshVector struct {
	Vector
	// LoadedEpochs are the epochs whose entry words the call reads, in the order of first use. No word of another epoch is read.
	// Absent for a malformed request and for a registry error.
	LoadedEpochs *[]uint64 `json:"loadedEpochs,omitempty"`
	// SameGasAs names the vector whose request differs in the flags byte only and costs the same.
	SameGasAs string `json:"sameGasAs,omitempty"`
	// Supersedes names the vector of b1-vectors-anyage.json with the same request and pre-state and another result.
	Supersedes string `json:"supersedes,omitempty"`
}

// FreshManifest is the flag file of the corpus.
type FreshManifest struct {
	Format  string            `json:"format"`
	Seed    string            `json:"seed"`
	Pins    map[string]string `json:"pins"`
	Notes   []string          `json:"notes"`
	Vectors []FreshVector     `json:"vectors"`
}

func withFlags(req []byte, flags byte) []byte {
	out := append([]byte{}, req...)
	out[1] = flags
	return out
}

// BuildFresh generates the flag corpus. It is a pure function of the seed.
func BuildFresh(seed string) *FreshManifest {
	const fam = "Flag"
	out := &FreshManifest{Format: FreshFormat, Seed: seed,
		Pins: map[string]string{"specification": "docs/design/nb2-fresh-seals-block-history.md section 2"},
		Notes: []string{
			"Every request is for a builtin that knows the fresh flag. b1-vectors-anyage.json describes the one before; its vectors keep their results here, except the one named by `supersedes`.",
			"Counters are given for valid batches only. Sentinels of false and registry results are diagnostic: verdict, status, gas and loadedEpochs are the interface.",
			"Registry pre-state is an injected simulation, never authenticated admission.",
		}}
	add := func(build func(*gen), loaded []uint64, twin string) {
		g := &gen{m: &Manifest{}}
		build(g)
		v := FreshVector{Vector: g.m.Vectors[0], SameGasAs: twin}
		if v.Expected.Status == "ok" {
			if loaded == nil {
				loaded = []uint64{}
			}
			v.LoadedEpochs = &loaded
		}
		out.Vectors = append(out.Vectors, v)
	}
	// both adds the flagged request and its unflagged twin.
	both := func(id, desc string, request []byte, pre PreState, want string, loaded []uint64, plainWant string, plainLoaded []uint64) {
		add(func(g *gen) { g.ok(id, fam, desc, withFlags(request, 1), pre, want, nil, nil) }, loaded, id+".unflagged")
		add(func(g *gen) {
			g.ok(id+".unflagged", fam, "the same request with flags 0: the imported-tip relation", request, pre, plainWant, nil, nil)
		}, plainLoaded, "")
	}

	h := NewHistory(seed, 4) // epochs 4..8, tip 8: lo = 7
	pre := h.Pre()
	c := func(epoch, round uint64) claimSpec { return claimOf(h.uc(hseal(epoch, round, "a"), 1, "")) }
	both("flag.tip.ok", "a seal of the imported tip", req(c(8, 9000)), pre, "", []uint64{8}, "", []uint64{8})
	both("flag.previous.ok", "a seal of the epoch before the tip", req(c(7, 7500)), pre, "", []uint64{7}, "", []uint64{7})
	both("flag.previous.start.ok", "the previous epoch, r = start", req(c(7, 7000)), pre, "", []uint64{7}, "", []uint64{7})
	both("flag.previous.last.ok", "the previous epoch, r = end-1", req(c(7, 7999)), pre, "", []uint64{7}, "", []uint64{7})
	both("flag.previous.at-end", "the previous epoch, r = end: the interval still applies", req(c(7, 8000)), pre, "ErrAfterEnd", []uint64{7}, "ErrAfterEnd", []uint64{7})
	both("flag.tip.before-start", "the tip, r before its start", req(c(8, 7999)), pre, "ErrBeforeStart", []uint64{8}, "ErrBeforeStart", []uint64{8})
	both("flag.tip-2", "a valid seal two epochs before the tip: false, its entry isn't read", req(c(6, 6500)), pre, "ErrEpochNotFresh", nil, "", []uint64{6})
	both("flag.genesis-epoch.old", "a valid seal of the genesis epoch, four epochs old", req(c(4, 4500)), pre, "ErrEpochNotFresh", nil, "", []uint64{4})
	both("flag.future", "an epoch above the tip", req(c(9, 9000)), pre, "ErrEpochNotUsable", nil, "ErrEpochNotUsable", nil)
	both("flag.below-genesis", "an epoch below the genesis epoch", req(c(3, 3500)), pre, "ErrEpochBeforeGenesis", nil, "ErrEpochBeforeGenesis", nil)
	short := claimOf(h.uc(Seal{Epoch: 8, Round: 9000, Variant: "a", Signers: []int{1, 2}}, 1, ""))
	both("flag.tip.quorum-short", "the tip with two of four signatures: the quorum still applies", req(short), pre, "ErrQuorum", []uint64{8}, "ErrQuorum", []uint64{8})
	phase1 := pre
	phase1.Phase = 1
	both("flag.phase-1", "phase 1 refuses the check before any epoch is read", req(c(8, 9000)), phase1, "ErrPhase", nil, "ErrPhase", nil)

	// the genesis epoch as the tip, and as the epoch before it
	z := NewHistory(seed, 0)
	at := func(epoch, round uint64) claimSpec { return claimOf(z.uc(hseal(epoch, round, "a"), 1, "")) }
	both("flag.genesis-tip.zero.ok", "genesis epoch 0 is the tip: lo = g = 0, no underflow", req(at(0, 500)), z.At(0, 600), "", []uint64{0}, "", []uint64{0})
	both("flag.genesis-tip.zero.future", "genesis epoch 0 is the tip, a seal of epoch 1", req(at(1, 1500)), z.At(0, 600), "ErrEpochNotUsable", nil, "ErrEpochNotUsable", nil)
	both("flag.genesis-tip.nonzero.ok", "genesis epoch 4 is the tip: lo = g = 4", req(c(4, 4500)), h.At(4, 4600), "", []uint64{4}, "", []uint64{4})
	both("flag.genesis-tip.nonzero.below", "genesis epoch 4 is the tip: epoch 3 = T-1 is below genesis and isn't read", req(c(3, 3500)), h.At(4, 4600), "ErrEpochBeforeGenesis", nil, "ErrEpochBeforeGenesis", nil)
	both("flag.genesis-previous.ok", "the first epoch after genesis is the tip: the genesis epoch counts", req(at(0, 500)), z.At(1, 1600), "", []uint64{0}, "", []uint64{0})
	both("flag.genesis-previous.gone", "the second epoch after genesis is the tip: the genesis epoch no longer counts", req(at(0, 500)), z.At(2, 2600), "ErrEpochNotFresh", nil, "", []uint64{0})

	// a return's batch: five certificates, each made old in turn
	roles := []struct {
		name  string
		epoch uint64
		part  uint32
		shard string
	}{{"mint", 7, 1, ""}, {"transfer", 8, 2, "0"}, {"split-parent", 7, 2, "1"}, {"child-mint", 8, 3, ""}, {"burn", 8, 4, ""}}
	batch := func(old int) (claims []claimSpec, loaded, all []uint64) {
		first := func(list []uint64, e uint64) []uint64 {
			for _, x := range list {
				if x == e {
					return list
				}
			}
			return append(list, e)
		}
		for i, r := range roles {
			e := r.epoch
			if i == old {
				e = 6
			}
			claims = append(claims, claimOf(h.uc(hseal(e, 1000*e+500, "a"), r.part, r.shard)))
			all = first(all, e)
			if e != 6 {
				loaded = first(loaded, e)
			}
		}
		return
	}
	fresh, loaded, _ := batch(-1)
	both("flag.batch.fresh.ok", "five claims of the tip and the epoch before it", req(fresh...), pre, "", loaded, "", loaded)
	for i, r := range roles {
		claims, loaded, all := batch(i)
		both("flag.batch.old-"+r.name, "the same five claims, the "+r.name+" certified two epochs before the tip", req(claims...), pre, "ErrEpochNotFresh", loaded, "", all)
	}

	// a skipped epoch's entry is never read; an epoch inside the range is validated as before
	drop := func(e uint64) PreState {
		p := h.Pre()
		p.Epochs = append(append([]EpochWords{}, p.Epochs[:e-4]...), p.Epochs[e-3:]...)
		return p
	}
	corrupt := func(e uint64) PreState {
		p := h.Pre()
		p.override(entrySlot(e, 0), w64(2))
		return p
	}
	one := func(id, desc string, request []byte, p PreState, want string, loaded []uint64) {
		add(func(g *gen) { g.ok(id, fam, desc, withFlags(request, 1), p, want, nil, nil) }, loaded, "")
	}
	fail := func(id, desc string, request []byte, p PreState, want string) {
		add(func(g *gen) { g.registry(id, fam, desc, withFlags(request, 1), p, want) }, nil, "")
	}
	one("flag.skipped.missing", "the entry of the old epoch is missing: false and no registry error", req(c(6, 6500)), drop(6), "ErrEpochNotFresh", nil)
	one("flag.skipped.corrupt", "the entry of the old epoch is corrupt: false and no registry error", req(c(6, 6500)), corrupt(6), "ErrEpochNotFresh", nil)
	one("flag.skipped.corrupt-mixed", "a corrupt old epoch beside a good claim of the tip", req(c(8, 9000), c(6, 6500)), corrupt(6), "ErrEpochNotFresh", []uint64{8})
	fail("flag.previous.missing", "the entry of the epoch before the tip is missing", req(c(7, 7500)), drop(7), "ErrRegistryMissingEpoch")
	fail("flag.previous.corrupt", "the entry of the epoch before the tip is corrupt", req(c(7, 7500)), corrupt(7), "ErrRegistryInvalidEpoch")
	fail("flag.old-then-corrupt", "an old claim, then one of a corrupt epoch in range: the registry error wins", req(c(6, 6500), c(7, 7500)), corrupt(7), "ErrRegistryInvalidEpoch")
	fail("flag.corrupt-then-old", "the same two claims in the other order", req(c(7, 7500), c(6, 6500)), corrupt(7), "ErrRegistryInvalidEpoch")

	for _, f := range []byte{2, 3, 128, 255} {
		p := pre
		add(func(g *gen) {
			g.bad("flag.value-"+itoa(uint64(f)), fam, "an unknown flags value on a good request", withFlags(req(c(8, 9000)), f), &p, "ErrFlags")
		}, nil, "")
	}
	// the one vector of the earlier corpus whose result changes
	for _, v := range Build("b1-any-age-v1").Vectors {
		if v.ID != "enc.header.flags" {
			continue
		}
		request, p := keyBytes(v.Request), v.PreState
		add(func(g *gen) {
			g.ok("flag.supersedes.enc-header-flags", fam, "flags 1 on a good request was malformed before the flag existed", request, *p, "", nil, nil)
		}, []uint64{p.ImportedTip}, "")
		out.Vectors[len(out.Vectors)-1].Supersedes = v.ID
	}
	return out
}
