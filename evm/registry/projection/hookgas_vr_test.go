package b1state

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

var (
	testVR       = [20]byte{0xff, 19: 0x03}
	testVRCode   = VRBuildPoA.RegistryCodeHash
	testPoACode  = [32]byte{0x52}
	reviewedH32  = VRHookMeasurement{Invariant: VRSingleLiveOutput, H: 32, Registry: testVR, RegistryCodeHash: testVRCode, ModuleCodeHash: testPoACode, Caps: VRCaps, Ceilings: VRLimits, Records: 52_262_738, Boundary: 17_977_590, Elect: 12_712_118, Source: "test"}
	reviewedMixd = []VRCombined{{"mixed-first", 32, 0}, {"mixed-middle", 32, 0}, {"mixed-last", 32, 0}}
)

// astra's three combined fixtures (urethhook r2): a 16-member, 64 KiB switching output, its Ack and 30 ordinary records, the switch at
// the start, middle or end, every callback at its maximum advertised cap. All three reproduced their full-budget state within the
// records-only reservation R32 + B = 70,240,328; their figures here are that reservation (the r2 probe established "succeeds at", not the
// exact threshold), so they must sit at or below M_H. They are permanent acceptance cases of the VR batch check.
func reviewed() VRHookMeasurement {
	m := reviewedH32
	m.Combined = append([]VRCombined(nil), reviewedMixd...)
	for i := range m.Combined {
		m.Combined[i].Reservation = 70_240_328
	}
	return m
}

func vrProfile(h uint32, perRecord, elect uint64) Profile {
	return Profile{RecordsCustody: testVR, ElectionContract: testVR, HRecords: h, HookRecordGas: perRecord, ElectGas: elect}
}

// The reviewed H = 32 pins (astra urethhook r2): M32 = 70,240,328, the allowance ceil(5 M32/4) = 87,800,410, encoded as 2,743,763 per
// record (87,800,416), ElectGas 15,890,148, and a total hook envelope of 103,840,564.
func TestTheVRBatchRuleGivesTheReviewedPins(t *testing.T) {
	m := reviewed()
	mh, err := m.BatchRequirement()
	require.NoError(t, err)
	require.EqualValues(t, 70_240_328, mh)
	allowance, per, err := VRRecordsAllowance(m)
	require.NoError(t, err)
	require.EqualValues(t, 87_800_410, allowance)
	require.EqualValues(t, 2_743_763, per)
	elect, err := PinElectGas(m.Elect)
	require.NoError(t, err)
	require.EqualValues(t, 15_890_148, elect)
	p := vrProfile(32, per, elect)
	require.NoError(t, CheckVRHookGas(p, testVRCode, testPoACode, m))
	env, err := p.HookEnvelopeGas()
	require.NoError(t, err)
	require.EqualValues(t, 103_840_564, env)

	require.ErrorIs(t, CheckVRHookGas(vrProfile(32, per-1, elect), testVRCode, testPoACode, m), ErrVRHookGas, "32 x 2,743,762 = 87,800,384 < 87,800,410")
	require.ErrorIs(t, CheckVRHookGas(vrProfile(32, per, elect-1), testVRCode, testPoACode, m), ErrVRHookGas)
	require.ErrorIs(t, CheckVRHookGas(vrProfile(16, per, elect), testVRCode, testPoACode, m), ErrVRHookGas, "never lower H while keeping the rate")
	require.ErrorIs(t, CheckVRHookGas(vrProfile(32, 17_977_590*5/4+1, elect), testVRCode, testPoACode, func() VRHookMeasurement { m := m; m.H = 31; return m }()), ErrVRHookMeasurement, "the combined fixtures are H-record calls")
}

// The P85 rule would reject the reviewed rate: it prices each record at the worst single record (a switching Boundary of 17,977,590,
// pinned 22,471,988). Its semantics are kept for P85 and simply not applied to a VR profile.
func TestTheP85RuleIsUnchangedAndWouldRefuseTheVREncoding(t *testing.T) {
	p := Profile{RecordsCustody: testVR, HRecords: 32, HookRecordGas: 2_743_763}
	caps := ElectCaps{VMax: 16, LMax: 1, NMax: 16}
	require.ErrorIs(t, CheckHookRecordGas(p, caps, HookMeasurement{V: 16, L: 1, C: 16, Gas: 17_977_590, Kind: "boundary"}), ErrHookGas)
}

// A combined fixture that needs more than R_H + B raises M_H (the genesis rule: rerun the complete path, raise M_H if exceeded).
func TestACombinedFixtureAboveRPlusBRaisesTheRequirement(t *testing.T) {
	m := reviewed()
	m.Combined[1].Reservation = 70_240_329
	mh, err := m.BatchRequirement()
	require.NoError(t, err)
	require.EqualValues(t, 70_240_329, mh)
	allowance, per, err := VRRecordsAllowance(m)
	require.NoError(t, err)
	require.EqualValues(t, 87_800_412, allowance)
	require.EqualValues(t, 2_743_763, per, "87,800,416 still covers it")
	m.Combined[2].Reservation = 70_240_335 // ceil(5*70,240,335/4) = 87,800,419 > 87,800,416
	require.ErrorIs(t, CheckVRHookGas(vrProfile(32, 2_743_763, 15_890_148), testVRCode, testPoACode, m), ErrVRHookGas)
	_, per, err = VRRecordsAllowance(m)
	require.NoError(t, err)
	require.EqualValues(t, 2_743_764, per)
	require.NoError(t, CheckVRHookGas(vrProfile(32, per, 15_890_148), testVRCode, testPoACode, m))
}

// The measurement binds the deployment: the registry the hooks call, its code, the module, VR's caps, the schema ceilings, the
// invariant and the three combined fixtures.
func TestTheVRMeasurementIsBoundToTheDeployment(t *testing.T) {
	p := vrProfile(32, 2_743_763, 15_890_148)
	require.NoError(t, CheckVRHookGas(p, testVRCode, testPoACode, reviewed()))
	require.ErrorIs(t, CheckVRHookGas(p, [32]byte{0x99}, testPoACode, reviewed()), ErrVRHookGas, "other VR code")
	require.ErrorIs(t, CheckVRHookGas(p, testVRCode, [32]byte{0x99}, reviewed()), ErrVRHookGas, "another module")
	other := p
	other.ElectionContract = [20]byte{0xee}
	require.ErrorIs(t, CheckVRHookGas(other, testVRCode, testPoACode, reviewed()), ErrVRHookGas, "election not on VR")
	other = p
	other.ElectionContract, other.ElectGas = [20]byte{}, 0
	require.ErrorIs(t, CheckVRHookGas(other, testVRCode, testPoACode, reviewed()), ErrVRHookGas, "no election hook")
	for name, edit := range map[string]func(*VRHookMeasurement){
		"invariant":        func(m *VRHookMeasurement) { m.Invariant = "multi-output" },
		"H zero":           func(m *VRHookMeasurement) { m.H = 0 },
		"H above 32":       func(m *VRHookMeasurement) { m.H = 33 },
		"caps":             func(m *VRHookMeasurement) { m.Caps.Record = 900_000 },
		"ceilings":         func(m *VRHookMeasurement) { m.Ceilings.BoundPayload = 16 * 1024 },
		"no records":       func(m *VRHookMeasurement) { m.Records = 0 },
		"no boundary":      func(m *VRHookMeasurement) { m.Boundary = 0 },
		"no election":      func(m *VRHookMeasurement) { m.Elect = 0 },
		"no registry":      func(m *VRHookMeasurement) { m.Registry = [20]byte{} },
		"two combined":     func(m *VRHookMeasurement) { m.Combined = m.Combined[:2] },
		"renamed combined": func(m *VRHookMeasurement) { m.Combined[0].Name = "mixed-start" },
		"reordered":        func(m *VRHookMeasurement) { m.Combined[0], m.Combined[2] = m.Combined[2], m.Combined[0] },
		"short combined":   func(m *VRHookMeasurement) { m.Combined[1].Records = 31 },
		"zero combined":    func(m *VRHookMeasurement) { m.Combined[1].Reservation = 0 },
	} {
		m := reviewed()
		edit(&m)
		require.ErrorIs(t, CheckVRHookGas(p, testVRCode, testPoACode, m), ErrVRHookMeasurement, name)
	}
}

func TestTheVRCheckRefusesOverflow(t *testing.T) {
	m := reviewed()
	m.Boundary = math.MaxUint64
	_, err := m.BatchRequirement()
	require.ErrorIs(t, err, ErrOverflow)
	m = reviewed()
	m.Records, m.Boundary = math.MaxUint64-1, 1
	_, _, err = VRRecordsAllowance(m)
	require.ErrorIs(t, err, ErrOverflow, "ceil(5 M/4) overflows")
	require.ErrorIs(t, CheckVRHookGas(vrProfile(32, math.MaxUint64/16, 15_890_148), testVRCode, testPoACode, reviewed()), ErrOverflow, "H x rate overflows")
}

// The genesis re-check: a fresh measurement that needs more than the pins is refused, whatever was recorded.
func TestTheFreshVRMeasurementIsHeldToTheSameRule(t *testing.T) {
	p := vrProfile(32, 2_743_763, 15_890_148)
	rec := reviewed()
	require.NoError(t, CheckVRHookGasFresh(p, testVRCode, testPoACode, rec, rec))
	fresh := reviewed()
	fresh.Records += 6 // M = 70,240,334: ceil(5M/4) = 87,800,418 > 87,800,416
	require.ErrorIs(t, CheckVRHookGasFresh(p, testVRCode, testPoACode, rec, fresh), ErrVRHookGas, "the contracts grew past the margin")
	fresh = reviewed()
	fresh.Elect = 12_712_119
	require.ErrorIs(t, CheckVRHookGasFresh(p, testVRCode, testPoACode, rec, fresh), ErrVRHookGas)
	fresh = reviewed()
	fresh.RegistryCodeHash = [32]byte{0x77}
	require.ErrorIs(t, CheckVRHookGasFresh(p, testVRCode, testPoACode, rec, fresh), ErrVRHookMeasurement, "a fresh measurement of an unreviewed core is refused")
	fresh.RegistryCodeHash = posRegistryCode
	fresh.Caps = VRCapsPos16
	require.ErrorIs(t, CheckVRHookGasFresh(p, testVRCode, testPoACode, rec, fresh), ErrVRHookGas, "a fresh measurement of the other reviewed build proves nothing")
}

func TestTheVRMeasurementJSONIsStrict(t *testing.T) {
	m := reviewed()
	b, err := json.Marshal(m)
	require.NoError(t, err)
	var back VRHookMeasurement
	require.NoError(t, json.Unmarshal(b, &back))
	require.Equal(t, m, back)
	var raw map[string]any
	require.NoError(t, json.Unmarshal(b, &raw))
	require.Equal(t, "0xff00000000000000000000000000000000000003", raw["registry"])
	raw["extra"] = 1
	b2, _ := json.Marshal(raw)
	require.ErrorIs(t, json.Unmarshal(b2, &back), ErrVRHookMeasurement)
	delete(raw, "extra")
	raw["registry"] = "0xFF00000000000000000000000000000000000003"
	b2, _ = json.Marshal(raw)
	require.ErrorIs(t, json.Unmarshal(b2, &back), ErrVRHookMeasurement)
}

// The sixteen-seat PoS measurement exercises the frozen occupancy ceilings and the reviewed callback caps.
var (
	posRegistryCode = VRBuildPos16.RegistryCodeHash
	posModuleCode   = [32]byte{0x61}
)

func reviewedPos() VRHookMeasurement {
	m := VRHookMeasurement{Invariant: VRSingleLiveOutput, H: 16, Registry: testVR, RegistryCodeHash: posRegistryCode, ModuleCodeHash: posModuleCode, Caps: VRCapsPos16, Ceilings: VRLimits,
		Records: 43_607_048, Boundary: 19_926_739, Elect: 25_096_094, Source: "test"}
	// the three combined fixtures at their measured reservations (all within R_16 + B)
	m.Combined = []VRCombined{{"mixed-first", 16, 59_903_778}, {"mixed-middle", 16, 59_334_934}, {"mixed-last", 16, 58_816_704}}
	return m
}

// The governed replay must have enough gas to forward the nested calls even
// when they spend considerably less. See deploy/testnet/measurements.
func TestGovernedElectionHeadroom(t *testing.T) {
	const coldElect = 62_614_038
	require.GreaterOrEqual(t, 2*GovernedElectGas, 3*coldElect)
	p := vrProfile(16, GovernedRecordGas, GovernedElectGas)
	envelope, err := p.HookEnvelopeGas()
	require.NoError(t, err)
	require.EqualValues(t, 224_150_000, envelope)
}

func TestThePoSBuildGivesTheDerivedPins(t *testing.T) {
	m := reviewedPos()
	mh, err := m.BatchRequirement()
	require.NoError(t, err)
	require.EqualValues(t, 63_533_787, mh, "R_16 + B; no combined fixture exceeds it")
	allowance, per, err := VRRecordsAllowance(m)
	require.NoError(t, err)
	require.EqualValues(t, 79_417_234, allowance)
	require.EqualValues(t, 4_963_578, per)
	elect, err := PinElectGas(m.Elect)
	require.NoError(t, err)
	require.EqualValues(t, 31_370_118, elect)
	p := vrProfile(16, per, elect)
	require.NoError(t, CheckVRHookGas(p, posRegistryCode, posModuleCode, m))
	env, err := p.HookEnvelopeGas()
	require.NoError(t, err)
	require.EqualValues(t, 110_937_366, env)

	require.ErrorIs(t, CheckVRHookGas(vrProfile(16, per-1, elect), posRegistryCode, posModuleCode, m), ErrVRHookGas, "one unit below the required per-record allowance")
	require.ErrorIs(t, CheckVRHookGas(vrProfile(16, per, elect-1), posRegistryCode, posModuleCode, m), ErrVRHookGas)
	require.ErrorIs(t, CheckVRHookGas(vrProfile(32, per, elect), posRegistryCode, posModuleCode, m), ErrVRHookGas, "never raise H while keeping the rate")
	require.ErrorIs(t, CheckVRHookGas(vrProfile(8, per, elect), posRegistryCode, posModuleCode, m), ErrVRHookGas, "never lower H while keeping the rate")
	// the measured H must carry the combined fixtures' record count
	bad := m
	bad.H = 32
	require.ErrorIs(t, CheckVRHookGas(vrProfile(32, per, elect), posRegistryCode, posModuleCode, bad), ErrVRHookMeasurement)
}

// A full system derivation at H = 16: SystemGas covers the non-hook work plus the envelope, and the ordinary capacity the profile asks for
// stays whole (MaxGas = SystemGas + ForcedGas + ordinary capacity; RequiredSystemGas adds exactly the hook envelope).
func TestThePoSEnvelopeIsWhatTheSystemGasAdds(t *testing.T) {
	m := reviewedPos()
	_, per, _ := VRRecordsAllowance(m)
	elect, _ := PinElectGas(m.Elect)
	p := Profile{MaxEpochsPerUpdate: 2, RestGas: 1_000_000, RecordsCustody: testVR, ElectionContract: testVR, HRecords: 16, HookRecordGas: per, ElectGas: elect}
	with, err := p.RequiredSystemGas()
	require.NoError(t, err)
	p.RecordsCustody, p.HRecords, p.HookRecordGas, p.ElectionContract, p.ElectGas = [20]byte{}, 0, 0, [20]byte{}, 0
	without, err := p.RequiredSystemGas()
	require.NoError(t, err)
	require.EqualValues(t, 110_937_366, with-without, "SystemGas = non-hook requirement + the hook envelope")
}

// The cap tuple is bound to the build whose code enforces it: the PoS-capable runtime carries the PoS caps and only them, any other runtime
// keeps the PoA mapping (the PoA build and its pins are unchanged).
func TestTheCapTupleIsBoundToTheVRBuild(t *testing.T) {
	defer AcceptLegacyVRBuildsForTests(true)()
	require.Len(t, VRBuilds, 3)
	require.Len(t, VRLegacyBuilds, 2)
	pos, ok := VRBuildFor(posRegistryCode)
	require.True(t, ok)
	require.Equal(t, VRCapsPos16, pos.Caps)
	poa, ok := VRBuildFor(testVRCode)
	require.True(t, ok)
	require.Equal(t, VRCaps, poa.Caps)
	require.Equal(t, VRCallbackCaps{Elect: 16_000_000, Output: 1_500_000, Record: 2_500_000, Resolved: 500_000, Attach: 3_000_000, Detach: 500_000, Gov: 1_000_000, Adopt: 1_000_000}, VRCapsPos16)
	require.Equal(t, VRCallbackCaps{Elect: 4_000_000, Output: 1_000_000, Record: 1_500_000, Resolved: 500_000, Attach: 3_000_000, Detach: 500_000, Gov: 1_000_000, Adopt: 1_000_000}, VRCaps)
	require.Equal(t, VRBuildPoALegacy.RepairFacet, VRBuildPos16Legacy.RepairFacet, "the legacy repair facet is byte-identical across builds")
	require.NotEqual(t, poa.GovernanceFacet, pos.GovernanceFacet)
	require.NotEqual(t, poa.RecordsFacet, pos.RecordsFacet)
	require.True(t, pos.Pos && VRBuildPos16Legacy.Pos && !poa.Pos && !VRBuildPoALegacy.Pos)
	require.True(t, IsVRBuildPos16(pos.RegistryCodeHash) && IsVRBuildPos16(VRBuildPos16Legacy.RegistryCodeHash))
	require.False(t, IsVRBuildPos16(poa.RegistryCodeHash) || IsVRBuildPos16(VRBuildPoALegacy.RegistryCodeHash) || IsVRBuildPos16([32]byte{0x51}))
	// every runtime of the builds is distinct, except the legacy repair facet the two legacy builds share and the three facets the PoS16
	// standing build takes from the plain PoS16 build (only its core and its standing facet are its own)
	seen := map[[32]byte]string{}
	for _, b := range append(append([]VRBuild{}, VRBuilds...), VRLegacyBuilds...) {
		for i, h := range [][32]byte{b.RegistryCodeHash, b.GovernanceFacet, b.RepairFacet, b.RecordsFacet, b.StandingFacet} {
			if h == ([32]byte{}) {
				continue
			}
			if prev, dup := seen[h]; dup && !(b.Name == VRBuildPos16Standing.Name && prev == VRBuildPos16.Name && i != 0) {
				require.Equal(t, VRBuildPoALegacy.RepairFacet, h, "%s role %d repeats %s", b.Name, i, prev)
			}
			seen[h] = b.Name
		}
	}

	// an unknown core is refused, never defaulted to the PoA caps
	_, ok = VRBuildFor(mustHash32("b0c89f13324f81cf743578ac2180661d9fbd69f1f291d19fd3967b4f8adfd4f8"))
	require.False(t, ok, "the retired PoS build")
	_, ok = VRBuildFor([32]byte{0x51})
	require.False(t, ok)
	m := reviewed()
	m.RegistryCodeHash = [32]byte{0x51}
	require.ErrorIs(t, m.Valid(), ErrVRHookMeasurement)

	m = reviewedPos()
	m.Caps = VRCaps
	require.ErrorIs(t, m.Valid(), ErrVRHookMeasurement, "the PoS runtime measured at the PoA caps")
	m = reviewed()
	m.Caps = VRCapsPos16
	require.ErrorIs(t, m.Valid(), ErrVRHookMeasurement, "the PoA runtime measured at the PoS caps")
	m = reviewedPos()
	m.RegistryCodeHash = testVRCode // the PoA core claims the PoS tuple
	require.ErrorIs(t, m.Valid(), ErrVRHookMeasurement)

	// the allocation: the plan selects its build, the facets are the build's, an unknown core or a swapped facet is refused
	require.NoError(t, CheckVRBuildRoles(pos.RegistryCodeHash, pos.GovernanceFacet, pos.RepairFacet, pos.RecordsFacet, [32]byte{}, true))
	require.NoError(t, CheckVRBuildRoles(poa.RegistryCodeHash, poa.GovernanceFacet, poa.RepairFacet, poa.RecordsFacet, [32]byte{}, false))
	require.ErrorIs(t, CheckVRBuildRoles(pos.RegistryCodeHash, pos.GovernanceFacet, pos.RepairFacet, pos.RecordsFacet, [32]byte{}, false), ErrVRHookMeasurement, "a PoA plan on the PoS build")
	require.ErrorIs(t, CheckVRBuildRoles(poa.RegistryCodeHash, poa.GovernanceFacet, poa.RepairFacet, poa.RecordsFacet, [32]byte{}, true), ErrVRHookMeasurement, "a PoS plan on the PoA build")
	require.ErrorIs(t, CheckVRBuildRoles([32]byte{0x51}, poa.GovernanceFacet, poa.RepairFacet, poa.RecordsFacet, [32]byte{}, false), ErrVRHookMeasurement)
	require.ErrorIs(t, CheckVRBuildRoles(pos.RegistryCodeHash, poa.GovernanceFacet, pos.RepairFacet, pos.RecordsFacet, [32]byte{}, true), ErrVRHookMeasurement, "the PoA governance facet under the PoS core")

	// one build is one consistent set: a standing-consent core never takes a legacy facet, nor a legacy core a standing-consent facet
	for _, pair := range [][2]VRBuild{{VRBuildPoA, VRBuildPoALegacy}, {VRBuildPos16, VRBuildPos16Legacy}} {
		cur, old := pair[0], pair[1]
		require.NoError(t, CheckVRBuildRoles(old.RegistryCodeHash, old.GovernanceFacet, old.RepairFacet, old.RecordsFacet, [32]byte{}, old.Pos), old.Name)
		for _, mixed := range [][3][32]byte{
			{old.GovernanceFacet, cur.RepairFacet, cur.RecordsFacet},
			{cur.GovernanceFacet, old.RepairFacet, cur.RecordsFacet},
			{cur.GovernanceFacet, cur.RepairFacet, old.RecordsFacet},
		} {
			require.ErrorIs(t, CheckVRBuildRoles(cur.RegistryCodeHash, mixed[0], mixed[1], mixed[2], [32]byte{}, cur.Pos), ErrVRHookMeasurement, "%s core with a legacy facet", cur.Name)
		}
		for _, mixed := range [][3][32]byte{
			{cur.GovernanceFacet, old.RepairFacet, old.RecordsFacet},
			{old.GovernanceFacet, cur.RepairFacet, old.RecordsFacet},
			{old.GovernanceFacet, old.RepairFacet, cur.RecordsFacet},
		} {
			require.ErrorIs(t, CheckVRBuildRoles(old.RegistryCodeHash, mixed[0], mixed[1], mixed[2], [32]byte{}, old.Pos), ErrVRHookMeasurement, "%s core with a current facet", old.Name)
		}
	}
}

// The PoA pins stay what the reviewed derivation gave (byte for byte): the PoS build adds a mapping, it changes none.
func TestThePoAPinsAreUntouchedByThePoSBuild(t *testing.T) {
	m := reviewed()
	_, per, err := VRRecordsAllowance(m)
	require.NoError(t, err)
	require.EqualValues(t, 2_743_763, per)
	require.NoError(t, CheckVRHookGas(vrProfile(32, per, 15_890_148), testVRCode, testPoACode, m))
}

// RequiredSystemGas and MaxGas never wrap (astra #1217 r1): a hook envelope that is representable but leaves no room for the other terms,
// a rest bound at the edge, and an epoch count whose product overflows are all ErrOverflow; the largest sum that fits is accepted.
func TestSystemGasAndMaxGasAreChecked(t *testing.T) {
	base := Profile{MaxEpochsPerUpdate: 2, RestGas: 1_000_000, RecordsCustody: testVR, HRecords: 1, HookRecordGas: 1}
	_, err := base.RequiredSystemGas()
	require.NoError(t, err)

	big := base
	big.HookRecordGas = math.MaxUint64 // H x rate fits only at H = 1: hook = reads + rate wraps
	_, err = big.RequiredSystemGas()
	require.ErrorIs(t, err, ErrOverflow)

	edge := base
	edge.HookRecordGas = math.MaxUint64 - HookReadsGas - UpdateGasBase // the hook itself fits, the other terms do not
	_, err = edge.RequiredSystemGas()
	require.ErrorIs(t, err, ErrOverflow)

	rest := base
	rest.RestGas = math.MaxUint64 - UpdateGasBase - ImportEnvelopeGas - 1_000
	_, err = rest.RequiredSystemGas()
	require.ErrorIs(t, err, ErrOverflow, "epochs and the hook push it over")

	epochs := base
	epochs.MaxEpochsPerUpdate = math.MaxUint64 / PerEpochGas() * 2
	_, err = epochs.RequiredSystemGas()
	require.Error(t, err)

	g, err := MaxGasFor(116_756_271, 0, 60_000_000)
	require.NoError(t, err)
	require.EqualValues(t, 176_756_271, g)
	g, err = MaxGasFor(math.MaxUint64-5, 0, 5)
	require.NoError(t, err)
	require.EqualValues(t, uint64(math.MaxUint64), g)
	_, err = MaxGasFor(math.MaxUint64-5, 0, 6)
	require.ErrorIs(t, err, ErrOverflow)
	_, err = MaxGasFor(math.MaxUint64, 1, 0)
	require.ErrorIs(t, err, ErrOverflow)
	_, err = MaxGasFor(1, math.MaxUint64, 0)
	require.ErrorIs(t, err, ErrOverflow)
}

// A new generation never selects a legacy build: only the tests of the committed legacy generations switch them on, and the switch
// restores what it found.
func TestTheLegacyVRBuildsAreForTheirTestsOnly(t *testing.T) {
	defer AcceptLegacyVRBuildsForTests(false)()
	for _, b := range VRLegacyBuilds {
		_, ok := VRBuildFor(b.RegistryCodeHash)
		require.False(t, ok, b.Name)
		require.ErrorIs(t, CheckVRBuildRoles(b.RegistryCodeHash, b.GovernanceFacet, b.RepairFacet, b.RecordsFacet, [32]byte{}, b.Pos), ErrVRHookMeasurement, b.Name)
	}
	require.False(t, IsVRBuildPos16(VRBuildPos16Legacy.RegistryCodeHash))
	restore := AcceptLegacyVRBuildsForTests(true)
	for _, b := range VRLegacyBuilds {
		got, ok := VRBuildFor(b.RegistryCodeHash)
		require.True(t, ok, b.Name)
		require.Equal(t, b.Name, got.Name)
	}
	restore()
	_, ok := VRBuildFor(VRBuildPoALegacy.RegistryCodeHash)
	require.False(t, ok, "the switch restores what it found")
	for _, b := range VRBuilds {
		_, ok := VRBuildFor(b.RegistryCodeHash)
		require.True(t, ok, b.Name)
	}
}

// Every reviewed build's custody repair step fits the ElectGas its measurement pins, with the 5/4 margin, and CheckVRHookGas refuses an
// ElectGas below it whatever the measurement says: with less, a standing custody's repair answers short and the election is Disabled in
// every block while the module is Faulted. The figures are the step, inner(CAP_ELECT) + NATIVE_VR_GAS (7.5 M).
func TestEveryBuildsCustodyRepairStepFitsItsElectGas(t *testing.T) {
	require.EqualValues(t, 12_712_118, VRBuildPoA.CustodyRepairElect())
	require.EqualValues(t, 25_096_094, VRBuildPos16.CustodyRepairElect())
	for _, b := range VRBuilds {
		require.NotZero(t, b.NativeVRGas, b.Name)
	}
	for _, b := range VRLegacyBuilds {
		require.Zero(t, b.CustodyRepairElect(), b.Name)
	}
	for _, c := range []struct {
		m    VRHookMeasurement
		code [32]byte
		mod  [32]byte
		b    VRBuild
	}{{reviewed(), testVRCode, testPoACode, VRBuildPoA}, {reviewedPos(), posRegistryCode, posModuleCode, VRBuildPos16}} {
		repair, err := PinElectGas(c.b.CustodyRepairElect())
		require.NoError(t, err)
		elect, err := PinElectGas(c.m.Elect)
		require.NoError(t, err)
		require.GreaterOrEqual(t, elect, repair, c.b.Name)
		_, per, err := VRRecordsAllowance(c.m)
		require.NoError(t, err)
		low := c.m
		low.Elect = c.b.CustodyRepairElect() / 2 // a measurement that understates the step
		lowElect, err := PinElectGas(low.Elect)
		require.NoError(t, err)
		require.ErrorIs(t, CheckVRHookGas(vrProfile(c.m.H, per, lowElect), c.code, c.mod, low), ErrVRHookGas, c.b.Name)
		require.NoError(t, CheckVRHookGas(vrProfile(c.m.H, per, max(lowElect, repair)), c.code, c.mod, low), c.b.Name)
	}
}

// The standing build is its own core and standing facet over the PoS16 build's other three facets: a genesis takes the standing facet if and
// only if its core is the standing build.
func TestTheStandingBuildIsItsOwnSet(t *testing.T) {
	st, plain := VRBuildPos16Standing, VRBuildPos16
	got, ok := VRBuildFor(st.RegistryCodeHash)
	require.True(t, ok)
	require.Equal(t, st.Name, got.Name)
	require.True(t, st.Pos && IsVRBuildPos16(st.RegistryCodeHash))
	require.NotEqual(t, st.RegistryCodeHash, plain.RegistryCodeHash)
	require.Equal(t, plain.Caps, st.Caps)
	require.Equal(t, plain.GovernanceFacet, st.GovernanceFacet)
	require.Equal(t, plain.RepairFacet, st.RepairFacet)
	require.Equal(t, plain.RecordsFacet, st.RecordsFacet)
	require.NotZero(t, st.StandingFacet)
	require.EqualValues(t, 25_096_094, st.CustodyRepairElect())
	for _, b := range []VRBuild{VRBuildPoA, plain} {
		require.Zero(t, b.StandingFacet, b.Name)
	}
	require.NoError(t, CheckVRBuildRoles(st.RegistryCodeHash, st.GovernanceFacet, st.RepairFacet, st.RecordsFacet, st.StandingFacet, true))
	require.ErrorIs(t, CheckVRBuildRoles(st.RegistryCodeHash, st.GovernanceFacet, st.RepairFacet, st.RecordsFacet, [32]byte{}, true), ErrVRHookMeasurement, "the standing core without its facet")
	require.ErrorIs(t, CheckVRBuildRoles(plain.RegistryCodeHash, plain.GovernanceFacet, plain.RepairFacet, plain.RecordsFacet, st.StandingFacet, true), ErrVRHookMeasurement, "the plain core with a standing facet")
	require.ErrorIs(t, CheckVRBuildRoles(st.RegistryCodeHash, st.GovernanceFacet, st.RepairFacet, st.RecordsFacet, plain.RecordsFacet, true), ErrVRHookMeasurement, "the standing core with another facet")
	require.ErrorIs(t, CheckVRBuildRoles(st.RegistryCodeHash, st.GovernanceFacet, st.RepairFacet, st.RecordsFacet, st.StandingFacet, false), ErrVRHookMeasurement, "a PoA plan on the standing build")
}

// A standing build's measurement carries the three mixed fixtures and the five standing-foreign ones, in that order; every other build's
// exactly the three. BatchRequirement takes the largest of them all, so a standing custody's foreign-switch batch sets M_H.
func TestTheStandingBuildCarriesItsForeignCombinedFixtures(t *testing.T) {
	require.Equal(t, VRCombinedFixtures, VRBuildPoA.CombinedFixtures())
	require.Equal(t, VRCombinedFixtures, VRBuildPos16.CombinedFixtures())
	want := []string{"mixed-first", "mixed-middle", "mixed-last", "standing-foreign-first", "standing-foreign-middle", "standing-foreign-last", "standing-foreign-split", "standing-foreign-split-staged"}
	require.Equal(t, want, VRBuildPos16Standing.CombinedFixtures())

	m := reviewedPos()
	m.RegistryCodeHash = VRBuildPos16Standing.RegistryCodeHash
	require.ErrorIs(t, m.Valid(), ErrVRHookMeasurement, "the standing build with only the three mixed fixtures")
	for _, n := range want[3:] {
		m.Combined = append(m.Combined, VRCombined{n, 16, 70_000_000})
	}
	require.NoError(t, m.Valid())
	m.Combined[5].Reservation = 95_500_000
	mh, err := m.BatchRequirement()
	require.NoError(t, err)
	require.EqualValues(t, 95_500_000, mh, "a foreign-switch fixture above R + B sets M_H")
	swapped := m
	swapped.Combined = append([]VRCombined(nil), m.Combined...)
	swapped.Combined[3], swapped.Combined[4] = swapped.Combined[4], swapped.Combined[3]
	require.ErrorIs(t, swapped.Valid(), ErrVRHookMeasurement, "the fixtures are in order")

	// a plain build refuses the standing fixtures
	plain := reviewedPos()
	plain.Combined = append(plain.Combined, VRCombined{"standing-foreign-first", 16, 70_000_000})
	require.ErrorIs(t, plain.Valid(), ErrVRHookMeasurement)
}

// A standing (custody) generation is accepted only on the measured standing build: no other core takes the standing facet, and the standing
// core takes no other facet set. The PoA build with a custody has no records measurement (a foreign switch needs about 113 M against PoA's M_H).
func TestStandingIsAcceptedOnlyOnTheMeasuredStandingBuild(t *testing.T) {
	st := VRBuildPos16Standing
	for _, b := range []VRBuild{VRBuildPoA, VRBuildPos16} {
		require.ErrorIs(t, CheckVRBuildRoles(b.RegistryCodeHash, b.GovernanceFacet, b.RepairFacet, b.RecordsFacet, st.StandingFacet, b.Pos), ErrVRHookMeasurement, b.Name)
		require.ErrorIs(t, CheckVRBuildRoles(b.RegistryCodeHash, st.GovernanceFacet, st.RepairFacet, st.RecordsFacet, st.StandingFacet, b.Pos), ErrVRHookMeasurement, b.Name)
	}
	defer AcceptLegacyVRBuildsForTests(true)()
	for _, b := range VRLegacyBuilds {
		require.ErrorIs(t, CheckVRBuildRoles(b.RegistryCodeHash, b.GovernanceFacet, b.RepairFacet, b.RecordsFacet, st.StandingFacet, b.Pos), ErrVRHookMeasurement, b.Name)
	}
	require.ErrorIs(t, CheckVRBuildRoles([32]byte{0x51}, st.GovernanceFacet, st.RepairFacet, st.RecordsFacet, st.StandingFacet, true), ErrVRHookMeasurement)
}

// The derived ElectGas is the measurement's ceil(5 E / 4) raised to the build's custody repair step with the margin: a module-path E far below
// the step's need (the measured E does not include the step) still derives a profile that CheckVRHookGas accepts, and a profile below it fails.
func TestTheElectGasIsRaisedToTheCustodyRepairStep(t *testing.T) {
	for _, c := range []struct {
		m    VRHookMeasurement
		code [32]byte
		mod  [32]byte
		want uint64
	}{{reviewed(), testVRCode, testPoACode, 15_890_148}, {reviewedPos(), posRegistryCode, posModuleCode, 31_370_118}} {
		m := c.m
		m.Elect = 8_769_113
		got, err := VRElectGas(m)
		require.NoError(t, err)
		require.EqualValues(t, c.want, got)
		_, per, err := VRRecordsAllowance(m)
		require.NoError(t, err)
		require.NoError(t, CheckVRHookGas(vrProfile(m.H, per, got), c.code, c.mod, m))
		require.ErrorIs(t, CheckVRHookGas(vrProfile(m.H, per, got-1), c.code, c.mod, m), ErrVRHookGas)
		pin, err := PinElectGas(m.Elect)
		require.NoError(t, err)
		require.Less(t, pin, got, "the measured E alone would be too low")
		m.Elect = 32_000_000 // a larger measured E wins
		got, err = VRElectGas(m)
		require.NoError(t, err)
		require.EqualValues(t, 40_000_000, got)
	}
}
