package b1registry_test

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/registry/artifact"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
)

func profile(b uint64) b1state.Profile {
	p := b1state.Profile{ExecutionRevision: b1state.CurrentExecutionRevision, Network: 5, RootGenesisID: [32]byte{1}, ExecutionChainID: 1337, RuntimeHash: [32]byte(common.HexToHash(b1registry.CodeHashHex)), CompilerHash: b1registry.CompilerHash(), MaxEpochsPerUpdate: b, DeltaEV: 1, DeltaHold: 2, RestGas: b1registry.MinRestGas(b), CompanionBytes: 1 << 20, OtherCompanionBytes: 65536, OrdinaryCapacity: 7000000, GenesisUCTime: 1000}
	p.SystemGas, _ = p.RequiredSystemGas()
	p.MaxGas = p.SystemGas + p.OrdinaryCapacity
	return p
}

func TestGovernedProfileBoundaries(t *testing.T) {
	p := profile(b1registry.MaxMeasuredEpochs)
	p.RuntimeHash = common.HexToHash(b1registry.QualityCodeHashHex)
	p.RestGas, p.RecordsCustody, p.HRecords = 1_350_000+300_000*b1registry.MaxMeasuredEpochs, [20]byte{1}, 16
	p.HookRecordGas, p.ElectGas, p.ElectionContract = b1state.GovernedRecordGas, b1state.GovernedElectGas, [20]byte{1}
	p.SystemGas = b1state.GovernedSystemGas
	p.MaxGas = p.SystemGas + p.OrdinaryCapacity
	need, err := p.RequiredSystemGas()
	require.NoError(t, err)
	require.EqualValues(t, 251_252_168, need)
	require.NoError(t, b1registry.ValidateProfile(p))
	p.RestGas--
	require.ErrorIs(t, b1registry.ValidateProfile(p), b1registry.ErrArtifact)
	p.RestGas = b1registry.MinRestGas(p.MaxEpochsPerUpdate)
	require.ErrorIs(t, b1registry.ValidateProfile(p), b1registry.ErrArtifact, "the allowance of the older runtime")
}

func TestMeasuredProfileBoundaries(t *testing.T) {
	for b := b1state.MinEpochsPerUpdate; b <= b1registry.MaxMeasuredEpochs; b++ {
		require.NoError(t, b1registry.ValidateProfile(profile(b)))
	}
	p := profile(b1registry.MaxMeasuredEpochs + 1)
	require.ErrorIs(t, b1registry.ValidateProfile(p), b1registry.ErrArtifact, "more epochs per update than the runtime was measured for")
	for _, tc := range []struct {
		name   string
		change func(*b1state.Profile)
		want   error
	}{
		{"runtime", func(p *b1state.Profile) { p.RuntimeHash[0] ^= 1 }, b1registry.ErrArtifact},
		{"compiler", func(p *b1state.Profile) { p.CompilerHash[0] ^= 1 }, b1registry.ErrArtifact},
		{"rest", func(p *b1state.Profile) { p.RestGas-- }, b1registry.ErrArtifact},
		{"system", func(p *b1state.Profile) { p.SystemGas--; p.MaxGas-- }, b1state.ErrProfile},
		{"ordinary", func(p *b1state.Profile) { p.OrdinaryCapacity-- }, b1state.ErrProfile},
		{"transport", func(p *b1state.Profile) {
			_, cap, _, _ := p.Bounds()
			p.CompanionBytes = cap + p.OtherCompanionBytes - 1
		}, b1state.ErrProfile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := profile(b1registry.MaxMeasuredEpochs)
			tc.change(&p)
			require.ErrorIs(t, b1registry.ValidateProfile(p), tc.want)
		})
	}
}
