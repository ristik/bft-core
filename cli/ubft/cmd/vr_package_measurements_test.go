package cmd

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	b1state "github.com/unicitynetwork/bft-core/evm/registry/projection"
)

// The testnet package's recorded measurements are each the measurement of a reviewed build, and the profile derived from each passes
// CheckVRHookGas: the module path alone (E) is below the custody repair step, so ElectGas is the step's pin (b1state.VRElectGas), and a
// standing build's records allowance is set by its foreign-switch fixtures. The recorded and the independent file of a build carry
// the same figures (two runs, byte-identical).
func TestThePackageMeasurementsDeriveTheReviewedProfiles(t *testing.T) {
	root := filepath.Join("..", "..", "..", "deploy", "testnet")
	for _, c := range []struct {
		name, recorded, independent string
		build                       b1state.VRBuild
		elect, per                  uint64
		mh                          uint64
		combined                    int
	}{
		{"poa", "vr-hook-measurement.json", "", b1state.VRBuildPoA, 15_765_148, 2_745_340, 70_280_695, 3},
		{"pos16", "measurements/vr-hook-pos16.json", "measurements/vr-hook-pos16-independent.json", b1state.VRBuildPos16, 19_635_140, 4_966_878, 63_576_038, 3},
		{"pos16-standing", "measurements/vr-hook-pos16-standing.json", "measurements/vr-hook-pos16-standing-independent.json", b1state.VRBuildPos16Standing, 19_635_140, 7_865_310, 100_675_968, 7},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, err := readVRHookMeasurement(filepath.Join(root, c.recorded))
			require.NoError(t, err)
			require.Equal(t, c.build.RegistryCodeHash, m.RegistryCodeHash)
			require.Len(t, m.Combined, c.combined)
			elect, err := b1state.VRElectGas(m)
			require.NoError(t, err)
			require.EqualValues(t, c.elect, elect)
			require.Less(t, m.Elect, c.build.CustodyRepairElect(), "the measured module path is below the repair step")
			_, per, err := b1state.VRRecordsAllowance(m)
			require.NoError(t, err)
			require.EqualValues(t, c.per, per)
			if c.mh != 0 {
				mh, err := m.BatchRequirement()
				require.NoError(t, err)
				require.EqualValues(t, c.mh, mh)
			}
			h, err := vrHooks(m)
			require.NoError(t, err)
			p := b1state.Profile{RecordsCustody: h.RecordsCustody, HRecords: h.HRecords, HookRecordGas: h.HookRecordGas, ElectionContract: h.ElectionContract, ElectGas: elect}
			require.NoError(t, b1state.CheckVRHookGas(p, m.RegistryCodeHash, m.ModuleCodeHash, m))
			if c.independent != "" {
				fresh, err := readVRHookMeasurement(filepath.Join(root, c.independent))
				require.NoError(t, err)
				require.Equal(t, m, fresh)
				require.NoError(t, b1state.CheckVRHookGasFresh(p, m.RegistryCodeHash, m.ModuleCodeHash, m, fresh))
			}
		})
	}
}
