package cmd

import (
	"encoding/hex"
	"errors"

	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

func checkRetainedRootSigningCmd(base *baseFlags) *cobra.Command {
	var path, expected string
	cmd := &cobra.Command{
		Use:   "check-retained-signing",
		Short: "Check the original root and signing stores without opening a writer",
		RunE: func(cmd *cobra.Command, _ []string) (runErr error) {
			id, err := hex.DecodeString(expected)
			if err != nil || len(id) != 32 {
				return errors.New("retained signing-store identity must be 32 bytes of hex")
			}
			rootPath := base.PathWithDefault(path, rootDBFileName)
			db, err := storage.OpenRetainedSigningReadOnly(rootPath, id)
			if err != nil {
				return err
			}
			defer func() { runErr = errors.Join(runErr, db.Close()) }()
			if err := db.CheckReplayFormat(); err != nil {
				return err
			}
			if err := checkRetainedFaultBinding(db); err != nil {
				return err
			}
			faults, err := openSigningFaultLog(storage.SigningFaultsPath(rootPath), db)
			if err != nil {
				return err
			}
			fault, err := faults.Active()
			if err != nil {
				return err
			}
			if fault != nil {
				return errors.New("retained root signing history has an uncleared fault")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&path, "root-db", "", "existing root store")
	cmd.Flags().StringVar(&expected, "signing-store-id", "", "original signing-store identity in hex")
	return cmd
}

func checkRetainedFaultBinding(db storage.BoltDB) error {
	binding, err := db.SigningFaultBinding()
	if err != nil {
		return err
	}
	if len(binding) == 0 {
		return errors.Join(ErrSigningFaultRecord, errors.New("retained checkpoint signer has no bound fault record"))
	}
	return nil
}
