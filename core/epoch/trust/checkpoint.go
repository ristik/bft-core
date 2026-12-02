package trust

// Checkpoint is what a new or long-offline client starts from. It is trust
// initialisation, not a complete history.
type Checkpoint struct {
	NetworkID        uint64
	RootCommitment   []byte
	ConfigCommitment []byte
	EVMHeadNumber    uint64
	EVMHeadHash      []byte
	EVMHeadStateRoot []byte
	RootRound        uint64 // certified root round this checkpoint attests
}

// Complete reports whether every field a client needs is present.
func (c Checkpoint) Complete() bool {
	return c.NetworkID != 0 && len(c.RootCommitment) > 0 && len(c.ConfigCommitment) > 0 &&
		len(c.EVMHeadHash) == 32 && len(c.EVMHeadStateRoot) == 32
}
