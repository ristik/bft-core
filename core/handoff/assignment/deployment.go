package assignment

// Deployment names the custody deployment an exposure belongs to: the custody's network word (the one pinned in its manifest, not
// re-hashed), the chain id (an unsigned 256-bit big-endian word) and the custody address.
type Deployment struct {
	NetworkWord [32]byte
	ChainID     [32]byte
	Custody     [20]byte
}

// PrimaryFacts are the words the certified Election and custody state at P establish about one result: the fixed proof slots of
// Election.publication(resultID) and the two custody facts that keep the result current.
type PrimaryFacts struct {
	ResultID                [32]byte
	Published               bool
	PopCount                uint32
	Attempt                 uint64
	PrimaryHash             [32]byte
	KCommit                 [32]byte
	Incumbent               [32]byte
	IncumbentExposureDigest [32]byte
	IncumbentKeyDigest      [32]byte
	PolicyDigest            [32]byte
	ContractsDigest         [32]byte
	SnapshotDigest          [32]byte
	AssignmentID            [32]byte
	PopSetDigest            [32]byte
	// CoverageLost: the election recorded (event-driven from Evidence, or on demand through reconcileCandidate) that a member fell
	// short of its committed weight. Once set it is never cleared.
	CoverageLost bool
	// Open: the custody session of the result is open and its assignment is still only reserved.
	Open bool
	// IncumbentIsLastAcked: custody's last acknowledged assignment is the incumbent the result replaces, so no other session was
	// installed over it and K is still the committee in force.
	IncumbentIsLastAcked bool
}

// ElectionDeployment adds the Election module to the custody deployment.
type ElectionDeployment struct {
	Deployment
	Election [20]byte
}
