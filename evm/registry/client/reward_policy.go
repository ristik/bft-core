package vrclient

// The static Policy tuple is shared by GovernanceParams.snapshotAt, pending and queue.
const rewardPolicy = `{"name":"policy","type":"tuple","components":[
{"name":"penaltyBps","type":"uint16"},{"name":"lifetimeCapBps","type":"uint16"},{"name":"bountyBps","type":"uint16"},
{"name":"bountyCap","type":"uint128"},{"name":"evidenceWindow","type":"uint64"},{"name":"suffixEvidenceWindow","type":"uint64"},
{"name":"holdNormal","type":"uint64"},{"name":"holdSuffix","type":"uint64"},{"name":"holdRetirement","type":"uint64"},
{"name":"timeFloor","type":"uint64"},{"name":"minTopUp","type":"uint128"}]}`

var RewardPolicyABI = mustABI(`[
{"type":"function","name":"currentPolicyID","outputs":[{"type":"uint32"}]},
{"type":"function","name":"nextNonce","outputs":[{"type":"uint64"}]},
{"type":"function","name":"AUTHORITY","outputs":[{"type":"address"}]},
{"type":"function","name":"GOVERNANCE","outputs":[{"type":"address"}]},
{"type":"function","name":"available","outputs":[{"type":"uint256"}]},
{"type":"function","name":"snapshotAt","inputs":[{"type":"uint32"}],"outputs":[` + rewardPolicy + `,
{"name":"rate","type":"uint128"},{"name":"hash","type":"bytes32"},{"name":"progress","type":"uint64"},{"name":"time","type":"uint64"}]},
{"type":"function","name":"pending","outputs":[{"name":"state","type":"uint8"},{"name":"nonce","type":"uint64"},
{"name":"predecessor","type":"bytes32"},` + rewardPolicy + `,{"name":"rate","type":"uint128"},
{"name":"progress","type":"uint64"},{"name":"time","type":"uint64"}]},
{"type":"function","name":"queue","inputs":[` + rewardPolicy + `,{"type":"uint128"},{"type":"bytes32"},{"type":"uint64"}]},
{"type":"function","name":"cancel","inputs":[{"type":"uint64"}]},
{"type":"function","name":"execute","inputs":[{"type":"uint64"}]}
]`)
