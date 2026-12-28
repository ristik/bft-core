package types

// DefaultRoundTimeoutMillis is the initial local deadline for a root round.
// The proposal reader reserves part of it for execution and voting.
const DefaultRoundTimeoutMillis = 3000

// MaxClockSkewSeconds is how far ahead of a root's own clock a proposal's block time may be for the root to vote for it. It is a voting
// rule only: certified history is never judged by a local clock. It is the one definition of the number: consensus.MaxClockSkew and the
// registry constants table derive from it, and deploy/testnet/start_generation.py is tested against it.
const MaxClockSkewSeconds = 5
