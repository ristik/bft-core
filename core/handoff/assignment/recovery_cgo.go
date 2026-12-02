//go:build !nacl && !js && cgo && !gofuzz

package assignment

// recoveryIDLimit preserves the previous H3 verifier’s accepted recoverable signature encodings.
const recoveryIDLimit = 4
