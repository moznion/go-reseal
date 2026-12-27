package reseal

import "time"

// Test-only access to unexported pieces. Not part of the public API.

const (
	MaxPlaintextSize  = maxPlaintextSize
	MinCiphertextSize = minCiphertextSize
)

// NewStaticWithClock builds an Engine that reads time from now.
func NewStaticWithClock(cfg StaticConfig, now func() time.Time) (*Engine, error) {
	return newStatic(cfg, now)
}

// StoredExpiresAt returns the deadline the Engine keeps for a ledger row.
func StoredExpiresAt(e *Engine, keyName string, version uint32) time.Time {
	return e.sets[keyName].versions[version].ExpiresAt
}

func BuildAAD(scope Scope, header []byte) []byte { return buildAAD(scope, header) }

func EncodeHeader(generation uint32) []byte {
	h := encodeHeader(generation)
	return h[:]
}

func ParseHeader(ciphertext []byte) (uint32, error) { return parseHeader(ciphertext) }
