package reseal

import (
	"time"

	"github.com/moznion/go-reseal/internal/sealed"
)

// Test-only access to unexported pieces. Not part of the public API.

const (
	MaxPlaintextSize  = maxPlaintextSize
	MinCiphertextSize = sealed.MinCiphertextSize
)

// NewStaticWithClock builds an Engine that reads time from now.
func NewStaticWithClock(cfg StaticConfig, now func() time.Time) (*Engine, error) {
	return newStatic(cfg, now)
}

// StoredExpiresAt returns the deadline the Engine keeps for a ledger row.
func StoredExpiresAt(e *Engine, keyName string, version uint32) time.Time {
	return e.sets[keyName].versions[version].ExpiresAt
}

func BuildAAD(scope Scope, header []byte) []byte {
	return sealed.BuildAAD(scope.ID, scope.KeyName, header)
}

func EncodeHeader(generation uint32) []byte {
	h := sealed.EncodeHeader(generation)
	return h[:]
}

func ParseHeader(ciphertext []byte) (uint32, error) { return parseHeader(ciphertext) }
