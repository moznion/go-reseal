package sealed

import (
	"encoding/hex"
	"testing"
)

// The fingerprint is HMAC-SHA-256 keyed with the real key over the label.
// The expected value was computed with OpenSSL.
func TestFingerprint(t *testing.T) {
	var key [KeySize]byte
	for i := range key {
		key[i] = byte(i)
	}
	const want = "042c6820f50bcbf45369a2d346c3102d3210d8f2b4a4af65ba25d5ce5bf9f39d"
	if got := FingerprintOf(&key); hex.EncodeToString(got[:]) != want {
		t.Fatalf("got %x, want %s", got, want)
	}
}
