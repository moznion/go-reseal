package reseal_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/moznion/go-reseal/internal/unboundtest"
)

// A build with GOEXPERIMENT=boringcrypto and one without it read each
// other's values. One build writes values to the file that
// RESEAL_TEST_VALUES_OUT names, and the other one reads them from the file
// that RESEAL_TEST_VALUES_IN names.
func TestValuesOfAnotherBuild(t *testing.T) {
	out, in := os.Getenv("RESEAL_TEST_VALUES_OUT"), os.Getenv("RESEAL_TEST_VALUES_IN")
	if out == "" && in == "" {
		t.Skip("neither RESEAL_TEST_VALUES_OUT nor RESEAL_TEST_VALUES_IN is set")
	}
	ctx := context.Background()
	e := mustEngine(t, newClock(), keysOf(map[string]byte{"k1": 1}), rw("pii", "k1", 1))
	plaintexts := [][]byte{{}, []byte("alice"), bytes.Repeat([]byte{0xFF}, 1000)}
	if out != "" {
		var values [][]byte
		for _, plaintext := range plaintexts {
			value, err := unboundtest.Encrypt(ctx, e, emailScope, plaintext)
			noErr(t, err)
			values = append(values, value)
		}
		raw, err := json.Marshal(values)
		noErr(t, err)
		noErr(t, os.WriteFile(out, raw, 0o600))
	}
	if in != "" {
		raw, err := os.ReadFile(in)
		noErr(t, err)
		var values [][]byte
		noErr(t, json.Unmarshal(raw, &values))
		if len(values) != len(plaintexts) {
			t.Fatalf("%d values, want %d", len(values), len(plaintexts))
		}
		for i, value := range values {
			plaintext, err := unboundtest.Decrypt(ctx, e, emailScope, value)
			noErr(t, err)
			if !bytes.Equal(plaintext, plaintexts[i]) {
				t.Fatalf("value %d: %x", i, plaintext)
			}
		}
	}
}
