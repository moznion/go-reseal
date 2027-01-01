package reseal_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
)

// rowState enumerates every shape one ledger row can take.
type rowState int

const (
	absent rowState = iota
	noPermission
	readOnly
	writable
	writableExpired
	unknownStatus        // invalid
	writeWithoutDeadline // invalid
	rowStates
)

func (s rowState) row(keyID string, version uint32) (reseal.KeyMetadata, bool) {
	m := reseal.KeyMetadata{KeyName: "pii", KeyID: keyID, Version: version}
	switch s {
	case absent:
		return m, false
	case noPermission:
	case readOnly:
		m.Status = reseal.KeyDecryptOnly
	case writable:
		m.Status, m.ExpiresAt = reseal.KeyCurrent, expiry
	case writableExpired:
		m.Status, m.ExpiresAt = reseal.KeyCurrent, t0
	case unknownStatus:
		m.Status, m.ExpiresAt = reseal.KeyCurrent+1, expiry
	case writeWithoutDeadline:
		m.Status = reseal.KeyCurrent
	}
	return m, true
}

func (s rowState) writer() bool  { return s >= writable }
func (s rowState) invalid() bool { return s >= unknownStatus }
func (s rowState) readable() bool {
	return s == readOnly || s == writable || s == writableExpired
}

// TestAgainstReferenceModel enumerates every ledger of two generations, and
// compares all four operations on values of
// generations 1, 2 and 3 with a specification written independently below.
func TestAgainstReferenceModel(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	plain := []byte("model")
	inputs := map[uint32][]byte{}
	for g, id := range map[uint32]string{1: "k1", 2: "k2"} {
		ct, err := unboundtest.Encrypt(ctx, mustEngine(t, clock, keys, rw("pii", id, g)), emailScope, plain)
		noErr(t, err)
		inputs[g] = ct
	}
	inputs[3] = bytes.Clone(inputs[2])
	inputs[3][4] = 3

	checked := 0
	for s1 := rowState(0); s1 < rowStates; s1++ {
		for s2 := rowState(0); s2 < rowStates; s2++ {
			name := fmt.Sprintf("v1=%d v2=%d", s1, s2)
			states := map[uint32]rowState{1: s1, 2: s2, 3: absent}
			var rows []reseal.KeyMetadata
			if m, ok := s1.row("k1", 1); ok {
				rows = append(rows, m)
			}
			if m, ok := s2.row("k2", 2); ok {
				rows = append(rows, m)
			}
			cfg := reseal.StaticConfig{Metadata: rows, Keys: keys}
			e, err := reseal.NewStaticWithClock(cfg, clock.Now)

			writers := 0
			for _, s := range []rowState{s1, s2} {
				if s.writer() {
					writers++
				}
			}
			valid := len(rows) > 0 && !s1.invalid() && !s2.invalid() &&
				writers <= 1
			if !valid {
				if err == nil || e != nil {
					t.Fatalf("%s: invalid ledger accepted", name)
				}
				wantErr(t, err, reseal.ErrInvalidConfig)
				continue
			}
			noErr(t, err)

			var current uint32
			for g, s := range states {
				if s.writer() {
					current = g
				}
			}
			var sealErr error
			switch {
			case current == 0:
				sealErr = reseal.ErrKeyUnavailable
			case states[current] == writableExpired:
				sealErr = reseal.ErrEncryptionExpired
			}
			resolves, before := 0, keys.TotalCalls()
			expect := func(op string, out []byte, err, want error) {
				t.Helper()
				if want == nil {
					if err != nil {
						t.Fatalf("%s: %s: %v", name, op, err)
					}
					return
				}
				if out != nil {
					t.Fatalf("%s: %s: partial result", name, op)
				}
				wantErr(t, err, want)
			}

			out, err := unboundtest.Encrypt(ctx, e, emailScope, plain)
			expect("Encrypt", out, err, sealErr)
			if sealErr == nil {
				resolves++
				if generationOf(out) != current {
					t.Fatalf("%s: sealed with generation %d, want %d", name, generationOf(out), current)
				}
			}
			for g, ct := range inputs {
				var readErr error
				if !states[g].readable() {
					readErr = reseal.ErrKeyUnavailable
				} else {
					resolves += 2 // Decrypt and the first half of Reencrypt
				}
				pt, err := unboundtest.Decrypt(ctx, e, emailScope, ct)
				expect("Decrypt", pt, err, readErr)
				if readErr == nil && !bytes.Equal(pt, plain) {
					t.Fatalf("%s: wrong plaintext", name)
				}

				need, err := unboundtest.NeedsRotation(ctx, e, emailScope, ct)
				switch {
				case readErr != nil || current == 0:
					expect("NeedsRotation", nil, err, reseal.ErrKeyUnavailable)
				default:
					noErr(t, err)
					if need != (g != current) {
						t.Fatalf("%s: NeedsRotation(%d) = %v", name, g, need)
					}
				}

				out, err := unboundtest.Reencrypt(ctx, e, emailScope, ct)
				switch {
				case readErr != nil:
					expect("Reencrypt", out, err, readErr)
				case sealErr != nil:
					expect("Reencrypt", out, err, sealErr)
				default:
					noErr(t, err)
					resolves++
					if generationOf(out) != current {
						t.Fatalf("%s: re-sealed with generation %d", name, generationOf(out))
					}
				}
			}
			if got := keys.TotalCalls() - before; got != resolves {
				t.Fatalf("%s: %d keys resolved, want %d", name, got, resolves)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no valid ledger was checked")
	}
}
