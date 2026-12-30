package reseal_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/moznion/go-reseal"
)

// rowState enumerates every shape one ledger row can take.
type rowState int

const (
	absent rowState = iota
	noPermission
	readOnly
	writable
	writableExpired
	writableNoMax
	writeWithoutRead  // invalid
	writeWithoutLimit // invalid
	writeAboveMax     // invalid
	rowStates
)

func (s rowState) row(keyID string, version uint32) (reseal.KeyMetadata, bool) {
	m := reseal.KeyMetadata{KeyName: "pii", KeyID: keyID, Version: version}
	switch s {
	case absent:
		return m, false
	case noPermission:
	case readOnly:
		m.CanDecrypt = true
	case writable:
		m.CanEncrypt, m.CanDecrypt, m.ExpiresAt, m.MaxEncryptions = true, true, expiry, 1<<32
	case writableExpired:
		m.CanEncrypt, m.CanDecrypt, m.ExpiresAt, m.MaxEncryptions = true, true, t0, 1
	case writeWithoutRead:
		m.CanEncrypt, m.ExpiresAt, m.MaxEncryptions = true, expiry, 1
	case writeWithoutLimit:
		m.CanEncrypt, m.CanDecrypt, m.MaxEncryptions = true, true, 1
	case writableNoMax:
		m.CanEncrypt, m.CanDecrypt, m.ExpiresAt = true, true, expiry
	case writeAboveMax:
		m.CanEncrypt, m.CanDecrypt, m.ExpiresAt, m.MaxEncryptions = true, true, expiry, 1<<32+1
	}
	return m, true
}

func (s rowState) writer() bool  { return s >= writable }
func (s rowState) invalid() bool { return s >= writeWithoutRead }
func (s rowState) readable() bool {
	return s == readOnly || s == writable || s == writableExpired || s == writableNoMax
}

// TestAgainstReferenceModel enumerates every ledger of two generations, with
// and without Consume, and compares all four operations on values of
// generations 1, 2 and 3 with a specification written independently below.
func TestAgainstReferenceModel(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	source := budgetOf(map[string]int{"k1": 1, "k2": 1})
	plain := []byte("model")
	inputs := map[uint32][]byte{}
	for g, id := range map[uint32]string{1: "k1", 2: "k2"} {
		ct, err := mustEngine(t, clock, keys, source, rw("pii", id, g)).Encrypt(ctx, emailScope, plain)
		noErr(t, err)
		inputs[g] = ct
	}
	inputs[3] = bytes.Clone(inputs[2])
	inputs[3][4] = 3

	checked := 0
	for s1 := rowState(0); s1 < rowStates; s1++ {
		for s2 := rowState(0); s2 < rowStates; s2++ {
			for _, withConsume := range []bool{false, true} {
				name := fmt.Sprintf("v1=%d v2=%d consume=%v", s1, s2, withConsume)
				states := map[uint32]rowState{1: s1, 2: s2, 3: absent}
				var rows []reseal.KeyMetadata
				if m, ok := s1.row("k1", 1); ok {
					rows = append(rows, m)
				}
				if m, ok := s2.row("k2", 2); ok {
					rows = append(rows, m)
				}
				budget := budgetOf(map[string]int{"k1": 100, "k2": 100})
				cfg := reseal.StaticConfig{Unbound: reseal.AllowUnbound, Metadata: rows, Keys: keys}
				if withConsume {
					cfg.Consume = budget.Consume
				}
				e, err := reseal.NewStaticWithClock(cfg, clock.Now)

				writers, limited := 0, false
				for _, s := range []rowState{s1, s2} {
					if s.writer() {
						writers++
						limited = limited || s != writableNoMax
					}
				}
				valid := len(rows) > 0 && !s1.invalid() && !s2.invalid() &&
					writers <= 1 && (withConsume || !limited)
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
				seals := 0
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

				out, err := e.Encrypt(ctx, emailScope, plain)
				expect("Encrypt", out, err, sealErr)
				if sealErr == nil {
					seals++
					if generationOf(out) != current {
						t.Fatalf("%s: sealed with generation %d, want %d", name, generationOf(out), current)
					}
				}
				for g, ct := range inputs {
					var readErr error
					if !states[g].readable() {
						readErr = reseal.ErrKeyUnavailable
					}
					pt, err := e.Decrypt(ctx, emailScope, ct)
					expect("Decrypt", pt, err, readErr)
					if readErr == nil && !bytes.Equal(pt, plain) {
						t.Fatalf("%s: wrong plaintext", name)
					}

					need, err := e.NeedsRotation(ctx, emailScope, ct)
					switch {
					case readErr != nil || current == 0:
						expect("NeedsRotation", nil, err, reseal.ErrKeyUnavailable)
					default:
						noErr(t, err)
						if need != (g != current) {
							t.Fatalf("%s: NeedsRotation(%d) = %v", name, g, need)
						}
					}

					out, err := e.Reencrypt(ctx, emailScope, ct)
					switch {
					case readErr != nil:
						expect("Reencrypt", out, err, readErr)
					case sealErr != nil:
						expect("Reencrypt", out, err, sealErr)
					default:
						noErr(t, err)
						seals++
						if generationOf(out) != current {
							t.Fatalf("%s: re-sealed with generation %d", name, generationOf(out))
						}
					}
				}
				if !limited {
					seals = 0 // a generation without a limit takes no slot
				}
				if got := budget.Calls(); got != seals {
					t.Fatalf("%s: Consume calls %d, want %d", name, got, seals)
				}
				checked++
			}
		}
	}
	if checked == 0 {
		t.Fatal("no valid ledger was checked")
	}
}
