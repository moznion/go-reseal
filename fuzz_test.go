package reseal_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"testing"
	"unicode/utf8"

	"github.com/moznion/go-reseal"
)

// referenceSchemes are the schemes of the generations of FuzzDecoder.
var referenceSchemes = map[uint32]byte{1: 1, 2: 2}

// referenceOpen decodes format v1 for emailScope without using the package.
// Generation 1 is of scheme 0x01 and generation 2 of scheme 0x02.
func referenceOpen(data []byte, keys map[uint32][32]byte) ([]byte, bool) {
	if len(data) < 6 || data[0] != 1 {
		return nil, false
	}
	generation := binary.BigEndian.Uint32(data[2:6])
	key, ok := keys[generation]
	if !ok || data[1] != referenceSchemes[generation] {
		return nil, false
	}
	aad := []byte("reseal/v1\x00\x10account.email.v1\x00\x03pii")
	aad = append(aad, data[:6]...)
	if data[1] == 2 {
		return referenceOpenXAES(data, key, aad)
	}
	if len(data) < 34 || len(data) > 1<<20+34 {
		return nil, false
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	pt, err := gcm.Open(nil, data[6:18], data[18:], aad)
	return pt, err == nil
}

// referenceOpenXAES decodes a value of scheme 0x02 with the block cipher and
// plain AES-GCM: the key of the value is CMAC of two one-block messages.
func referenceOpenXAES(data []byte, key [32]byte, aad []byte) ([]byte, bool) {
	if len(data) < 46 || len(data) > 1<<20+46 {
		return nil, false
	}
	outer, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, false
	}
	// The subkey of CMAC: AES(0) doubled in GF(2^128).
	var l, k1 [16]byte
	outer.Encrypt(l[:], l[:])
	carry := byte(0)
	for i := 15; i >= 0; i-- {
		k1[i] = l[i]<<1 | carry
		carry = l[i] >> 7
	}
	if carry == 1 {
		k1[15] ^= 0x87
	}
	var derived [32]byte
	for half := 0; half < 2; half++ {
		m := append([]byte{0, byte(half + 1), 'X', 0}, data[6:18]...)
		for i := range m {
			m[i] ^= k1[i]
		}
		outer.Encrypt(derived[16*half:16*half+16], m)
	}
	block, err := aes.NewCipher(derived[:])
	if err != nil {
		return nil, false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	pt, err := gcm.Open(nil, data[18:30], data[30:], aad)
	return pt, err == nil
}

// FuzzDecoder feeds arbitrary bytes to every operation that takes a
// ciphertext. No input may panic, return a partial plaintext, change the
// input or consume budget without a successful seal.
func FuzzDecoder(f *testing.F) {
	ctx := context.Background()
	clock := newClock()
	keys := keysOf(map[string]byte{"k1": 0, "k2": 2})
	budget := budgetOf(map[string]int{"k1": 1 << 40, "k2": 1 << 40})
	// Generation 1 has the key of the specification's test vector, 32 zero
	// bytes. Nothing new is sealed under that key, so the vector is the
	// seed of generation 1.
	// Generation 2 is of scheme 0x02, with a limit, so that every seal
	// still takes one slot.
	current := rw("pii", "k2", 2)
	current.Scheme = reseal.SchemeXAES256GCM
	e := mustEngine(f, clock, keys, budget, ro("pii", "k1", 1), current)

	seeds := [][]byte{unhex(f, specCiphertextHex)}
	for _, pt := range [][]byte{nil, []byte("a"), bytes.Repeat([]byte{0xFF}, 100)} {
		ct, err := e.Encrypt(ctx, emailScope, pt)
		noErr(f, err)
		seeds = append(seeds, ct)
	}
	for _, ct := range seeds {
		f.Add(ct)
		f.Add(ct[:len(ct)-1])
		f.Add(append(bytes.Clone(ct), 0))
	}
	f.Add([]byte{})
	f.Add([]byte{1, 1, 0, 0, 0, 0})
	f.Add([]byte{1, 1, 0, 0, 0, 3})
	f.Add(bytes.Repeat([]byte{1}, 34))
	f.Add(append([]byte{1, 2, 0, 0, 0, 1}, make([]byte, 28)...))
	f.Add(append([]byte{1, 2, 0, 0, 0, 1}, make([]byte, 40)...))
	f.Add(append([]byte{1, 1, 0, 0, 0, 2}, make([]byte, 40)...))
	f.Add(append([]byte{1, 3, 0, 0, 0, 2}, make([]byte, 40)...))

	readClasses := []error{reseal.ErrInvalidLength, reseal.ErrInvalidFormat, reseal.ErrKeyUnavailable, reseal.ErrAuthenticationFailed}
	oneOf := func(t *testing.T, err error, classes []error) error {
		class := classOf(t, err)
		for _, c := range classes {
			if c == class {
				return class
			}
		}
		t.Fatalf("unexpected error class: %v", err)
		return nil
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		in := bytes.Clone(data)
		calls := budget.Calls()

		pt, err := e.Decrypt(ctx, emailScope, data)
		var class error
		if err != nil {
			if pt != nil {
				t.Fatal("plaintext returned with an error")
			}
			class = oneOf(t, err, readClasses)
		} else {
			if pt == nil {
				t.Fatal("nil plaintext without an error")
			}
		}
		// Differential check against a decoder written independently with
		// the plain AES-GCM API.
		want, ok := referenceOpen(data, map[uint32][32]byte{1: fill(0), 2: fill(2)})
		if ok != (err == nil) || !bytes.Equal(pt, want) {
			t.Fatalf("Decrypt = %x, %v; reference = %x, %v", pt, err, want, ok)
		}

		generation, perr := reseal.ParseHeader(data)
		need, nerr := e.NeedsRotation(ctx, emailScope, data)
		switch {
		case perr != nil:
			if nerr == nil || classOf(t, nerr) != classOf(t, perr) || need {
				t.Fatalf("NeedsRotation: %v, parse: %v", nerr, perr)
			}
		case (generation == 1 || generation == 2) && data[1] != referenceSchemes[generation]:
			// A known scheme, but not the one of the generation.
			if nerr == nil || classOf(t, nerr) != reseal.ErrInvalidFormat || need {
				t.Fatalf("NeedsRotation = %v, %v for the scheme of another generation", need, nerr)
			}
		case generation == 1 || generation == 2:
			if nerr != nil || need != (generation == 1) {
				t.Fatalf("NeedsRotation = %v, %v for generation %d", need, nerr, generation)
			}
		default:
			if nerr == nil || classOf(t, nerr) != reseal.ErrKeyUnavailable || need {
				t.Fatalf("NeedsRotation = %v, %v for unknown generation", need, nerr)
			}
		}
		if budget.Calls() != calls {
			t.Fatal("reading consumed budget")
		}

		out, rerr := e.Reencrypt(ctx, emailScope, data)
		if err != nil {
			if rerr == nil || out != nil || classOf(t, rerr) != class {
				t.Fatalf("Reencrypt: %v, Decrypt: %v", rerr, err)
			}
			if budget.Calls() != calls {
				t.Fatal("rejected input consumed budget")
			}
		} else {
			noErr(t, rerr)
			if budget.Calls() != calls+1 || generationOf(out) != 2 {
				t.Fatal("Reencrypt must seal once with the current generation")
			}
			back, err := e.Decrypt(ctx, emailScope, out)
			noErr(t, err)
			if !bytes.Equal(back, pt) {
				t.Fatal("Reencrypt changed the plaintext")
			}
		}
		if !bytes.Equal(in, data) {
			t.Fatal("input was modified")
		}
	})
}

// FuzzRoundTrip seals arbitrary plaintexts under arbitrary scope IDs.
func FuzzRoundTrip(f *testing.F) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"k1": 1})
	budget := budgetOf(map[string]int{"k1": 1 << 40})
	e := mustEngine(f, newClock(), keys, budget, rw("pii", "k1", 1))
	f.Add("account.email.v1", []byte("alice"))
	f.Add("", []byte{})
	f.Add("\xff", []byte{0})
	f.Add("顧客", []byte{0, 255})

	f.Fuzz(func(t *testing.T, id string, plaintext []byte) {
		scope := reseal.Scope{ID: id, KeyName: "pii"}
		in := bytes.Clone(plaintext)
		ct, err := e.Encrypt(ctx, scope, plaintext)
		if id == "" || len(id) > 65535 || !utf8.ValidString(id) {
			wantErr(t, err, reseal.ErrInvalidScope)
			if ct != nil {
				t.Fatal("partial result")
			}
			return
		}
		if len(plaintext) > reseal.MaxPlaintextSize {
			wantErr(t, err, reseal.ErrInvalidLength)
			return
		}
		noErr(t, err)
		if len(ct) != len(plaintext)+reseal.MinCiphertextSize || !bytes.Equal(in, plaintext) {
			t.Fatal("wrong length or modified input")
		}
		got, err := e.Decrypt(ctx, scope, ct)
		noErr(t, err)
		if !bytes.Equal(got, plaintext) {
			t.Fatal("round trip mismatch")
		}
		if len(id) < 65535 {
			_, err = e.Decrypt(ctx, reseal.Scope{ID: id + "x", KeyName: "pii"}, ct)
			wantErr(t, err, reseal.ErrAuthenticationFailed)
		}
	})
}
