package sealed

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"testing"
)

// The test vectors of the XAES-256-GCM specification (C2SP), which fix the
// nonce.
func TestXAESMatchesTheSpecification(t *testing.T) {
	for _, tc := range []struct {
		key       byte
		aad, want string
	}{
		{0x01, "", "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271"},
		{0x03, "c2sp.org/XAES-256-GCM", "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d"},
	} {
		var key [KeySize]byte
		for i := range key {
			key[i] = tc.key
		}
		x, err := NewAEAD(&key)
		if err != nil {
			t.Fatal(err)
		}
		var nonce [nonceSize]byte
		copy(nonce[:], "ABCDEFGHIJKLMNOPQRSTUVWX")
		sealedValue, err := x.sealWith(nil, &nonce, []byte("XAES-256-GCM"), []byte(tc.aad))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sealedValue[:nonceSize], nonce[:]) {
			t.Fatalf("key %#x: the value does not begin with its nonce", tc.key)
		}
		if got := hex.EncodeToString(sealedValue[nonceSize:]); got != tc.want {
			t.Errorf("key %#x: ciphertext %s, want %s", tc.key, got, tc.want)
		}
		plaintext, err := x.open(sealedValue, []byte(tc.aad))
		if err != nil || string(plaintext) != "XAES-256-GCM" {
			t.Errorf("key %#x: opened %q, %v", tc.key, plaintext, err)
		}
	}
}

// The subkey of CMAC is the doubling of AES(0) in GF(2^128): with the top
// bit of AES(0) set, the reduction is added.
func TestXAESSubkeyReduction(t *testing.T) {
	seen := map[byte]bool{}
	for b := 0; b < 64 && len(seen) < 2; b++ {
		var key [KeySize]byte
		key[0] = byte(b)
		x, err := NewAEAD(&key)
		if err != nil {
			t.Fatal(err)
		}
		var l [16]byte
		x.block.Encrypt(l[:], l[:])
		msb := l[0] >> 7
		seen[msb] = true
		// The doubling, bit by bit.
		var want [16]byte
		carry := byte(0)
		for i := 15; i >= 0; i-- {
			want[i] = l[i]<<1 | carry
			carry = l[i] >> 7
		}
		if msb == 1 {
			want[15] ^= 0x87
		}
		if x.k1 != want {
			t.Fatalf("key %d: subkey %x, want %x", b, x.k1, want)
		}
	}
	if len(seen) != 2 {
		t.Fatal("no key with each value of the top bit was found")
	}
}

// The accumulated test of the XAES-256-GCM specification (C2SP): keys,
// nonces, plaintexts and additional data of up to 255 bytes are read from
// SHAKE-128 of the empty string, and the digest of all ciphertexts is
// compared with the one the specification gives. It covers every length of
// plaintext and additional data, which the two fixed vectors do not.
func TestXAESMatchesTheAccumulatedVectors(t *testing.T) {
	for _, tc := range []struct {
		iterations int
		want       string
	}{
		{10_000, "e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939"},
		{1_000_000, "2163ae1445985a30b60585ee67daa55674df06901b890593e824b8a7c885ab15"},
	} {
		if tc.iterations > 10_000 && testing.Short() {
			continue
		}
		source, digest := sha3.NewSHAKE128(), sha3.NewSHAKE128()
		read := func(n int) []byte {
			b := make([]byte, n)
			if _, err := source.Read(b); err != nil {
				t.Fatal(err)
			}
			return b
		}
		for i := range tc.iterations {
			var key [KeySize]byte
			copy(key[:], read(KeySize))
			var nonce [nonceSize]byte
			copy(nonce[:], read(nonceSize))
			plaintext := read(int(read(1)[0]))
			aad := read(int(read(1)[0]))
			x, err := NewAEAD(&key)
			if err != nil {
				t.Fatal(err)
			}
			sealedValue, err := x.sealWith(nil, &nonce, plaintext, aad)
			if err != nil {
				t.Fatal(err)
			}
			if opened, err := x.open(sealedValue, aad); err != nil || !bytes.Equal(opened, plaintext) {
				t.Fatalf("iteration %d: the value does not open: %v", i, err)
			}
			// The specification's ciphertext does not contain the nonce.
			if _, err := digest.Write(sealedValue[nonceSize:]); err != nil {
				t.Fatal(err)
			}
		}
		sum := make([]byte, 32)
		if _, err := digest.Read(sum); err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(sum); got != tc.want {
			t.Errorf("%d iterations: digest %s, want %s", tc.iterations, got, tc.want)
		}
	}
}
