package sealed

import (
	"bytes"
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
		x, err := newXAES(&key)
		if err != nil {
			t.Fatal(err)
		}
		var nonce [xaesNonceSize]byte
		copy(nonce[:], "ABCDEFGHIJKLMNOPQRSTUVWX")
		sealedValue := x.sealWith(nil, &nonce, []byte("XAES-256-GCM"), []byte(tc.aad))
		if !bytes.Equal(sealedValue[:xaesNonceSize], nonce[:]) {
			t.Fatalf("key %#x: the value does not begin with its nonce", tc.key)
		}
		if got := hex.EncodeToString(sealedValue[xaesNonceSize:]); got != tc.want {
			t.Errorf("key %#x: ciphertext %s, want %s", tc.key, got, tc.want)
		}
		plaintext, err := x.Open(nil, nil, sealedValue, []byte(tc.aad))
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
		x, err := newXAES(&key)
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
