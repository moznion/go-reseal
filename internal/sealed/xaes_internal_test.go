package sealed

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha3"
	"encoding/hex"
	"testing"
)

// sealWithNonce seals with a given nonce, which AEAD.seal does not accept. It
// uses the key derivation of AEAD and the AES-GCM that takes a nonce.
func sealWithNonce(x *AEAD, nonce *[nonceSize]byte, plaintext, additionalData []byte) ([]byte, error) {
	var key [KeySize]byte
	x.valueKey(&key, nonce[:keyNonceSize])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(bytes.Clone(nonce[:]), nonce[keyNonceSize:], plaintext, additionalData), nil
}

// Test vectors with a fixed nonce: the two of the XAES-256-GCM specification
// (C2SP), which filippo.io/xaes256gcm and tink-go test as well, and the one
// with an empty plaintext that tink-go v2.9.0 took from Tink C++
// (test_vector_3 in aead/xaesgcm/aead_test.go). The other vectors of tink-go
// use a salt of 8 bytes, which the specification does not have.
//
// tink-go: Copyright 2024 Google LLC, Apache License 2.0.
// C2SP XAES-256-GCM (https://c2sp.org/XAES-256-GCM): CC BY 4.0.
func TestXAESMatchesTheFixedVectors(t *testing.T) {
	const specNonce = "4142434445464748494a4b4c4d4e4f505152535455565758" // "ABCDEFGHIJKLMNOPQRSTUVWX"
	for name, tc := range map[string]struct {
		key                         byte // every byte of the key
		nonce, plaintext, aad, want string
	}{
		"C2SP, no additional data": {
			0x01, specNonce, "XAES-256-GCM", "",
			"ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
		},
		"C2SP, additional data": {
			0x03, specNonce, "XAES-256-GCM", "c2sp.org/XAES-256-GCM",
			"986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
		},
		"Tink C++, empty plaintext": {
			0x02, "1836e1ba8e24f42f39fa06030310caa4bc08a2788b790e6c", "", "c2sp.org/XAES-256-GCM",
			"376f92ec763e3b423b00fc05800376f8",
		},
	} {
		x, err := NewAEAD((*[KeySize]byte)(bytes.Repeat([]byte{tc.key}, KeySize)))
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := hex.DecodeString(tc.nonce)
		if err != nil || len(decoded) != nonceSize {
			t.Fatalf("%s: a nonce of %d bytes, %v", name, len(decoded), err)
		}
		nonce := [nonceSize]byte(decoded)
		sealedValue, err := sealWithNonce(x, &nonce, []byte(tc.plaintext), []byte(tc.aad))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(sealedValue); got != tc.nonce+tc.want {
			t.Errorf("%s: value %s, want %s", name, got, tc.nonce+tc.want)
		}
		// The value to open is built from the vector, not from the result.
		known, err := hex.DecodeString(tc.nonce + tc.want)
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := x.open(known, []byte(tc.aad))
		if err != nil || string(plaintext) != tc.plaintext {
			t.Errorf("%s: opened %q, %v", name, plaintext, err)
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
			sealedValue, err := sealWithNonce(x, &nonce, plaintext, aad)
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
