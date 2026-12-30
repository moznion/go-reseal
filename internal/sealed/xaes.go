package sealed

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

const (
	// xaesNonceSize is the length of the nonce of scheme 0x02: 192 random
	// bits per value.
	xaesNonceSize = 24
	// xaesKeyNonceSize is the part of the nonce the key of a value is
	// derived from; the rest is the nonce of AES-256-GCM under that key.
	xaesKeyNonceSize = 12
	xaesOverhead     = xaesNonceSize + gcmTagSize
)

// xaes is XAES-256-GCM (C2SP) with a random nonce that it prepends to the
// ciphertext, in the shape of cipher.NewGCMWithRandomNonce: the nonce
// argument of Seal and Open is empty.
//
// Each value has a key of its own, derived from the key and the first 12
// bytes of the nonce with AES-CMAC in counter mode (NIST SP 800-108r1);
// the last 12 bytes are the nonce of AES-256-GCM under the derived key.
type xaes struct {
	block cipher.Block // AES-256 under the key
	// k1 is the subkey of CMAC for a message of whole blocks.
	k1 [aes.BlockSize]byte
}

var _ cipher.AEAD = (*xaes)(nil)

func newXAES(key *[KeySize]byte) (*xaes, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	x := &xaes{block: block}
	// K1 = L * x in GF(2^128), with L = AES(0^128).
	var l [aes.BlockSize]byte
	block.Encrypt(l[:], l[:])
	msb := l[0] >> 7
	for i := range l {
		x.k1[i] = l[i] << 1
		if i+1 < len(l) {
			x.k1[i] |= l[i+1] >> 7
		}
	}
	// Without a branch on a bit of the subkey.
	x.k1[len(x.k1)-1] ^= (0 - msb) & 0x87
	clear(l[:])
	return x, nil
}

func (x *xaes) NonceSize() int { return 0 }
func (x *xaes) Overhead() int  { return xaesOverhead }

// derive returns AES-256-GCM under the key of the values whose nonce begins
// with keyNonce.
func (x *xaes) derive(keyNonce []byte) (cipher.AEAD, error) {
	var key [KeySize]byte
	defer clear(key[:])
	for counter := byte(1); counter <= 2; counter++ {
		// CMAC of the one block 0x00 || counter || "X" || 0x00 || keyNonce.
		m := [aes.BlockSize]byte{0, counter, 'X', 0}
		copy(m[4:], keyNonce)
		for i := range m {
			m[i] ^= x.k1[i]
		}
		half := key[(int(counter)-1)*aes.BlockSize:][:aes.BlockSize]
		x.block.Encrypt(half, m[:])
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal appends the nonce, the ciphertext and the tag to dst. nonce must be
// empty.
func (x *xaes) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != 0 {
		panic("sealed: the nonce of scheme 0x02 is generated")
	}
	var n [xaesNonceSize]byte
	// Read does not fail: without random bytes the process ends.
	if _, err := rand.Read(n[:]); err != nil {
		panic("sealed: no random bytes")
	}
	return x.sealWith(dst, &n, plaintext, additionalData)
}

func (x *xaes) sealWith(dst []byte, n *[xaesNonceSize]byte, plaintext, additionalData []byte) []byte {
	gcm, err := x.derive(n[:xaesKeyNonceSize])
	if err != nil {
		// Not reachable: the derived key has the length of an AES-256 key.
		panic("sealed: cannot initialize AES-GCM with a derived key")
	}
	dst = append(dst, n[:]...)
	return gcm.Seal(dst, n[xaesKeyNonceSize:], plaintext, additionalData)
}

var errXAESOpen = errors.New("sealed: message authentication failed")

// Open authenticates nonce, ciphertext and tag and appends the plaintext to
// dst. nonce must be empty.
func (x *xaes) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != 0 || len(ciphertext) < xaesOverhead {
		return nil, errXAESOpen
	}
	gcm, err := x.derive(ciphertext[:xaesKeyNonceSize])
	if err != nil {
		return nil, errXAESOpen
	}
	plaintext, err := gcm.Open(dst, ciphertext[xaesKeyNonceSize:xaesNonceSize], ciphertext[xaesNonceSize:], additionalData)
	if err != nil {
		return nil, errXAESOpen
	}
	return plaintext, nil
}
