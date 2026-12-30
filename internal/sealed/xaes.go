package sealed

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

const (
	// nonceSize is the length of the nonce: 192 random bits per value.
	nonceSize = 24
	// keyNonceSize is the part of the nonce the key of a value is derived
	// from; the rest is the nonce of AES-256-GCM under that key.
	keyNonceSize = 12
	tagSize      = 16
	overhead     = nonceSize + tagSize
)

// AEAD is XAES-256-GCM (C2SP) under one key, with a random nonce that is
// prepended to the ciphertext.
//
// Each value has a key of its own, derived from the key and the first 12
// bytes of the nonce with AES-CMAC in counter mode (NIST SP 800-108r1);
// the last 12 bytes are the nonce of AES-256-GCM under the derived key.
type AEAD struct {
	block cipher.Block // AES-256 under the key
	// k1 is the subkey of CMAC for a message of whole blocks.
	k1 [aes.BlockSize]byte
}

// NewAEAD builds the AEAD of key. It keeps no reference to key; the caller
// clears it. A non-nil error is an *Error.
func NewAEAD(key *[KeySize]byte) (*AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, errorf(KeyUnavailable, "cannot initialize AES")
	}
	x := &AEAD{block: block}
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

// derive returns AES-256-GCM under the key of the values whose nonce begins
// with keyNonce. A non-nil error is an *Error of the class KeyUnavailable:
// with GODEBUG=fips140=only the standard library refuses AES-GCM with a
// nonce it did not generate.
func (x *AEAD) derive(keyNonce []byte) (cipher.AEAD, error) {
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
		return nil, errorf(KeyUnavailable, "cannot initialize AES")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errorf(KeyUnavailable, "cannot initialize AES-GCM")
	}
	return gcm, nil
}

// seal appends the nonce, the ciphertext and the tag to dst.
func (x *AEAD) seal(dst, plaintext, additionalData []byte) ([]byte, error) {
	var n [nonceSize]byte
	// Read does not fail: without random bytes the process ends.
	if _, err := rand.Read(n[:]); err != nil {
		panic("sealed: no random bytes")
	}
	return x.sealWith(dst, &n, plaintext, additionalData)
}

func (x *AEAD) sealWith(dst []byte, n *[nonceSize]byte, plaintext, additionalData []byte) ([]byte, error) {
	gcm, err := x.derive(n[:keyNonceSize])
	if err != nil {
		return nil, err
	}
	dst = append(dst, n[:]...)
	return gcm.Seal(dst, n[keyNonceSize:], plaintext, additionalData), nil
}

// errNotAuthentic reports inside the package that a value does not
// authenticate.
var errNotAuthentic = errors.New("sealed: message authentication failed")

// open authenticates nonce, ciphertext and tag and returns the plaintext. A
// non-nil error is errNotAuthentic or an *Error.
func (x *AEAD) open(ciphertext, additionalData []byte) ([]byte, error) {
	if len(ciphertext) < overhead {
		return nil, errNotAuthentic
	}
	gcm, err := x.derive(ciphertext[:keyNonceSize])
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, ciphertext[keyNonceSize:nonceSize], ciphertext[nonceSize:], additionalData)
	if err != nil {
		return nil, errNotAuthentic
	}
	return plaintext, nil
}
