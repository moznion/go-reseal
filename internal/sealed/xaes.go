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
	// gcm builds the AES-GCM of a derived key. It is newGCM, except in the
	// tests of its failure.
	gcm func(cipher.Block) (cipher.AEAD, error)
}

// newUncheckedAEAD is NewAEAD for every key, also that of 32 zero bytes. Only
// NewAEAD and the tests of this package call it: two of the test vectors of
// FORMAT.md have that key.
func newUncheckedAEAD(key *[KeySize]byte) (*AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, errorf(KeyUnavailable, "cannot initialize AES")
	}
	x := &AEAD{block: block, gcm: newGCM}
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

// valueKey writes the key of the values whose nonce begins with keyNonce to
// key. The caller clears it.
func (x *AEAD) valueKey(key *[KeySize]byte, keyNonce []byte) {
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
}

// derive returns AES-256-GCM under the key of the values whose nonce begins
// with keyNonce, as newGCM builds it. A non-nil error is an *Error of the
// class KeyUnavailable.
func (x *AEAD) derive(keyNonce []byte) (cipher.AEAD, error) {
	var key [KeySize]byte
	defer clear(key[:])
	x.valueKey(&key, keyNonce)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, errorf(KeyUnavailable, "cannot initialize AES")
	}
	gcm, err := x.gcm(block)
	if err != nil {
		return nil, errorf(KeyUnavailable, "cannot initialize AES-GCM")
	}
	return gcm, nil
}

// newGCM returns AES-GCM that generates its 12-byte nonce itself and keeps it
// in front of the ciphertext, which is where the format has the second half
// of the nonce of XAES-256-GCM. The nonce argument of its methods is nil.
//
// The standard library has it as NewGCMWithRandomNonce, the only AES-GCM that
// works with GODEBUG=fips140=only, but not for a block that brings its own
// AES-GCM, as that of GOEXPERIMENT=boringcrypto does. For such a block
// ownGCM does the same. The type of the block alone decides, which is the
// same for every key and value of a program; an error never does.
func newGCM(block cipher.Block) (cipher.AEAD, error) {
	if _, own := block.(interface {
		NewGCM(nonceSize, tagSize int) (cipher.AEAD, error)
	}); !own {
		return cipher.NewGCMWithRandomNonce(block)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return ownGCM{gcm}, nil
}

// ownGCM makes AES-GCM that takes a nonce of its caller behave like that of
// NewGCMWithRandomNonce: both write and read the same bytes.
type ownGCM struct{ gcm cipher.AEAD }

func (g ownGCM) NonceSize() int { return 0 }

func (g ownGCM) Overhead() int { return g.gcm.NonceSize() + g.gcm.Overhead() }

func (g ownGCM) Seal(dst, _, plaintext, additionalData []byte) []byte {
	nonce := make([]byte, g.gcm.NonceSize())
	readRandom(nonce)
	return g.gcm.Seal(append(dst, nonce...), nonce, plaintext, additionalData)
}

func (g ownGCM) Open(dst, _, ciphertext, additionalData []byte) ([]byte, error) {
	if len(ciphertext) < g.Overhead() {
		return nil, errNotAuthentic
	}
	n := g.gcm.NonceSize()
	return g.gcm.Open(dst, ciphertext[:n], ciphertext[n:], additionalData)
}

// readRandom fills b with random bytes. It does not fail: without random
// bytes the process ends.
func readRandom(b []byte) {
	if _, err := rand.Read(b); err != nil {
		panic("sealed: no random bytes")
	}
}

// seal appends the nonce, the ciphertext and the tag to dst.
func (x *AEAD) seal(dst, plaintext, additionalData []byte) ([]byte, error) {
	var keyNonce [keyNonceSize]byte
	readRandom(keyNonce[:])
	gcm, err := x.derive(keyNonce[:])
	if err != nil {
		return nil, err
	}
	dst = append(dst, keyNonce[:]...)
	// Seal appends the other 12 bytes of the nonce before the ciphertext.
	return gcm.Seal(dst, nil, plaintext, additionalData), nil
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
	plaintext, err := gcm.Open(nil, nil, ciphertext[keyNonceSize:], additionalData)
	if err != nil {
		return nil, errNotAuthentic
	}
	return plaintext, nil
}
