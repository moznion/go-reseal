// Package sealed implements the stored format v1 and its scheme 0x01
// (AES-256-GCM with a random nonce): the header, the additional authenticated
// data, sealing and opening. It decides nothing about which key to use, when
// writing is allowed or how often a key may be used; that is the business of
// the packages that call it.
//
// The format is specified in FORMAT.md. Keep both in step.
package sealed

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"unicode/utf8"
)

const (
	formatV1        byte = 0x01
	schemeAES256GCM byte = 0x01

	// HeaderSize is the length of the header: format version, scheme ID and
	// the generation as a big-endian uint32.
	HeaderSize = 6
	// KeySize is the length of a key of scheme 0x01.
	KeySize = 32

	gcmNonceSize   = 12
	gcmTagSize     = 16
	schemeOverhead = gcmNonceSize + gcmTagSize

	// MaxPlaintextSize is the largest plaintext that can be sealed.
	MaxPlaintextSize = 1 << 20
	// MinCiphertextSize is the length of a sealed empty plaintext.
	MinCiphertextSize = HeaderSize + schemeOverhead
	// MaxCiphertextSize is the length of a sealed plaintext of
	// MaxPlaintextSize bytes.
	MaxCiphertextSize = MaxPlaintextSize + MinCiphertextSize

	// MaxNameSize is the largest length of a Scope ID or a key set name.
	MaxNameSize = 65535

	// MaxEncryptionsPerKey is the limit of AES-GCM with random 96-bit nonces
	// for one key (NIST SP 800-38D).
	MaxEncryptionsPerKey = 1 << 32

	// aadPrefix is a protocol constant of format v1. Changing it makes every
	// stored value unreadable.
	aadPrefix = "reseal/v1"
)

// Class is the kind of failure an Error reports.
type Class int

// The classes of failure of this package.
const (
	// InvalidFormat: unknown format version, unknown scheme ID or the
	// reserved generation 0.
	InvalidFormat Class = iota + 1
	// InvalidLength: a length that is impossible for the scheme.
	InvalidLength
	// KeyUnavailable: the AEAD could not be built from the key.
	KeyUnavailable
	// AuthenticationFailed: the ciphertext does not authenticate.
	AuthenticationFailed
)

// Error is the only error type this package returns. Detail may contain
// public metadata of the header — the format version, the scheme ID and the
// key generation — and lengths. The generation is the one the header names;
// on a failed authentication it is not authenticated. Detail never contains
// key material, plaintext, or the nonce, ciphertext or tag of the payload.
type Error struct {
	Class  Class
	Detail string
}

func (e *Error) Error() string { return e.Detail }

func errorf(class Class, format string, args ...any) *Error {
	return &Error{Class: class, Detail: fmt.Sprintf(format, args...)}
}

// EncodeHeader returns the header of a value sealed with generation.
func EncodeHeader(generation uint32) [HeaderSize]byte {
	var h [HeaderSize]byte
	h[0] = formatV1
	h[1] = schemeAES256GCM
	binary.BigEndian.PutUint32(h[2:], generation)
	return h
}

// ParseHeader validates the structure of a ciphertext and returns the
// unauthenticated generation it names. A non-nil error is an *Error.
func ParseHeader(ciphertext []byte) (uint32, error) {
	if len(ciphertext) < HeaderSize {
		return 0, errorf(InvalidLength, "ciphertext is shorter than the %d-byte header", HeaderSize)
	}
	if ciphertext[0] != formatV1 {
		return 0, errorf(InvalidFormat, "unknown format version 0x%02x", ciphertext[0])
	}
	if ciphertext[1] != schemeAES256GCM {
		return 0, errorf(InvalidFormat, "unknown scheme ID 0x%02x", ciphertext[1])
	}
	generation := binary.BigEndian.Uint32(ciphertext[2:HeaderSize])
	if generation == 0 {
		return 0, errorf(InvalidFormat, "generation 0 is reserved")
	}
	if len(ciphertext) < MinCiphertextSize {
		return 0, errorf(InvalidLength, "ciphertext is shorter than %d bytes", MinCiphertextSize)
	}
	if len(ciphertext) > MaxCiphertextSize {
		return 0, errorf(InvalidLength, "ciphertext is longer than %d bytes", MaxCiphertextSize)
	}
	return generation, nil
}

// BuildAAD assembles the additional authenticated data. scopeID and keyName
// must have passed ValidName.
func BuildAAD(scopeID, keyName string, header []byte) []byte {
	aad := make([]byte, 0, len(aadPrefix)+2+len(scopeID)+2+len(keyName)+len(header))
	aad = append(aad, aadPrefix...)
	aad = binary.BigEndian.AppendUint16(aad, uint16(len(scopeID)))
	aad = append(aad, scopeID...)
	aad = binary.BigEndian.AppendUint16(aad, uint16(len(keyName)))
	aad = append(aad, keyName...)
	return append(aad, header...)
}

// ValidName reports whether s is usable as a Scope ID or a key set name:
// 1 to 65535 bytes of valid UTF-8. No normalization is applied.
func ValidName(s string) bool {
	return len(s) >= 1 && len(s) <= MaxNameSize && utf8.ValidString(s)
}

// NewSealingAEAD is NewAEAD for a key that seals new values. It refuses the
// key of 32 zero bytes: that is what a provider returns when it forgot to
// fill in the key or to report its error, and a value sealed under it is
// readable by everyone. Opening is not restricted, so that the test
// vectors of FORMAT.md, which use that key, stay readable.
func NewSealingAEAD(key *[KeySize]byte) (cipher.AEAD, error) {
	var zero [KeySize]byte
	if subtle.ConstantTimeCompare(key[:], zero[:]) == 1 {
		return nil, errorf(KeyUnavailable, "the key is all zero")
	}
	return NewAEAD(key)
}

// NewAEAD builds the AEAD of scheme 0x01 from key. It keeps no reference to
// key; the caller clears it. A non-nil error is an *Error.
func NewAEAD(key *[KeySize]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, errorf(KeyUnavailable, "cannot initialize AES")
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, errorf(KeyUnavailable, "cannot initialize AES-GCM")
	}
	return aead, nil
}

// Seal encrypts plaintext with a fresh random nonce and returns the stored
// value: header, nonce, ciphertext and tag. aead comes from NewAEAD, the
// names have passed ValidName, generation is not 0, and plaintext is at most
// MaxPlaintextSize bytes.
func Seal(aead cipher.AEAD, scopeID, keyName string, generation uint32, plaintext []byte) []byte {
	header := EncodeHeader(generation)
	out := make([]byte, HeaderSize, HeaderSize+len(plaintext)+schemeOverhead)
	copy(out, header[:])
	return aead.Seal(out, nil, plaintext, BuildAAD(scopeID, keyName, header[:]))
}

// Open authenticates a stored value and returns its plaintext, which is
// never nil on success. Callers pass a value that has passed ParseHeader, and
// an aead that belongs to the generation the header names. A value too short
// to hold a header and an empty payload is rejected rather than sliced. A
// non-nil error is an *Error.
func Open(aead cipher.AEAD, scopeID, keyName string, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < MinCiphertextSize {
		return nil, errorf(InvalidLength, "ciphertext is shorter than %d bytes", MinCiphertextSize)
	}
	plaintext, err := aead.Open(nil, nil, ciphertext[HeaderSize:], BuildAAD(scopeID, keyName, ciphertext[:HeaderSize]))
	if err != nil {
		return nil, errorf(AuthenticationFailed, "generation %d", binary.BigEndian.Uint32(ciphertext[2:HeaderSize]))
	}
	if len(plaintext) > MaxPlaintextSize {
		clear(plaintext)
		return nil, errorf(InvalidLength, "plaintext is longer than %d bytes", MaxPlaintextSize)
	}
	if plaintext == nil {
		plaintext = []byte{}
	}
	return plaintext, nil
}
