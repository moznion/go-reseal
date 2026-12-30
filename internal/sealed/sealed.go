// Package sealed implements the stored format v1 and its schemes 0x01
// (AES-256-GCM with a random 96-bit nonce) and 0x02 (XAES-256-GCM with a
// random 192-bit nonce): the header, the additional authenticated data,
// sealing and opening. It decides nothing about which key to use, when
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
	formatV1 byte = 0x01

	// SchemeAES256GCM is scheme 0x01: AES-256-GCM with a random 96-bit
	// nonce. One key seals at most MaxEncryptionsPerKey values.
	SchemeAES256GCM byte = 0x01
	// SchemeXAES256GCM is scheme 0x02: XAES-256-GCM with a random 192-bit
	// nonce. The nonce is long enough that a key needs no count of its
	// values.
	SchemeXAES256GCM byte = 0x02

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
	// MinCiphertextSize is the length of an empty plaintext sealed with
	// scheme 0x01.
	MinCiphertextSize = HeaderSize + schemeOverhead
	// MaxCiphertextSize is the length of a plaintext of MaxPlaintextSize
	// bytes sealed with scheme 0x01.
	MaxCiphertextSize = MaxPlaintextSize + MinCiphertextSize

	// MaxNameSize is the largest length of a Scope ID or a key set name.
	MaxNameSize = 65535

	// MaxEncryptionsPerKey is the limit of AES-GCM with random 96-bit nonces
	// for one key (NIST SP 800-38D): the limit of scheme 0x01.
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

// EncodeHeader returns the header of a value sealed with scheme 0x01 and
// generation.
func EncodeHeader(generation uint32) [HeaderSize]byte {
	return EncodeHeaderOf(SchemeAES256GCM, generation)
}

// EncodeHeaderOf returns the header of a value sealed with scheme and
// generation.
func EncodeHeaderOf(scheme byte, generation uint32) [HeaderSize]byte {
	var h [HeaderSize]byte
	h[0] = formatV1
	h[1] = scheme
	binary.BigEndian.PutUint32(h[2:], generation)
	return h
}

// ValidScheme reports whether scheme is one this package implements.
func ValidScheme(scheme byte) bool {
	return scheme == SchemeAES256GCM || scheme == SchemeXAES256GCM
}

// overheadOf is the length of the nonce and the tag of a valid scheme.
func overheadOf(scheme byte) int {
	if scheme == SchemeXAES256GCM {
		return xaesOverhead
	}
	return schemeOverhead
}

// SchemeOf returns the unauthenticated scheme ID of a ciphertext that has
// passed ParseHeader.
func SchemeOf(ciphertext []byte) byte { return ciphertext[1] }

// ParseHeader validates the structure of a ciphertext and returns the
// unauthenticated generation it names. A non-nil error is an *Error.
func ParseHeader(ciphertext []byte) (uint32, error) {
	if len(ciphertext) < HeaderSize {
		return 0, errorf(InvalidLength, "ciphertext is shorter than the %d-byte header", HeaderSize)
	}
	if ciphertext[0] != formatV1 {
		return 0, errorf(InvalidFormat, "unknown format version 0x%02x", ciphertext[0])
	}
	if !ValidScheme(ciphertext[1]) {
		return 0, errorf(InvalidFormat, "unknown scheme ID 0x%02x", ciphertext[1])
	}
	shortest := HeaderSize + overheadOf(ciphertext[1])
	generation := binary.BigEndian.Uint32(ciphertext[2:HeaderSize])
	if generation == 0 {
		return 0, errorf(InvalidFormat, "generation 0 is reserved")
	}
	if len(ciphertext) < shortest {
		return 0, errorf(InvalidLength, "ciphertext is shorter than %d bytes", shortest)
	}
	if len(ciphertext) > shortest+MaxPlaintextSize {
		return 0, errorf(InvalidLength, "ciphertext is longer than %d bytes", shortest+MaxPlaintextSize)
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

// NewSealingAEAD is NewAEADOf for a key that seals new values. It refuses
// the key of 32 zero bytes: that is what a provider returns when it forgot
// to fill in the key or to report its error, and a value sealed under it is
// readable by everyone. Opening is not restricted, so that the test
// vectors of FORMAT.md, which use that key, stay readable.
func NewSealingAEAD(scheme byte, key *[KeySize]byte) (cipher.AEAD, error) {
	var zero [KeySize]byte
	if subtle.ConstantTimeCompare(key[:], zero[:]) == 1 {
		return nil, errorf(KeyUnavailable, "the key is all zero")
	}
	return NewAEADOf(scheme, key)
}

// NewAEADOf builds the AEAD of scheme from key. It keeps no reference to
// key; the caller clears it. A non-nil error is an *Error.
//
// A key belongs to one scheme: the callers never build the AEADs of two
// schemes from the same key.
func NewAEADOf(scheme byte, key *[KeySize]byte) (cipher.AEAD, error) {
	switch scheme {
	case SchemeAES256GCM:
		return NewAEAD(key)
	case SchemeXAES256GCM:
		aead, err := newXAES(key)
		if err != nil {
			return nil, errorf(KeyUnavailable, "cannot initialize AES")
		}
		return aead, nil
	}
	return nil, errorf(InvalidFormat, "unknown scheme ID 0x%02x", scheme)
}

// schemeOfAEAD is the scheme an AEAD of this package seals and opens.
func schemeOfAEAD(aead cipher.AEAD) byte {
	if _, ok := aead.(*xaes); ok {
		return SchemeXAES256GCM
	}
	return SchemeAES256GCM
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
// value: header, nonce, ciphertext and tag. The header names the scheme of
// aead, which comes from NewAEADOf or NewSealingAEAD; the
// names have passed ValidName, generation is not 0, and plaintext is at most
// MaxPlaintextSize bytes.
func Seal(aead cipher.AEAD, scopeID, keyName string, generation uint32, plaintext []byte) []byte {
	header := EncodeHeaderOf(schemeOfAEAD(aead), generation)
	out := make([]byte, HeaderSize, HeaderSize+len(plaintext)+aead.Overhead())
	copy(out, header[:])
	return aead.Seal(out, nil, plaintext, BuildAAD(scopeID, keyName, header[:]))
}

// Open authenticates a stored value and returns its plaintext, which is
// never nil on success. Callers pass a value that has passed ParseHeader, and
// an aead that belongs to the generation the header names. A value too short
// to hold a header and an empty payload is rejected rather than sliced, and
// so is a value whose header names another scheme than the one of aead: a
// key is used with one scheme only. A non-nil error is an *Error.
func Open(aead cipher.AEAD, scopeID, keyName string, ciphertext []byte) ([]byte, error) {
	if shortest := HeaderSize + aead.Overhead(); len(ciphertext) < shortest {
		return nil, errorf(InvalidLength, "ciphertext is shorter than %d bytes", shortest)
	}
	if ciphertext[1] != schemeOfAEAD(aead) {
		return nil, errorf(InvalidFormat, "scheme ID 0x%02x is not the scheme of the key", ciphertext[1])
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
