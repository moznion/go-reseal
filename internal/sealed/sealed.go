// Package sealed implements the stored format v1, XAES-256-GCM with a random
// 192-bit nonce: the header, the additional authenticated data, sealing and
// opening. It decides nothing about which key to use, when
// writing is allowed or how often a key may be used; that is the business of
// the packages that call it.
//
// The format is specified in FORMAT.md. Keep both in step.
package sealed

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

const (
	formatV1 byte = 0x01

	// HeaderSize is the length of the header: the format version and the
	// generation as a big-endian uint32.
	HeaderSize = 5
	// generationAt is where the generation begins in the header.
	generationAt = 1
	// KeySize is the length of a key.
	KeySize = 32

	// MaxPlaintextSize is the largest plaintext that can be sealed.
	MaxPlaintextSize = 1 << 20
	// MinCiphertextSize is the length of a sealed empty plaintext: the
	// header, the nonce and the tag.
	MinCiphertextSize = HeaderSize + overhead
	// MaxCiphertextSize is the length of a sealed plaintext of
	// MaxPlaintextSize bytes.
	MaxCiphertextSize = MaxPlaintextSize + MinCiphertextSize

	// MaxNameSize is the largest length of a Scope ID or a key set name.
	MaxNameSize = 65535

	// MaxEncryptionsPerKey is the highest limit of encryptions a ledger may
	// declare for one key. The format itself needs no limit.
	MaxEncryptionsPerKey = 1 << 32

	// aadPrefix is a protocol constant of format v1. Changing it makes every
	// stored value unreadable.
	aadPrefix = "reseal/v1"
)

// Class is the kind of failure an Error reports.
type Class int

// The classes of failure of this package.
const (
	// InvalidFormat: unknown format version or the reserved generation 0.
	InvalidFormat Class = iota + 1
	// InvalidLength: a length that is impossible for a stored value.
	InvalidLength
	// KeyUnavailable: nothing can be sealed or opened with the key.
	KeyUnavailable
	// AuthenticationFailed: the ciphertext does not authenticate.
	AuthenticationFailed
)

// Error is the only error type this package returns. Detail may contain
// public metadata of the header — the format version and the key
// generation — and lengths. The generation is the one the header names;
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
	binary.BigEndian.PutUint32(h[generationAt:], generation)
	return h
}

// generationOf returns the unauthenticated generation of a value that is at
// least as long as the header.
func generationOf(ciphertext []byte) uint32 {
	return binary.BigEndian.Uint32(ciphertext[generationAt:HeaderSize])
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
	generation := generationOf(ciphertext)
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

// NewSealingAEAD is NewAEAD for a key that seals new values. It refuses
// the key of 32 zero bytes: that is what a provider returns when it forgot
// to fill in the key or to report its error, and a value sealed under it is
// readable by everyone. Opening is not restricted, so that the test
// vectors of FORMAT.md, which use that key, stay readable.
func NewSealingAEAD(key *[KeySize]byte) (*AEAD, error) {
	var zero [KeySize]byte
	if subtle.ConstantTimeCompare(key[:], zero[:]) == 1 {
		return nil, errorf(KeyUnavailable, "the key is all zero")
	}
	return NewAEAD(key)
}

// Seal encrypts plaintext with a fresh random nonce and returns the stored
// value: header, nonce, ciphertext and tag. The names have passed ValidName,
// generation is not 0, and plaintext is at most MaxPlaintextSize bytes. A
// non-nil error is an *Error, and nothing was sealed.
func Seal(aead *AEAD, scopeID, keyName string, generation uint32, plaintext []byte) ([]byte, error) {
	header := EncodeHeader(generation)
	out := make([]byte, HeaderSize, MinCiphertextSize+len(plaintext))
	copy(out, header[:])
	return aead.seal(out, plaintext, BuildAAD(scopeID, keyName, header[:]))
}

// Open authenticates a stored value and returns its plaintext, which is
// never nil on success. Callers pass a value that has passed ParseHeader, and
// an aead that belongs to the generation the header names. A value too short
// to hold a header and an empty payload is rejected rather than sliced. A
// non-nil error is an *Error.
func Open(aead *AEAD, scopeID, keyName string, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < MinCiphertextSize {
		return nil, errorf(InvalidLength, "ciphertext is shorter than %d bytes", MinCiphertextSize)
	}
	plaintext, err := aead.open(ciphertext[HeaderSize:], BuildAAD(scopeID, keyName, ciphertext[:HeaderSize]))
	if errors.Is(err, errNotAuthentic) {
		return nil, errorf(AuthenticationFailed, "generation %d", generationOf(ciphertext))
	}
	if err != nil {
		return nil, err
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
