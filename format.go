package reseal

import (
	"encoding/binary"
	"unicode/utf8"
)

// The stored format is specified in FORMAT.md. Keep both in step.
const (
	formatV1        byte = 0x01
	schemeAES256GCM byte = 0x01

	headerSize     = 6
	gcmNonceSize   = 12
	gcmTagSize     = 16
	schemeOverhead = gcmNonceSize + gcmTagSize

	maxPlaintextSize  = 1 << 20
	minCiphertextSize = headerSize + schemeOverhead
	maxCiphertextSize = maxPlaintextSize + minCiphertextSize

	maxNameSize = 65535

	// maxEncryptionsPerKey is the limit of AES-GCM with random 96-bit nonces
	// for one key (NIST SP 800-38D).
	maxEncryptionsPerKey = 1 << 32

	// aadPrefix is a protocol constant of format v1. Changing it makes every
	// stored value unreadable.
	aadPrefix = "reseal/v1"
)

func encodeHeader(generation uint32) [headerSize]byte {
	var h [headerSize]byte
	h[0] = formatV1
	h[1] = schemeAES256GCM
	binary.BigEndian.PutUint32(h[2:], generation)
	return h
}

// parseHeader validates the structure of a ciphertext and returns the
// unauthenticated generation it names.
func parseHeader(ciphertext []byte) (uint32, error) {
	if len(ciphertext) < headerSize {
		return 0, errorf(ErrInvalidLength, "ciphertext is shorter than the %d-byte header", headerSize)
	}
	if ciphertext[0] != formatV1 {
		return 0, errorf(ErrInvalidFormat, "unknown format version 0x%02x", ciphertext[0])
	}
	if ciphertext[1] != schemeAES256GCM {
		return 0, errorf(ErrInvalidFormat, "unknown scheme ID 0x%02x", ciphertext[1])
	}
	generation := binary.BigEndian.Uint32(ciphertext[2:headerSize])
	if generation == 0 {
		return 0, errorf(ErrInvalidFormat, "generation 0 is reserved")
	}
	if len(ciphertext) < minCiphertextSize {
		return 0, errorf(ErrInvalidLength, "ciphertext is shorter than %d bytes", minCiphertextSize)
	}
	if len(ciphertext) > maxCiphertextSize {
		return 0, errorf(ErrInvalidLength, "ciphertext is longer than %d bytes", maxCiphertextSize)
	}
	return generation, nil
}

// buildAAD assembles the additional authenticated data. scope must have
// passed validName for both fields.
func buildAAD(scope Scope, header []byte) []byte {
	aad := make([]byte, 0, len(aadPrefix)+2+len(scope.ID)+2+len(scope.KeyName)+len(header))
	aad = append(aad, aadPrefix...)
	aad = binary.BigEndian.AppendUint16(aad, uint16(len(scope.ID)))
	aad = append(aad, scope.ID...)
	aad = binary.BigEndian.AppendUint16(aad, uint16(len(scope.KeyName)))
	aad = append(aad, scope.KeyName...)
	return append(aad, header...)
}

// validName reports whether s is usable as a Scope ID or a key set name:
// 1 to 65535 bytes of valid UTF-8. No normalization is applied.
func validName(s string) bool {
	return len(s) >= 1 && len(s) <= maxNameSize && utf8.ValidString(s)
}
