package reseal

import (
	"errors"

	"github.com/moznion/go-reseal/internal/sealed"
)

// The stored format is specified in FORMAT.md and implemented in
// internal/sealed.
const (
	maxPlaintextSize     = sealed.MaxPlaintextSize
	minCiphertextSize    = sealed.MinCiphertextSize
	maxNameSize          = sealed.MaxNameSize
	maxEncryptionsPerKey = sealed.MaxEncryptionsPerKey
)

// parseHeader validates the structure of a ciphertext and returns the
// unauthenticated generation it names.
func parseHeader(ciphertext []byte) (uint32, error) {
	generation, err := sealed.ParseHeader(ciphertext)
	return generation, classified(err)
}

// validName reports whether s is usable as a Scope ID or a key set name.
func validName(s string) bool { return sealed.ValidName(s) }

// classified turns an error of internal/sealed into an error of this
// package's classes, with the same text as before.
func classified(err error) error {
	if err == nil {
		return nil
	}
	var e *sealed.Error
	if !errors.As(err, &e) {
		// Not reachable: internal/sealed returns no other error type. Fail
		// closed without quoting the unknown error.
		return errorf(ErrInvalidFormat, "unclassified failure")
	}
	class := ErrInvalidFormat
	switch e.Class {
	case sealed.InvalidLength:
		class = ErrInvalidLength
	case sealed.KeyUnavailable:
		class = ErrKeyUnavailable
	case sealed.AuthenticationFailed:
		class = ErrAuthenticationFailed
	}
	return errorf(class, "%s", e.Detail)
}
