package sealed

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"sync"
)

// What a KeyRegistry reports, as errors of the class KeyUnavailable.
const (
	// keyReplaced: a real key ID came with another key than it did before.
	keyReplaced = "the real key ID came with another key than before"
	// keyShared: a key came under another real key ID than it did before.
	keyShared = "the key is the key of another real key ID"
)

// identityLabel separates the fingerprint from every other use of HMAC
// with a real key.
const identityLabel = "reseal/v1 real key identity"

// KeyRegistry remembers which key each real key ID sealed with, for as long
// as the process runs, so that an Engine notices a provider that hands the
// same key out under two real key IDs, or two keys under one.
//
// The limit of encryptions is counted per real key ID. Two IDs with one
// key would each have a count of their own, and the key would seal more
// values than either count allows.
//
// It keeps a fingerprint, not the key: see [Fingerprint].
type KeyRegistry struct {
	mu     sync.RWMutex
	prints map[string][sha256.Size]byte // real key ID to fingerprint
	owners map[[sha256.Size]byte]string // fingerprint to real key ID
}

// Check records that keyID seals with key, or reports that this
// contradicts what it recorded before, with an error of the class
// KeyUnavailable. A refused pair is not recorded.
func (r *KeyRegistry) Check(keyID string, key *[KeySize]byte) error {
	print := Fingerprint(key)
	if known, err := r.Known(keyID, print); known || err != nil {
		return err
	}
	return r.Record(keyID, print)
}

// Known reports whether keyID is recorded with the fingerprint. It fails,
// with an error of the class KeyUnavailable, when keyID is recorded with
// another one.
func (r *KeyRegistry) Known(keyID string, print [sha256.Size]byte) (bool, error) {
	r.mu.RLock()
	known, ok := r.prints[keyID]
	r.mu.RUnlock()
	if !ok {
		return false, nil
	}
	if subtle.ConstantTimeCompare(known[:], print[:]) != 1 {
		return false, errorf(KeyUnavailable, keyReplaced)
	}
	return true, nil
}

// Record records that keyID has the fingerprint, or reports that this
// contradicts what is recorded, with an error of the class KeyUnavailable.
// A refused pair is not recorded.
func (r *KeyRegistry) Record(keyID string, print [sha256.Size]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if known, ok := r.prints[keyID]; ok {
		if subtle.ConstantTimeCompare(known[:], print[:]) != 1 {
			return errorf(KeyUnavailable, keyReplaced)
		}
		return nil
	}
	if owner, ok := r.owners[print]; ok && owner != keyID {
		return errorf(KeyUnavailable, keyShared)
	}
	if r.prints == nil {
		r.prints = make(map[string][sha256.Size]byte)
		r.owners = make(map[[sha256.Size]byte]string)
	}
	r.prints[keyID], r.owners[print] = print, keyID
	return nil
}

// Fingerprint is HMAC-SHA-256 with the real key as the HMAC key over a
// fixed label. Two keys have the same fingerprint only when they are the
// same key. Whoever reads a fingerprint learns which real key IDs share a
// key, and can test a guess of the key against it; for a key of 256 random
// bits there is nothing to guess.
func Fingerprint(key *[KeySize]byte) [sha256.Size]byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(identityLabel))
	var print [sha256.Size]byte
	mac.Sum(print[:0])
	return print
}
