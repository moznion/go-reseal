package sealed

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"sync"
)

// keyReplaced is what a KeyRegistry reports, as an error of the class
// KeyUnavailable.
const keyReplaced = "the real key ID came with another key than before"

// identityLabel separates the fingerprint from every other use of HMAC
// with a real key.
const identityLabel = "reseal/v1 real key identity"

// KeyRegistry remembers the key each real key ID came with for encryption,
// whether or not a value was sealed with it in the end, for as long as its
// Engine lives, so that the Engine notices a provider that hands out two
// keys under one ID, for example after a secret was overwritten.
//
// Without the check the Engine would seal with both keys under one
// generation. The header names the generation only, so nothing would tell
// the values of the two keys apart, and those of the wrong key are lost when
// the provider returns to the right one.
//
// One key under two real key IDs is not refused: the nonces of XAES-256-GCM
// need no count of the values under a key, and the key set and the
// generation are authenticated with every value.
//
// It keeps a fingerprint, not the key: see fingerprint.
type KeyRegistry struct {
	mu     sync.RWMutex
	prints map[string][sha256.Size]byte // real key ID to fingerprint
}

// Check records that keyID comes with key, or reports that this
// contradicts what it recorded before, with an error of the class
// KeyUnavailable. A refused pair is not recorded.
func (r *KeyRegistry) Check(keyID string, key *[KeySize]byte) error {
	print := fingerprint(key)
	r.mu.RLock()
	known, ok := r.prints[keyID]
	r.mu.RUnlock()
	if !ok {
		return r.record(keyID, print)
	}
	return samePrint(known, print)
}

// record records a pair, unless another call recorded keyID meanwhile.
func (r *KeyRegistry) record(keyID string, print [sha256.Size]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if known, ok := r.prints[keyID]; ok {
		return samePrint(known, print)
	}
	if r.prints == nil {
		r.prints = make(map[string][sha256.Size]byte)
	}
	r.prints[keyID] = print
	return nil
}

func samePrint(known, print [sha256.Size]byte) error {
	if subtle.ConstantTimeCompare(known[:], print[:]) != 1 {
		return errorf(KeyUnavailable, keyReplaced)
	}
	return nil
}

// fingerprint is HMAC-SHA-256 with the real key as the HMAC key over a
// fixed label. Two keys have the same fingerprint only when they are the
// same key. Whoever reads a fingerprint learns which real key IDs share a
// key, and can test a guess of the key against it; for a key of 256 random
// bits there is nothing to guess.
func fingerprint(key *[KeySize]byte) [sha256.Size]byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(identityLabel))
	var print [sha256.Size]byte
	mac.Sum(print[:0])
	return print
}
