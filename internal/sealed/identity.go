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

// KeyRegistry remembers which key each real key ID sealed with, for as long
// as its Engine lives, so that the Engine notices a provider that hands out
// two keys under one ID, for example after a secret was overwritten.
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
// It keeps a fingerprint, not the key: see FingerprintOf.
type KeyRegistry struct {
	mu     sync.RWMutex
	prints map[string]Fingerprint // real key ID to fingerprint
}

// Check records that keyID seals with the key of print, or reports that this
// contradicts what it recorded before, with an error of the class
// KeyUnavailable. A refused pair is not recorded. Callers call it
// immediately before the seal, when nothing else can refuse it: a key that
// sealed nothing must not keep the right one from sealing.
func (r *KeyRegistry) Check(keyID string, print Fingerprint) error {
	r.mu.RLock()
	known, ok := r.prints[keyID]
	r.mu.RUnlock()
	if !ok {
		return r.record(keyID, print)
	}
	return samePrint(known, print)
}

// record records a pair, unless another call recorded keyID meanwhile.
func (r *KeyRegistry) record(keyID string, print Fingerprint) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if known, ok := r.prints[keyID]; ok {
		return samePrint(known, print)
	}
	if r.prints == nil {
		r.prints = make(map[string]Fingerprint)
	}
	r.prints[keyID] = print
	return nil
}

func samePrint(known, print Fingerprint) error {
	if subtle.ConstantTimeCompare(known[:], print[:]) != 1 {
		return errorf(KeyUnavailable, keyReplaced)
	}
	return nil
}

// Fingerprint stands for a real key in a KeyRegistry.
type Fingerprint [sha256.Size]byte

// FingerprintOf is HMAC-SHA-256 with the real key as the HMAC key over a
// fixed label. Two keys have the same fingerprint only when they are the
// same key. Whoever reads a fingerprint learns which real key IDs share a
// key, and can test a guess of the key against it; for a key of 256 random
// bits there is nothing to guess.
func FingerprintOf(key *[KeySize]byte) Fingerprint {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(identityLabel))
	var print Fingerprint
	mac.Sum(print[:0])
	return print
}
