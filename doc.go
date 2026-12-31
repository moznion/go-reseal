// Package reseal encrypts byte strings per purpose and keeps old values
// readable across key rotations. Database columns, cache entries, queue
// messages and small files are typical values.
//
// The package is storage agnostic: it converts one value at a time and never
// scans or updates a store. Callers persist ciphertexts, detect concurrent
// updates, migrate all rows and approve key deployment and destruction.
//
// # Usage
//
// Build an [Engine] with [NewStatic] from a key ledger ([KeyMetadata]) and a
// [KeyProvider]. Create one [Cipher] per purpose with [Engine.For], and pass
// the identifiers of the record, each built with [ID], with every call of
// [Cipher.Encrypt] and [Cipher.Decrypt]. [Engine.ForUnbound] serves values
// that belong to no record.
//
// # Stored format v1
//
// A ciphertext is a 5-byte header, a nonce and the output of XAES-256-GCM:
//
//	[0:1]  format version, 0x01
//	[1:5]  key generation, unsigned 32-bit big endian, 0 is reserved
//	[5:29] nonce, 192 random bits
//	[29:]  ciphertext, 16-byte tag
//
// Maintenance jobs can select rotation candidates by the generation in
// [1:5]. The header is not authenticated until the value is decrypted; use
// it only to select candidates.
//
// The additional authenticated data is the concatenation of the ASCII string
// "reseal/v1", the byte length of Scope.ID (uint16 big endian), Scope.ID, the
// byte length of Scope.KeyName (uint16 big endian), Scope.KeyName and the
// 5-byte header. A ciphertext therefore authenticates only under the Scope and
// generation it was written with. The real key ID is not part of the AAD.
//
// FORMAT.md in the repository is the reference for the format and lists the
// fixed test vectors.
//
// A plaintext is at most 1 MiB; a v1 ciphertext is 45 bytes longer.
// Empty plaintexts are valid and decrypt to an empty, non-nil slice.
//
// The 192-bit nonces need no limit on the number of values under one real
// key, and the package does not count them.
//
// # FIPS 140 modes
//
// The package works with GODEBUG=fips140=on and GODEBUG=fips140=only. This is
// not a claim of FIPS 140-3 compliance: the package derives the key of each
// value with AES-CMAC code of its own, outside the Go Cryptographic Module.
//
// # Guarantees and non-goals
//
// The package protects against disclosure of stored data alone and against
// mixing up ciphertexts between purposes, key sets and records. It does not
// hide lengths or generations, and it does not detect swapping the values of
// an [UnboundCipher] within one Scope, rollback to an older value, or a
// compromised application or key store.
//
// XAES-256-GCM is neither nonce misuse-resistant nor key-committing. The
// package generates every nonce itself, so the system's random number
// generator must not repeat its output. A [KeyProvider] must not return keys
// that an untrusted party chose or knows.
//
// All methods are safe for concurrent use. Inputs are neither modified nor
// retained, returned slices are owned by the caller, and no partial result is
// returned on failure.
package reseal
