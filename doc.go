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
// Build an [Engine] with [NewStatic] from a key ledger ([KeyMetadata]), a
// [KeyProvider] and a usage budget callback. Bind a [Scope] with [Engine.For]
// and call [Cipher.Encrypt] and [Cipher.Decrypt]. The Scope-taking methods of
// Engine run exactly the same code as the bound [Cipher].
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
// # Usage limit
//
// The 192-bit nonces need no limit on the number of values under one real
// key. A ledger may declare one all the same, of at most 2^32, in
// KeyMetadata.MaxEncryptions: it is the total over every process, alias and
// generation that uses the key. A generation without a limit takes no usage slot.
//
// The Engine does not count. For a generation that declares a limit it calls
// StaticConfig.Consume once, immediately before every seal, with the real key
// ID and the limit ([UsageRequest]). Whoever supplies Consume guarantees that the total number of granted slots stays within the declared
// limit, including across restarts and replicas. The package ships no
// implementation of Consume.
//
// # FIPS 140-only mode
//
// The package cannot be used with GODEBUG=fips140=only: the standard library
// then refuses AES-GCM with a nonce it did not generate, and every operation
// that needs a key fails with [ErrKeyUnavailable].
//
// # Guarantees and non-goals
//
// The package protects against disclosure of stored data alone and against
// mixing up ciphertexts between Scopes. It does not hide lengths or
// generations, and it does not detect swapping records within one Scope,
// rollback to an older value, or a compromised application or key store.
//
// All methods are safe for concurrent use. Inputs are neither modified nor
// retained, returned slices are owned by the caller, and no partial result is
// returned on failure.
package reseal
