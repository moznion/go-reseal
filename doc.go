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
// A ciphertext is a 6-byte header followed by a scheme-specific payload:
//
//	[0:1] format version, 0x01
//	[1:2] scheme ID, 0x01 = local AES-256-GCM, 0x02 = local XAES-256-GCM
//	[2:6] key generation, unsigned 32-bit big endian, 0 is reserved
//	[6:]  nonce (12 bytes with scheme 0x01, 24 with 0x02), ciphertext, 16-byte tag
//
// The byte range [2:6] is stable across schemes so that maintenance jobs can
// select rotation candidates by generation. The header is not authenticated
// until the value is decrypted; use it only to select candidates.
//
// The additional authenticated data is the concatenation of the ASCII string
// "reseal/v1", the byte length of Scope.ID (uint16 big endian), Scope.ID, the
// byte length of Scope.KeyName (uint16 big endian), Scope.KeyName and the
// 6-byte header. A ciphertext therefore authenticates only under the Scope and
// generation it was written with. The real key ID is not part of the AAD.
//
// FORMAT.md in the repository is the reference for the format and lists the
// fixed test vectors.
//
// A plaintext is at most 1 MiB; a v1 ciphertext is at most 1 MiB + 34 bytes
// with scheme 0x01 and 1 MiB + 46 bytes with scheme 0x02.
// Empty plaintexts are valid and decrypt to an empty, non-nil slice.
//
// # Usage limit
//
// A generation seals with the scheme of its row, KeyMetadata.Scheme. With
// SchemeXAES256GCM, whose nonce has 192 random bits, a row may declare no
// limit, and its encryptions take no usage slot. The rest of this section is
// about rows with a limit.
//
// AES-GCM with random nonces must not seal more than 2^32 messages under one
// real key, summed over every process, alias and generation that uses it.
// The ledger declares the limit of each encryption key in
// KeyMetadata.MaxEncryptions, and NewStatic rejects a declaration above 2^32.
//
// The Engine does not count. It calls StaticConfig.Consume once, immediately
// before every seal, with the real key ID and its declared limit
// ([UsageRequest]). Whoever supplies Consume
// guarantees that the total number of granted slots stays within the declared
// limit, including across restarts and replicas. The package ships no
// implementation of Consume.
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
