# go-reseal design document: encryption of values per purpose and key rotation

This document specifies the design of `moznion/go-reseal` and its reasons. The Go module is `github.com/moznion/go-reseal`, the package name is `reseal`.

## 1. Purpose and units

The library encrypts byte strings per purpose and keeps old values readable after the keys are renewed. It does not depend on where a value is stored: the caller may use SQL, a cache, a queue or a file. A database column is one typical use. The library does not scan or update the storage.

| Unit | Responsibility | Where |
|---|---|---|
| Core | Scope, Engine, ciphertext format, authentication, static keys of several generations, re-encryption of a single value | Package `reseal` of the root module |
| managed | Polling, Key Lease, dynamic switching, rotation policy | Optional package `managed` of the root module |
| contrib | Stores for specific databases and key providers on cloud SDKs | Separate modules `contrib/postgres` and `contrib/awskms` |
| Application | Persistence of the data, detection of concurrent updates, migration of all values, approval of key deployment and destruction | Outside the library |

§2 to §4 describe the Core, §5 shows its use from generated code, §6 describes managed and contrib, §7 covers searching, and §8 lists how the library is verified. The Core takes in no SQL driver, cloud SDK, configuration file parser or synchronization goroutine.

## 2. Public API and what it protects against

The design addresses a leak of the stored data alone and the confusion of ciphertexts between different purposes, key sets and records. It gives no guarantee about lengths, generations, the swapping of values that were encrypted without a record within one Scope, a rollback to an old value, or a compromised application or key management system. XAES-256-GCM is neither nonce misuse-resistant nor key-committing: the design relies on a random number generator that does not repeat its output, and on real keys that no untrusted party chose or knows. An ID is independent of the name of the storage location, which prevents unintended sharing across purposes and environments.

```go
type Scope struct {
    ID      string
    KeyName string
}

// An alias, so that another module can name the type without importing reseal.
type Identifier = struct{ Name, Value string }

func ID(name, value string) Identifier

// Types for explanation that show the methods of *Engine and *Cipher. They are not added to the public types.
type Engine interface {
    For(purpose Scope, names ...string) (*Cipher, error)
    ForUnbound(scope Scope) (*UnboundCipher, error)
}

type Cipher interface {
    Encrypt(ctx context.Context, plaintext []byte, record ...Identifier) ([]byte, error)
    Decrypt(ctx context.Context, ciphertext []byte, record ...Identifier) ([]byte, error)
    NeedsRotation(ctx context.Context, ciphertext []byte) (bool, error)
    Reencrypt(ctx context.Context, ciphertext []byte, record ...Identifier) ([]byte, error)
}
```

NewStatic validates the ledger of §4, the presence of a key source and the statuses, and returns `(*Engine, error)`. It does not fetch key material; keys are resolved per operation. Engine.For fixes the purpose and the names of the identifiers that make up a record; it refuses an invalid ID, an unknown key set and missing, empty or repeated names, and returns `(*Cipher, error)`. Each call of the Cipher takes the identifiers with their names, in any order, refuses missing, repeated and unknown names, and binds the value to the record with the encoding of Scope.BoundTo, in the order of the names given to Engine.For. The names are not part of the stored value. NeedsRotation takes no record, because it does not authenticate. Engine.ForUnbound returns an UnboundCipher with the same operations without a record; it serves values that belong to no record, and a Cipher never falls back to it. When a key is temporarily unavailable, the operation that needs it fails.

```go
// e is an initialized *reseal.Engine. The example does not depend on the storage.
func protect(ctx context.Context, e *reseal.Engine, userID string, data []byte) ([]byte, error) {
    c, err := e.For(reseal.Scope{ID: "account.email.v1", KeyName: "pii"}, "user")
    if err != nil { return nil, err }
    return c.Encrypt(ctx, data, reseal.ID("user", userID))
}
```

NeedsRotation selects candidates by format and generation; false is no proof of authenticity. Reencrypt authenticates the original value every time, checks the current permission again and encrypts with a new nonce. A caller that has fixed the target generation of a migration compares the result with it before storing, and plans again if a switch happened. To change an ID or a key set, decrypt with the old Scope and encrypt with the new one.

The limit for the plaintext of one value is 1 MiB; a v1 ciphertext is at most 1 MiB + 45 B. Lengths are checked before and after decryption and before encryption. An unknown format, an invalid length, an unavailable key, a failed authentication and a cancellation are distinguished, and a value that failed authentication is never treated as plaintext.

Errors are classified by the following sentinel errors, which the caller tests with errors.Is. Cancellation and an exceeded deadline return the standard context.Canceled and context.DeadlineExceeded. An error returned by KeyProvider may contain secret values, so it is neither wrapped nor included in the message.

| Sentinel error | Condition |
|---|---|
| ErrInvalidConfig | NewStatic refused the configuration |
| ErrInvalidScope | The ID or the key set name is invalid, the key set is not in the ledger, the names given to Engine.For are missing, empty or repeated, or the identifiers of the record are all empty, malformed or not exactly those the Cipher takes |
| ErrInvalidFormat | Unknown format, or generation 0 |
| ErrInvalidLength | The plaintext exceeds the limit, or the length of the ciphertext is impossible for a stored value |
| ErrKeyUnavailable | The key set has no current generation, the generation is not in the ledger, decryption is not permitted, or the key could not be resolved, is 32 zero bytes or, for encryption, differs from the key this real key ID sealed with before |
| ErrEncryptionExpired | The current generation has reached its encryption expiry |
| ErrAuthenticationFailed | The value cannot be authenticated with the given Scope, record and generation |

The Core cannot judge whether an ID is right for the business. The trusted application registers a pair of ID and KeyName per purpose and does not let input data choose it. For and ForUnbound perform the same validation of the Scope. NeedsRotation returns whether a known, readable generation differs from the current one. The absence of a current generation, an unknown generation, a generation whose decryption is not permitted and an invalid structure are errors. It performs no authentication, key resolution or check of the encryption expiry.

## 3. Storage format v1

The byte-level rules the implementation follows and the fixed test vectors are collected in FORMAT.md of the repository. This chapter explains the header, scheme and AAD together with the reasons for the decisions; FORMAT.md also specifies the encoding of record binding.

**Decision:** The header is 5 bytes long: the format version and the key generation. The position of the generation is published only for selecting candidates in maintenance. The only scheme is XAES-256-GCM. Its random nonces of 192 bits make a limit on the number of values under one real key unnecessary, so the library does not count them. The header does not name the scheme; another scheme is introduced as a new format version.

| Go byte range | Content | Rule |
|---|---|---|
| [0:1] | Format version | 0x01 |
| [1:5] | Key generation | Unsigned 32 bit, big endian. 0 is reserved |
| [5:29] | Nonce | 192 random bits per value |
| [29:] | Output of XAES-256-GCM | Ciphertext of the length of the plaintext, 16-byte authentication tag |

For example, the header of generation 1 is 0100000001 in hex. The whole value is at least 45 bytes long. The Engine builds the header and authenticates all 5 bytes of it as part of the AAD below. No unauthenticated header is attached after encryption. The distribution of generations is visible to anyone who can read the database.

#### Byte specification of v1

The Core targets Go 1.25 or later and manages encryption and decryption in one place. It implements XAES-256-GCM as C2SP specifies it, on top of the standard library: AES-CMAC in counter mode derives a key for the value from the 32-byte real key and the first 12 bytes of the nonce, and AES-256-GCM seals the value under that key and the last 12 bytes. The implementation passes the test vectors of C2SP. An unknown format, generation 0 and an invalid length are refused. The library also works with GODEBUG=fips140=only and in a build with GOEXPERIMENT=boringcrypto, and the stored format is the same everywhere. This is not a claim of FIPS 140-3 compliance: the AES-CMAC key derivation is code of the library, outside the Go Cryptographic Module.

The AAD is the concatenation, in this order, of the fixed ASCII string reseal/v1, the length of Scope.ID in UTF-8 bytes (uint16 BE), Scope.ID, the length of the key set name in the same form, the key set name, and the 5-byte header that is stored. The ID and the name are each 1 to 65535 bytes long, are compared as exact UTF-8, have no terminating NUL and are not normalized implicitly. An ID or a name with invalid UTF-8 is refused. The real key ID is not included in the AAD. Everything except the header is built from trusted configuration. A change of only the name of the storage location can keep the same ID, but a change of the ID or the key set name requires reading with the old configuration and re-encrypting with the new one.

Expected AAD (hex) for account.email.v1 of §2 and generation 1

```text
72657365616c2f763100106163636f756e742e656d61696c2e763100037069690100000001
```

Expected AAD (hex) for the same Scope and the generations 256, 0x01020304 and 0xFFFFFFFF. The header is the last 5 bytes.

```text
72657365616c2f763100106163636f756e742e656d61696c2e763100037069690100000100
72657365616c2f763100106163636f756e742e656d61696c2e763100037069690101020304
72657365616c2f763100106163636f756e742e656d61696c2e7631000370696901ffffffff
```

This module owns the specification. The fixed ASCII prefix reseal/v1 is a protocol constant of format v1 and is not changed per application. A breaking change requires a new format number, a period for which the old decoder is kept, and a migration procedure. Do not confuse the definition of a Scope with the format version of the encrypted data.

**Decryption compatibility test:** The following is an example of a ciphertext for the AAD above, a 32-byte key of all zero bytes that is used in tests only, and the plaintext hex `616c696365`. The Engines and the WebAssembly module refuse this key, so the tests decrypt the example below them. A new encryption uses a random nonce every time and is not required to match this value. Fixed ciphertexts, including the generations 256, 0x01020304 and 0xFFFFFFFF and a multibyte Scope, were generated with Ruby's OpenSSL independently of this implementation and placed in testdata/v1_vectors.json.

```text
0100000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a336228f1d86866f22c2446229d9383ccb1d95
```

## 4. Key ledger and static configuration

| Name | Role | Example |
|---|---|---|
| KeyName | Logical key set. Determined by the column configuration | pii |
| Version | Immutable generation number within the set. Stored in the header | 3 |
| KeyID | Immutable ID of the real key | pii-key-003 |

```go
type KeyMetadata struct {
    KeyName string
    KeyID string
    Version uint32
    Status KeyStatus // KeyCurrent, KeyDecryptOnly or KeyDisabled (the zero value)
    ExpiresAt time.Time // encryption expiry
}

type KeyProvider interface {
    Resolve(ctx context.Context, keyID string) ([32]byte, error)
}
```

- In a static configuration, the only row of a key set whose Status is KeyCurrent is the current generation. It encrypts and decrypts; a KeyDecryptOnly row decrypts, and a KeyDisabled row does neither. Keys are resolved by KeyID; an arbitrary AEAD is not accepted. Keys always returns the same real key for the same ID and an error when the key is missing. Keys must support concurrent calls.
- Decryption uses the generation number, which is not verified yet, only as a hint for the lookup. It looks up the ledger by the pair of key set name and generation, checks that the generation is not KeyDisabled and uses only the corresponding KeyID. A value stays readable after the write expiry as long as the generation is not KeyDisabled. When authentication fails, there is no fallback to another key or to plaintext.
- The mapping (KeyName, Version) → KeyID is append-only. Replacing a key, reusing the number of a retired generation and wrapping around uint32 are forbidden. Plan a migration to a new format before the limit comes close. The same key material uses the same real key ID even under another KeyName. Within its lifetime, an Engine refuses to encrypt with a KeyID that comes with another key than before, because the generation would hold values of two keys. It does not check whether two KeyIDs have the same key. Between processes and across restarts, operators decrypt a stored value of the current generation before a process begins to write. Test the restoration with the old ledger, the IDs and the keys for restoration matched to each other.

### 4.1 Operating conditions of the static configuration

```go
type StaticConfig struct {
    Metadata []KeyMetadata
    Keys KeyProvider
}
```

NewStatic(cfg StaticConfig) copies the ledger and builds an index by the pair of set name and generation. It refuses an empty ledger, an invalid name, an empty KeyID, generation 0, a duplicate, several current generations in one set, an unknown Status and missing Keys. It also refuses a ledger that assigns the same KeyID to several generations of the same key set. A ledger in which different key sets refer to the same KeyID is permitted.

A current generation requires a set ExpiresAt. Initialization succeeds even if ExpiresAt is in the past. While the current time is at or after ExpiresAt, Encrypt and Reencrypt are refused with ErrEncryptionExpired, and Decrypt succeeds unless the generation is KeyDisabled. A process restarted after the expiry can therefore continue to decrypt. ExpiresAt is treated as an absolute wall clock time, and NewStatic strips its monotonic clock reading. The expiry is checked before the key is resolved and immediately before Seal. What is guaranteed is that the expiry was not reached at the last check; the completion of Seal and the storing by the caller happen after it. A wall clock that is set back is not detected.

A read-only set is permitted without a current generation; its Encrypt, Reencrypt and NeedsRotation fail with ErrKeyUnavailable. For and ForUnbound do not fetch key material. Operators compare the ledger with its history to find contradictions with past deployments, such as a reused generation or replaced key material.

The static ledger and the keys are injected at startup. Key material is supplied from a secret management system; no management database, polling or lease is needed. The ledger is a version-controlled configuration that can be rebuilt at a restart, and old generations can be kept for decryption only. Distribute a new key to all readers first, stop and drain the old processes, and then change the write generation. In an emergency, block the use by old processes from outside.

#### Boundary of the permission to use a key

| Time | Action |
|---|---|
| Initialization | The ledger, including the real key IDs, generations, statuses and write expiry, is validated. No real key is resolved yet. A ledger with a missing expiry or a contradiction is rejected |
| Start of an encryption | The current generation is selected, its expiry and the context are checked, and the real key is resolved |
| Immediately before Seal | The expiry and the context are checked again, because resolving the key may have waited. As the last check, the key fingerprint is compared with the key that this KeyID sealed with before in this Engine. On failure, an error is returned without calling Seal |
| Decryption | The generation named in the header is looked up in the ledger, its read permission is checked, and its real key is resolved to authenticate the value |

## 5. Interoperation with external applications

The following is an example of a connection that uses definitions of the user's side. go-reseal defines no type and takes no dependency specific to generated code.

### Connection contract v1

The user's side declares the following small interface. Neither side imports the other. Only the wiring code of the application refers to both.

```go
type Cipher interface {
    Encrypt(ctx context.Context, plaintext []byte, record ...struct{ Name, Value string }) ([]byte, error)
    Decrypt(ctx context.Context, ciphertext []byte, record ...struct{ Name, Value string }) ([]byte, error)
}

type BindCipher func(id, keyName string, record ...string) (Cipher, error)
```

The generated code calls BindCipher at initialization with the declared pair of ID and key set name and the names of the columns that identify a record. For email, for example, it passes account.email.v1, pii and user. Each call passes the name and the value of each of these columns. The type of an identifier is an unnamed struct, so that both sides refer to the same type without an import. In the following function of the application, gen is the generated package and `reseal` is the package name of `moznion/go-reseal`. The application uses `import "github.com/moznion/go-reseal"`. The return type of the function is written as gen.Cipher so that the Go types match.

```go
// e receives only the pairs that were permitted at deployment.
func bind(e *reseal.Engine) gen.BindCipher {
    if e == nil { return nil }
    return func(id, keyName string, record ...string) (gen.Cipher, error) {
        c, err := e.For(reseal.Scope{ID: id, KeyName: keyName}, record...)
        if err != nil { return nil, err }
        return c, nil
    }
}
```

**Invariants:** For fixes the purpose and the names of the record by value. According to the ledger of its Engine, a Cipher selects the current generation for encryption and the permitted generation the ciphertext refers to for decryption. An empty plaintext is valid. A ciphertext returned on success is not empty. The input slice is neither changed nor retained, and the caller owns the returned buffer. Concurrent use is permitted, and no partial result is returned with an error. Secret values are not logged. The interface alone cannot verify that a custom implementation is correct.

**Switching a static configuration:** An existing Cipher keeps referring to its original Engine. First deploy a configuration that can read the old and the new generation to all readers. Stop accepting work on the old writers and drain running operations, transactions and delayed writes. Rebuild the Engine and what is bound to it with the new write generation, and then accept work again. The SQL does not need to be generated again. Following generations dynamically is offered only with managed.

**Integration test:** Decrypt a value that was encrypted under the Scope that BoundTo builds for the record, and check the opposite direction as well. It fails with another ID, another key set or another record, and succeeds when the storage location of the same ID is renamed. Check that a value written with the old generation can be read while the old and the new key are held, and that it can be read without the old key after re-encryption. go-reseal maintains the fixed test vectors for decryption. An independent test module on the embedding side pins the versions of both and runs the compatibility test at every update.

## 6. Operational extensions

The following are management features that the user opts into. Keys are configured through the Go API. The YAML is an example for operators who externalize the configuration; it is not part of the SQL generation settings of the application.

managed is an optional subpackage of the same Go module and shares the internal cryptographic processing with the Core. The Core does not import managed. A bound object of managed refers to the latest state at each call and offers the same four operations as §2. In the application of §5, only the argument type of the binder changes to the type of managed. The internal state of a static Engine is not changed from outside.

### 6.1 Rotation policy of a managed configuration

**The expiry is strictly enforced; the number of generations kept in production is a target.** The number of cache entries, the generations that can be decrypted and the retention period for restoration are managed separately. Eviction from memory does not remove a decryption permission or the history of generations. The following example applies when dynamic synchronization is selected.

#### When to switch keys

**Policy:** An external management process monitors the age of the current real key of each key set and starts a switch in time for its expiry. An operator can also start it. target_generations is a target that determines the priority of migrations and does not block the distribution of a new key.

```yaml
keys:
  pii:
    rotation:
      max_age: 90d
      target_generations: 3
    synchronization:
      poll_interval: 30s
      lease_duration: 120s
```

All numbers are operating examples; the library has no default for them. 90d is defined as 90 × 24 hours. The age and the number of generations must be positive. A temporary excess of generations is no reason to stop the introduction of a safe new key. The configuration file holds only the policy; the current generation and the time the use began are persisted in the management system.

| Trigger | Decision and action |
|---|---|
| Age | Counted from the UTC time at which the real key was first enabled for writing. A restart or a rollback does not change the starting point. New encryptions at or after the expiry are refused |
| Manual instruction | A planned migration brings the usual distribution and switching procedure forward. When a leak is suspected, order the revocation at once, isolate old writers if necessary (§6.5) and switch to a safe new key immediately. Old data is handled by the incident response procedure |

The management process compares the remaining time with the time needed for distribution, the necessary cleanup of old generations, verification and retries, and starts the preparation with a margin.

RotationPolicy of managed takes as its configuration the maximum age, the time needed to prepare a switch and the target number of generations. The management process asks for a decision and passes the time at which the real key was enabled for writing, the current time and the number of generations in production. There are three decisions, returned together with the deadline.

| Decision | Condition |
|---|---|
| Stop writing | The expiry was reached. Every Engine refuses new encryptions from the ExpiresAt of the ledger row on, and the management process switches to the next generation at once |
| Prepare a switch | The time left until the expiry is no longer than the time needed for the preparation |
| Continue | Neither of the above |

When the number of generations in production exceeds the target, the policy also reports, separately from the decision, that old generations need to be migrated. Records that cannot be true, such as an evaluation before the key was enabled, are an error.

#### Who decides and who carries it out

| Party | Contract |
|---|---|
| RotationPolicy of the operational extension | Takes the configuration and the operating state and returns the decision to continue, prepare a switch or stop writing. Offers an API for decisions and support of generation switches that external processes can call |
| External key management system and management jobs | Generate new keys, confirm the distribution to all readers, switch the current generation and audit. They switch atomically on the condition of the key set and the Revision before the change, and treat duplicate requests as idempotent |
| Synchronization and Engine | Before encryption, check the expiry, the revocation state and the Key Lease (§6.5) of the generation that the synchronized current pointer refers to. An application never advances a generation on its own |
| Dedicated batch | Performs the migration of §6.4 asynchronously to the usual switch of the write target. Monitors the remaining count, failures and retries |

### 6.2 Management ledger and least privilege

The contract stays the same when the static ledger of §4 moves to a management store. A real key ID is permanently bound to a format and a real key. There is one current pointer per key set, and it points only to an existing generation. The Revision never goes backwards, whether by a restart, a restoration or a rollback. The status of a generation belongs to one key set: to revoke a real key, the administrator applies the revocation to every key set that names it.

```sql
-- The mapping in the table of contrib/postgres. §6.5 describes the columns status and expires_at
CREATE TABLE encryption_key_versions (
    key_name text NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 4294967295),
    key_id text NOT NULL,
    PRIMARY KEY (key_name, version),
    UNIQUE (key_name, key_id)
    -- ...
);
```

| Principal | Permitted |
|---|---|
| Application | Business SQL and authorized cryptographic operations. Direct updates of the management tables are forbidden |
| Metadata reader | Only reading the mapping and the permissions of the key sets it needs |
| Generation management | Appending mappings, switching, managing permissions and auditing. Destroying a key is a separate privilege |
| Migration worker | Scanning the given columns and updating them conditionally. Changing the ledger is forbidden |

The guarantees assume that the management store is neither tampered with nor rolled back. A process that can write to the management store directly is inside that trust boundary. The privilege to fetch keys is separate from the privilege to read the database. Caches are separated by source and real key ID, and the permission is checked every time.

In a configuration where a key management service wraps the real keys, the user decides where the wrapped real keys (encrypted by the KMS) are stored. As one such place, contrib/postgres provides the table encryption_wrapped_keys and WrappedKeyStore. Its use is optional: any function that returns the wrapped real key for a real key ID can replace it with another store. The wrapped real key is the only copy of the real key, so this table guarantees the following.

| Guarantee | Mechanism |
|---|---|
| A stored wrapped real key is neither overwritten nor deleted | Rows can only be added. Triggers refuse every UPDATE and DELETE |
| The wrapped real key from before a rewrap is not lost | The result of a rewrap is added as a row with the next number for the same real key ID. A read returns the row with the highest number; the earlier rows remain |
| Another real key is not registered as the first one for a real key ID that is already registered | The first addition succeeds only for a real key ID without rows |
| Adding the result of a rewrap does not skip a change by another administrator | The addition succeeds only if the content of the latest row matches what the caller specified. A number that is not consecutive is refused |

WrappedKeyStore does not interpret the content and does not call the key management service. A wrapped real key cannot be decrypted without the key management service, so it can be placed in the same database as the business data.

### 6.3 Switch the write target first

Assume a target of 3 generations and 10 million values of v1 to migrate.

| Stage | Writes | Readable generations | What to check |
|---|---|---|---|
| Preparation | v3 | v1 to v4 | Distribute v4 to all readers and rollback targets |
| Switch | v3 → v4 | v1 to v4 | Confirm that the old writers are drained |
| Migration | v4 | v1 to v4 | Migrate v1 to v4. Give priority to ordinary writes |
| Cleanup | v4 | v2 to v4 | Remove v1 from the ordinary path after the conditions of §6.4 are met |

A rollback also needs a new Revision and a valid permission. Decryption with v4 stays permitted. A batch fixes its targets and its destination, and stops and plans again when a rollback or the introduction of the next generation changes the current state. Do not go back to an expired v3.

### 6.4 External evidence for retiring an old key

The library converts one value. Listing all storage locations, protecting against concurrent updates and persisting the results is the task of the operators.

| Decision | Required evidence | Permitted operation |
|---|---|---|
| Candidate check (Index Check) | Check the number of remaining headers of the old generation and the unprocessed conflicts. Scan the headers if there is no index | Judging the progress after writing stopped. The decryption permission stays |
| Retirement from the ordinary path (Full Verification) | All three conditions below are confirmed | Remove the ordinary decryption permission and move the key to storage for restoration |
| Irreversible destruction | Confirm again that the result of the inspection is still valid and that the key is not needed for aliases, other environments, stored backups or point-in-time recovery | Destroy only with the approval of an operator with a separate privilege |

Not every ordinary switch authenticates all values. One inspection can cover several generations that are to be retired. A full inspection uses a consistent snapshot or a procedure that misses no update. If a primary key moved during the scan, an old writer returned, or a restoration or a rollback invalidated the evidence, inspect again.

Put the retirement on hold if any one of the following is not confirmed.

1. For all key sets and aliases that share the real key, all storage locations, including all tables, columns, shards, queues and files, are registered in the inventory of the operators, and it is confirmed that writing with the old generation stopped and unfinished operations are drained.
2. All non-NULL values in scope are authenticated, and the remaining values of the old generation, the unresolved conflicts, the decryption failures and the ranges not scanned are zero. The replication to the replicas is confirmed as well.
3. The keys for old backups and point-in-time recovery are stored in isolation, and it was tested that data can be re-encrypted in a restored environment before it returns to service.

Each user reports the scope covered, the Scope, the generation, the time of the inspection and the remaining count. The operators map these to real keys and collect the evidence. Put the retirement on hold if an unregistered use is suspected or the report of another user is missing.

Monitor the count per generation, the classes of failures, the processing speed and the delay of fetching. Do not record keys, plaintexts or ciphertexts. Automatic retirement and destruction are outside the library.

### 6.5 Synchronization of keys and permission to use them (Polling + Key Lease)

**Dynamic synchronization:** All writers fetch the management information of the keys periodically. The Key Lease limits until when a key may be used. The same rules apply to API servers, workers and migration batches. Whether decryption is permitted is decided by a separate key policy.

A snapshot of the management store is fetched in the background directly from the authoritative store, and the ordinary path uses the published state. The local state is never a reason to extend a deadline. Decryption looks up the permission by set name and generation. Apart from the write expiry, the freshness of a read permission is also limited to lease_duration from the start of the query, and Encrypt, Decrypt, NeedsRotation and Reencrypt stop with managed.ErrLeaseExpired when that deadline is reached until the permission is confirmed again. A revocation of writing only does not block reading. A change of a read permission also advances the Revision.

The KeyMetadataStore inside managed returns together, per key set, the Revision, the KeyMetadata of each generation, of which at most one is the current one, and, if the administrator set it, a shorter lease. reseal.Engine provides no API to replace StaticConfig. The management side reads the write permission from the authoritative store in a consistent state. The KeyProvider of §4 is responsible for key material. The business database and the management store may be different DBMSs. The condition is that all writers of the same key set follow a common permission state.

| Management store | How to fetch and what to note |
|---|---|
| PostgreSQL (contrib/postgres) | Send a short SELECT to the primary |
| Another database or service | The user implements KeyMetadataStore. Read from the authoritative store, not from a replica or an earlier snapshot, and only committed changes. The store increases the Revision with every change |

This common contract brings no dependency on the business database into the Core.

#### Management tables in PostgreSQL

The KeyStore of contrib/postgres reads, in one SELECT statement, the table of key sets encryption_key_sets (set name, Revision, seconds of a shortened lease) and the table of generations encryption_key_versions (set name, generation, real key ID, status, encryption expiry). Because it reads with one statement, the returned state is one snapshot. The KeyStore does not write to the tables.

| Rule | How it is achieved |
|---|---|
| The Revision increases whenever a row of a key set changes | A trigger increases the Revision by 1 when a generation row is added or changed and when the seconds of the lease change. An UPDATE that changes no value does not increase it |
| The Revision does not go backwards | Triggers refuse an UPDATE to a smaller Revision, a DELETE of a key set and TRUNCATE |
| The mapping of generations to real keys does not change | Triggers refuse an UPDATE of the set name, the generation or the real key ID of a generation row and a DELETE of a generation row. To retire a generation, an administrator sets its status to disabled. Every change between the three statuses is allowed |
| A set has at most one current generation | A partial unique index on the rows whose status is current |
| The current generation has an encryption expiry, and no status is unknown | A CHECK constraint |
| The response of a standby does not extend the lease | The SELECT statement returns pg_is_in_recovery(), and the KeyStore returns an error if it is true |

An administrator begins the transaction with an UPDATE that increases the Revision by 1 on the condition of the key set name and the expected Revision, and changes the generation rows only if one row was updated. To switch the current generation, the administrator first sets the status of the old generation to decrypt_only in the same transaction.

The role of the KeyStore receives only the SELECT permission on the two tables; only the role of the administrator receives write permission. The triggers prevent mistakes by administrators; they cannot prevent changes by the owner of the tables. After restoring the database to an old state, the administrator sets the Revision of each key set above the highest value the writers have seen; a newly started managed.Engine refuses any Revision below its configured MinRevisions unless NoMinRevisions is set.

#### Startup, periodic fetching and switching

1. At startup, the authoritative store is queried at once to confirm a valid permission at or above the configured MinRevisions floor for each key set (unless NoMinRevisions is set). The real key is resolved at its first use.
2. One Engine synchronizes all its key sets together and shares the result between its bound objects. The periodic runs after the first confirmation have a small random offset (jitter): after a successful query, the wait until the next one is 90% to 100% of poll_interval, and shorter when a lease has to be renewed earlier. Queries for the same key set do not overlap and have a timeout.
3. One query asks for all key sets of the Engine. Only the sets whose permission was obtained are updated. A missing set, a failed fetch, a delayed replica or the result of an old transaction is no reason to extend the lease. An explicit revocation is applied as soon as it is detected.
4. After the preparation for decryption of §6.3, the management side atomically updates the current generation, the real key ID and the permission state on the condition of the key set name and the expected Revision, and increases the Revision. On a conflict, it fetches the authoritative state again. Each writer detects the change with its next successful query. Ordinary encryption makes no external query for synchronization.
5. When a fetch fails, it is retried without extending the deadline. The deadline is checked immediately before encryption even if the synchronization loop has stopped.

#### Local state and the order of a switch

For each key set, the verified state is held as one immutable value, which is replaced as a whole when the result of a query is applied. The management side advances the Revision with every change of a read or write permission, revocation and rollback. Going back from v2 to v1, for example, also increases the Revision. When the Revision reaches the maximum of uint64, the state of that key set can no longer change, so the management side increases the Revision by 1 at a time.

| State received | Handling |
|---|---|
| A Revision older than the current one | Not applied, and the lease is not extended |
| The same Revision with the same permissions | The lease is renewed only if the authoritative store was confirmed again successfully. |
| The same Revision with a contradicting real key or permission | Not applied, and writing stops. The lease is not extended. Writing does not resume until a newer Revision without a contradiction is received. Status shows whether there is a contradiction |
| A new Revision in which a generation of the applied state is missing or points to another real key | Not applied, and writing stops. The lease is not extended. It is recorded as the highest Revision seen, and writing does not resume until a newer Revision without a contradiction is received. To retire a generation, the management side keeps the row and sets its status to disabled |
| A new Revision | It is applied after new encryptions from the old state are stopped, and the highest Revision seen is recorded. |
| Revoked or disabled | Stops without waiting for a key. Writing does not resume until a new permission is confirmed from the management source |

After a new state is applied, the old state does not return even if the new real key cannot be resolved. After waiting for the resolution of the real key, the state is checked again: when the state was replaced while Encrypt or the sealing half of Reencrypt waited, it starts over with the new state, and when that happens three times in one call, it fails with reseal.ErrKeyUnavailable; Decrypt checks that the permission still holds for the same real key.

**Life cycle:** Synchronization has an explicit shutdown. A request to stop refuses new operations and ends the background work and a query in flight. An operation that waits for its real key fails when its wait ends. The completion of a switch is not judged by Seal alone; arguments waiting to be sent, retry queues and unfinished transactions are drained as well.

**Races with encryption:** An atomic exchange of a reference alone cannot stop a goroutine that took the reference before the exchange. After the wait for the real key is over, the current state, the deadline and the permission are checked again under a read lock per key set, and the local Seal runs under that same lock. The side that switches closes the old state under the exclusive side of the same lock. No external I/O takes place under the lock. On the ordinary path with a valid key, no external communication is needed to check for a switch. Arguments that are already encrypted and SQL that is running are managed separately.

#### Loss of communication and what is guaranteed

- With automatic polling, 0 < poll_interval < lease_duration is mandatory. A poll_interval of 0 disables background polling: the application then calls Refresh itself, before the lease expires, to keep using the key set, and the next query happens only with that call. In the example, the interval is 30 seconds and the permission lasts at most 120 seconds. The deadline of a permission is measured from the start of the query to the authoritative store, with the monotonic clock and with the wall clock, whichever reaches it first, and does not exceed the expiry of the key itself or a shorter deadline given by the management source. A delayed response does not extend the permission. Confirm again after the time became unreliable or after a long suspend.
- When a renewal fails, operations continue only within the last valid permission. New encryptions are refused from exactly the deadline on. A restart does not restore a permission. After a failed query, the next attempt waits for a random time between half and all of a delay that starts at 100 milliseconds and doubles with each consecutive failure up to 30 seconds, capped at poll_interval (and shortened earlier when a lease is about to end). For example, if the last confirmation was at 12:00:00 and communication is lost immediately after it, the key cannot be used from 12:02:00 on.
- During **an ordinary switch**, writes of the old generation may be mixed in until all writers have detected the change by polling. The switch is complete once the applied Revision of each writer and the completion of old operations are confirmed. For a writer that does not respond, confirm that it is stopped or isolated. A successful update of the management table alone does not retire the old key.
- For **an emergency revocation**, disable the permission in every key set of the authoritative store that names the real key and advance the Revision of each. Even in normal operation, detection is delayed until the next query. While communication is lost, the old key may be used for at most the rest of the lease. If writing must be blocked immediately, block the old path at the database and stop or check existing sessions and unfinished transactions. The lease does not control until when a ciphertext that was already created can be committed.
- Monitor the time since the last confirmation, the applied Revision, the time a switch takes, the number of stops because of an expired deadline and the number of writers that have not converged. Do not record key material or the values to encrypt.

### 6.6 AWS integration

- **Simple configuration on AWS:** Fetch an application key protected by Secrets Manager or a similar service at startup. This avoids communication with KMS at every database access, but a long-lived key exists in the process.
- **Wrapping the real keys with KMS:** Use the KeyProvider of the separate module contrib/awskms. Only the wrapped real key that KMS generated and encrypted is stored; the plaintext real key is not. The user decides where it is stored. The KeyProvider reads the wrapped real key per real key ID, obtains the real key with Decrypt of KMS and keeps it in memory only for the cache period (5 minutes by default). KMS is called once per real key ID and cache period, not in proportion to the number of values. The storage format v1 and the Key Lease do not change.

  | Guarantee | Mechanism |
  |---|---|
  | A wrapped real key cannot be swapped into the place of another real key ID | The EncryptionContext contains the real key ID as reseal:key_id. KMS refuses a decryption with a real key ID other than the one at generation |
  | A real key wrapped with a KMS key that is not permitted is not used | The Decrypt request specifies the KMS key |
  | Disabling a KMS key reaches all processes | The cache period counts from the time before the request to KMS is sent. The KeyProvider does not hand out a real key past the period, and it is erased from memory if KMS refuses. The period is judged when the key is handed to the Engine, not again before Seal |
  | Requests do not pile up while KMS fails | Simultaneous requests for the same real key ID are combined into one. For 1 second after a failure, a failure is returned without calling KMS |
  | Callers that give up do not keep a real key from being obtained or a failure from being noticed | The combined request runs independently of the contexts of its callers, with a time limit of its own (10 seconds by default, at most the cache period or, without a cache, the time a key may be used for). Its result goes to the remaining callers and the cache; a request that returns an error because of the limit is a failure |
  | The plaintext real key does not reach the administrator's machine | GenerateDataKeyWithoutPlaintext is used to generate a real key |
  | The KeyProvider does not return the content of an AWS error | A failure is returned as awskms.ErrUnavailable, and the cause is passed only to Config.OnError. GenerateKey and RewrapKey, which an administrator calls, return the error of KMS itself: treat it as sensitive |

  KMS keys and real keys are switched separately. Real keys are switched with the switch of generations of §6.3, which involves re-encrypting the values. A switch of the KMS key does not change the real key, so the ciphertexts of the values and the key generation stay the same.

  | Switch of the KMS key | Procedure |
  |---|---|
  | Rotation by KMS (automatic or by manual instruction) | Nothing to do. The ID of the KMS key does not change and KMS keeps the earlier key material, so existing wrapped real keys can be decrypted as they are |
  | Migration to another KMS key | (1) Configure all processes with the destination as the main KMS key and the source as a "previous KMS key". The KeyProvider requests decryption with the main KMS key and, if that fails, again with the previous KMS keys. (2) An administrator rewraps the wrapped real keys one by one with ReEncrypt of KMS and replaces them in the store. The plaintext real key does not leave KMS. (3) After all are replaced, remove the source from the configuration |

## 7. Searching

The library offers no search over encrypted values. Every encryption of the same plaintext gives another ciphertext, so stored values cannot be compared for equality. Search SQL, indexes and paging are the responsibility of the storage.

## 8. Verification

| Part of the Core | What the tests check |
|---|---|
| Format and encryption | The AAD bytes of §3 match (header and AAD for the generations 1, 256, 0x01020304 and 0xFFFFFFFF), fixed ciphertexts that were generated independently are decrypted, empty values, arbitrary bytes and values at the limit make the round trip, one byte too many and truncation are refused. Changes of the header, the tag and the Scope are detected, and the decoder is fuzzed |
| Static management of generations | Key generations 1 and 2 coexist; decryption continues just before, exactly at and after the encryption expiry and after a restart past it; duplicates within one configuration are refused; no new encryption uses the old key; the old key can be removed after re-encryption; restoration is tested |
| Public API | Conformance to the local types of §5, compatibility with existing ciphertexts, and concurrent use under the race detector |

The Core runs without a management service, and test data that shows that past ciphertexts can be decrypted is maintained for every release. Only test keys are used, and production keys are not recorded.

The tests also cover that changing the ledger input after construction does not change the selection, a read-only configuration, several Scopes that use the same real key, and an expiry while waiting in Resolve. The inspection of the history of old generations is tested on the deployment side. Tests of the expiry boundary replace a private clock held per Engine; neither the public API nor any package variable exposes a clock.

The library is verified with the following methods.

| Method | What it covers |
|---|---|
| Fuzzing | For any input, the decoder and the four operations do not panic, return a partial plaintext or change the input. For any sequence of steps, the Engine of managed and the KeyProvider of contrib/awskms keep their rules for generations, leases and cache periods |
| Exhaustive comparison with a reference model | For all combinations of a ledger with two generations, the results and the error classes of NewStatic and the four operations match a specification written independently |
| Property-based tests | The encoding of the AAD is injective; the header makes the round trip |
| Mutation tests | The tests detect implementations in which one place is broken, such as the second check of the expiry, the AAD or the check of a length |
| Static analysis | go vet, staticcheck, golangci-lint, govulncheck, and a limit for the complexity of a function |
| Quint model (spec/lease.qnt) | For the Engine of managed together with a management store, across delayed and failed queries, responses with an old Revision, and switches and revocations during a wait: no Seal in a state that is not applied or does not permit encryption; no Seal once the lease period or more has passed since the store was read; the applied Revision does not go backwards; a Revision that contradicts the applied state is not applied, and there is no Seal until a newer Revision arrives; likewise no Seal after the applied Revision was returned with different content. The state the Engine reads first has nothing to be compared with, so it is applied as it is. It is also checked that a model without the second check after a wait, a model that counts the lease from the response, a model that applies an old Revision and a model that does not record a refused Revision are found to violate this |
| Quint model (spec/managed.qnt) | Checks the Engine of managed for two processes that write one key set with two real keys. Across delayed and failed queries, responses with an old Revision, restarts of a process and switches of the real key while a writer waits for its key: the real key used for Seal is the one of the state the Seal happens in; no Seal in a state that is not applied or does not permit encryption; no Seal after the lease period has passed since the start of the query that confirmed the applied state; no Seal when the wall clock is at or after the encryption expiry of that state. Further configurations add a second key set that shares the real keys, a wall clock that is set back and an encryption expiry that is reached. All reachable states of small configurations are explored, and larger configurations are simulated. It is also checked that a model without the second check before Seal, a model whose second check leaves out the encryption expiry, a model that keeps the resolved real key after a switch, a model that counts the lease from the response and a model whose lease ends on the wall clock alone are found to violate this |
| Quint model (spec/keyperiod.qnt) | A provider that gives out a real key for a period after a key management service allowed it does not give it out a period or more after it was withdrawn. It is also checked that a model that uses late answers and a model that counts the period from the answer are found to violate this |
| Model-based tests (spec/lease.qnt, spec/managed.qnt and managed.Engine) | The Engine executes traces of the model produced by Quint one step at a time, with a management store, a clock and a KeyProvider that the test controls. After each step, the state of the Engine (the applied Revision, the highest Revision seen, the deadline of the lease, whether there is a contradiction, the progress of the query and the writers) matches the state of the model; encryption succeeds in a step in which the model performs a Seal and does not succeed in a step in which the model aborts. Traces of spec/managed.qnt are replayed on two Engines in the same way. Fixed traces are kept in the repository, and CI also generates and replays new traces every time |
| Quint model (spec/seal.qnt) | For several writers, there is no Seal at or after the expiry, even if time passes and operations are interrupted between the check of the expiry, the resolution of the key and Seal. It is also checked that a model without the second check of the expiry before Seal is found to violate this |
| Linearizability | The results of concurrent calls of Encrypt and Refresh of managed can be explained by one order of the calls |

### Tests of managed and contrib

The tests of the management of generations check the following.

- Just before, exactly at and after the expiry with a fake clock: new encryptions stop, and permitted decryption continues.
- Two administrators who change a key set from the same Revision: only one succeeds. A revocation or an expiry while an encryption waits for its real key: no Seal.

- While v1 and v2 are mixed, both can be read. Writes after the switch use v2. An unknown generation, another key set and a revoked generation are refused.
- In contrib/awskms, fetching a real key again after its eviction from the cache or the end of its cache period, concurrent fetching and a failure of KMS, with a fake clock and a fake KMS.

- An exceeded target number of generations does not change the decision of the RotationPolicy. A value of the newer generation can be read after a rollback.

The tests of key synchronization and the lease check the following.

- Lost communication with a fake clock, just before and exactly at the deadline. A late response, a failure or an old Revision does not extend the deadline. A revocation of reading only, an exceeded write expiry only and a stale read permission are checked separately.
- With both a fake KeyMetadataStore and PostgreSQL, the switch happens at the next successful periodic query even without business SQL.
- A failed first fetch, the range of the jitter, a set missing from a combined fetch, a stopped synchronization loop and a reconnection after the deadline. The number of calls shows that ordinary encryption causes no query.
- Old and repeated answers, an intended rollback and a failure to obtain a real key during a switch. Concurrency tests check that no Seal with the old key starts after the old state is closed.
- The Quint models check that a generation whose revocation was applied is not used again. They do not check that the writers converge: a test checks that an Engine whose lease ended encrypts again after the store recovered. Immediate revocation without blocking from outside is not guaranteed.

## 9. References

- [C2SP XAES-256-GCM](https://c2sp.org/XAES-256-GCM): the scheme, its key derivation and its test vectors
- [Go crypto/cipher](https://pkg.go.dev/crypto/cipher): AEAD
- [AWS KMS GenerateDataKeyWithoutPlaintext](https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKeyWithoutPlaintext.html) / [Encryption context](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html): wrapped real keys and the non-secret authenticated context

- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html): key rotation and the handling of old data
