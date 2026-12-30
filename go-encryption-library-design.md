# go-reseal design document: encryption of values per purpose and key rotation

2026-12-27 | Draft implementation specification of `moznion/go-reseal`. The Go module is `github.com/moznion/go-reseal`, the package name is `reseal`.

## 1. Purpose and order of implementation

The library encrypts byte strings per purpose and keeps old values readable after the keys are renewed. It does not depend on where a value is stored: the caller may use SQL, a cache, a queue or a file. A database column is one typical use. The library does not scan or update the storage.

| Unit | Responsibility | Available |
|---|---|---|
| Core | Scope, Engine, ciphertext format, authentication, static keys of several generations, re-encryption of a single value | MVP |
| managed | Polling, Key Lease, dynamic switching | Later, as an optional feature |
| contrib | Management stores for specific databases and cloud SDKs | Later, as separate modules |
| Application | Persistence of the data, detection of concurrent updates, migration of all values, approval of key deployment and destruction | Outside the library |

Claude Code implements §2 to §4 and the initial tests of §8 first. §5 is a usage example. §6 and §7 are kept as the specification for extensions. The Core takes in no SQL driver, cloud SDK, configuration file parser or synchronization goroutine. Check the Go version and the naming conventions of the user's existing project.

## 2. Public API and what it protects against

The design addresses a leak of the stored data alone and the confusion of ciphertexts between different Scopes. It gives no guarantee about lengths, generations, the swapping of records within one Scope, a rollback to an old value, or a compromised application or key management system. An ID is independent of the name of the storage location, which prevents unintended sharing across purposes and environments.

```go
type Scope struct {
    ID      string
    KeyName string
}

// A type for explanation that shows the method set of *Engine. It is not added to the public types.
type Operations interface {
    Encrypt(context.Context, Scope, []byte) ([]byte, error)
    Decrypt(context.Context, Scope, []byte) ([]byte, error)
    NeedsRotation(context.Context, Scope, []byte) (bool, error)
    Reencrypt(context.Context, Scope, []byte) ([]byte, error)
}
```

NewStatic validates the ledger of §4, the presence of a key source and the permissions, and returns `(*Engine, error)`. It does not fetch key material; keys are resolved per operation. Engine.For(scope) refuses an invalid ID or an unknown key set and returns `(*Cipher, error)`. A bound Cipher offers the same four operations without the Scope argument. When a key is temporarily unavailable, the operation that needs it fails.

```go
// e is an initialized *reseal.Engine. The example does not depend on the storage.
func protect(ctx context.Context, e *reseal.Engine, data []byte) ([]byte, error) {
    c, err := e.For(reseal.Scope{ID: "account.email.v1", KeyName: "pii"})
    if err != nil { return nil, err }
    return c.Encrypt(ctx, data)
}
```

NeedsRotation selects candidates by format and generation; false is no proof of authenticity. Reencrypt authenticates the original value every time, checks the current permission again and encrypts with a new nonce. A caller that has fixed the target generation of a migration compares the result with it before storing, and plans again if a switch happened. To change an ID or a key set, decrypt with the old Scope and encrypt with the new one.

The initial limit for the plaintext of one value is 1 MiB; a v1 ciphertext is at most 1 MiB + 45 B. Lengths are checked before and after decryption and before encryption. An unknown format, an invalid length, an unavailable key, a failed authentication and a cancellation are distinguished, and a value that failed authentication is never treated as plaintext.

Errors are classified by the following sentinel errors, which the caller tests with errors.Is. Cancellation and an exceeded deadline return the standard context.Canceled and context.DeadlineExceeded. An error returned by KeyProvider may contain secret values, so it is neither wrapped nor included in the message.

| Sentinel error | Condition |
|---|---|
| ErrInvalidConfig | NewStatic refused the configuration |
| ErrInvalidScope | The ID or the key set name is invalid, or the key set is not in the ledger |
| ErrInvalidFormat | Unknown format, or generation 0 |
| ErrInvalidLength | The plaintext exceeds the limit, or the length of the ciphertext is impossible for a stored value |
| ErrKeyUnavailable | The key set has no current generation, the generation is not in the ledger, decryption is not permitted, the key could not be resolved, or AES-GCM is not available to the library (GODEBUG=fips140=only) |
| ErrEncryptionExpired | The current generation has reached its encryption expiry |
| ErrAuthenticationFailed | The value cannot be authenticated with the given Scope and generation |

The Core cannot judge whether an ID is right for the business. The trusted application registers a pair of ID and KeyName per purpose and does not let input data choose it. For and the direct calls perform the same validation. NeedsRotation returns whether a known, readable generation differs from the current one. The absence of a current generation, an unknown generation, a generation whose decryption is not permitted and an invalid structure are errors. It performs no authentication, key resolution or check of the encryption expiry.

## 3. Storage format v1

The byte-level rules the implementation follows and the fixed test vectors are collected in FORMAT.md of the repository. This chapter explains the same content together with the reasons for the decisions.

**Decision:** The header is 5 bytes long: the format version and the key generation. The position of the generation is published only for selecting candidates in maintenance. The only scheme is XAES-256-GCM. Its random nonces of 192 bits make a limit on the number of values under one real key unnecessary, so the library does not count them. The header does not name the scheme; another scheme is introduced as a new format version.

| Go byte range | Content | Rule |
|---|---|---|
| [0:1] | Format version | 0x01 in the first edition |
| [1:5] | Key generation | Unsigned 32 bit, big endian. 0 is reserved |
| [5:29] | Nonce | 192 random bits per value |
| [29:] | Output of XAES-256-GCM | Ciphertext of the length of the plaintext, 16-byte authentication tag |

For example, the header of generation 1 is 0100000001 in hex. The whole value is at least 45 bytes long. The Engine builds the header and authenticates all 5 bytes of it as part of the AAD of §3. No unauthenticated header is attached after encryption. The distribution of generations is visible to anyone who can read the database.

#### Byte specification of v1

The Core targets Go 1.25 or later and manages encryption and decryption in one place. It implements XAES-256-GCM as C2SP specifies it, on top of the standard library: AES-CMAC in counter mode derives a key for the value from the 32-byte real key and the first 12 bytes of the nonce, and AES-256-GCM seals the value under that key and the last 12 bytes. The implementation passes the test vectors of C2SP. An unknown format, generation 0 and an invalid length are refused. With GODEBUG=fips140=only the standard library refuses AES-GCM with a nonce it did not generate; the library then returns ErrKeyUnavailable and cannot be used.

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

**Decryption compatibility test:** The following is an example of a ciphertext for the AAD above, a 32-byte key of all zero bytes that is used in tests only, and the plaintext hex `616c696365`. A new encryption uses a random nonce every time and is not required to match this value. Fixed ciphertexts, including the generations 256, 0x01020304 and 0xFFFFFFFF and a multibyte Scope, are generated with Ruby's OpenSSL independently of this implementation and placed in testdata/v1_vectors.json.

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
    CanEncrypt, CanDecrypt bool
    ExpiresAt time.Time // encryption expiry
}

type KeyProvider interface {
    Resolve(ctx context.Context, keyID string) ([32]byte, error)
}
```

- In a static configuration, the only row of a key set whose CanEncrypt is true is the current generation. Keys are resolved by KeyID; an arbitrary AEAD is not accepted. Keys always returns the same secret key for the same ID and an error when the key is missing. Keys must support concurrent calls.
- Decryption uses the generation number, which is not verified yet, only as a hint for the lookup. It looks up the ledger by the pair of key set name and generation, checks CanDecrypt and uses only the corresponding KeyID. A value stays readable after the write expiry as long as CanDecrypt is set. When authentication fails, there is no fallback to another key or to plaintext.
- The mapping (KeyName, Version) → KeyID is append-only. Replacing a key, reusing the number of a retired generation and wrapping around uint32 are forbidden. Plan a migration to a new format before the limit comes close. The same key material uses the same real key ID even under another name. Within its lifetime, an Engine refuses to encrypt with a KeyID that comes with another key than before, and with a key that was used under another KeyID. Between processes and across restarts, operators decrypt a stored value of the current generation before a process begins to write. Test the restoration with the old ledger, the IDs and the keys for restoration matched to each other.

### 4.1 Operating conditions of the static configuration

```go
type StaticConfig struct {
    Metadata []KeyMetadata
    Keys KeyProvider
}
```

NewStatic(cfg StaticConfig) copies the ledger and builds an index by the pair of set name and generation. It refuses an empty ledger, an invalid name, an empty KeyID, generation 0, a duplicate, several write targets in one set and missing Keys. It also refuses a ledger that assigns the same KeyID to several generations of the same key set. A ledger in which different key sets refer to the same KeyID is permitted. A write target requires CanDecrypt and a set ExpiresAt. Initialization succeeds even if ExpiresAt is in the past. While the current time is at or after ExpiresAt, Encrypt and Reencrypt are refused with ErrEncryptionExpired, and Decrypt succeeds if CanDecrypt is true. A process restarted after the expiry can therefore continue to decrypt. ExpiresAt is treated as an absolute wall clock time, and NewStatic strips its monotonic clock reading. The expiry is checked before the key is resolved and immediately before Seal. What is guaranteed is that the expiry was not reached at the last check; the completion of Seal and the storing by the caller happen after it. A wall clock that is set back is not detected. A read-only set is permitted without a current generation, and its Encrypt and Reencrypt fail. For does not fetch key material. Operators compare the ledger with its history to find contradictions with past deployments, such as a reused generation or replaced key material.

The static ledger and the keys are injected at startup. Key material is supplied from a secret management system; no management database, polling or lease is needed. The ledger is a version-controlled configuration that can be rebuilt at a restart, and old generations can be kept for decryption only. Distribute a new key to all readers first, stop and drain the old processes, and then change the write generation. In an emergency, block the use by old processes from outside.

#### Boundary of the permission to use a key

| Time | Action |
|---|---|
| Initialization | Validate the real key for writing, the generation and the expiry of the permission. Writing is impossible with no expiry or a contradiction |
| Start of a conversion | Select one generation and resolve the keys it needs. After waiting, check the permission and the expiry again |
| Immediately before Seal | Check the expiry and the context again, because resolving the key may have waited. On failure, return an error without Seal |
| Decryption | Resolve a permitted past generation with the read permission only |

## 5. Interoperation with external applications

The following is an example of a connection that uses definitions of the user's side. No type or dependency specific to generated code is added to go-reseal. The library can be released on its own with only §2 to §4 and the Core tests of §8.

### Connection contract v1

The user's side declares the following small interface. Neither side imports the other. Only the wiring code of the application refers to both.

```go
type Cipher interface {
    Encrypt(context.Context, []byte) ([]byte, error)
    Decrypt(context.Context, []byte) ([]byte, error)
}

type BindCipher func(id, keyName string) (Cipher, error)
```

The generated code calls BindCipher at initialization with the declared pair of ID and key set name. For email, for example, it passes account.email.v1 and pii. In the following function of the application, gen is the generated package and `reseal` is the package name of `moznion/go-reseal`. The application uses `import "github.com/moznion/go-reseal"`. The return type of the function is written as gen.Cipher so that the Go types match.

```go
// e receives only the pairs that were permitted at deployment.
func bind(e *reseal.Engine) gen.BindCipher {
    if e == nil { return nil }
    return func(id, keyName string) (gen.Cipher, error) {
        c, err := e.For(reseal.Scope{ID: id, KeyName: keyName})
        if err != nil { return nil, err }
        return c, nil
    }
}
```

**Invariants:** For fixes the Scope by value. According to the ledger of its Engine, a Cipher selects the current generation for encryption and the permitted generation the ciphertext refers to for decryption. An empty plaintext is valid. A ciphertext returned on success is not empty. The input slice is neither changed nor retained, and the caller owns the returned buffer. Concurrent use is permitted, and no partial result is returned with an error. Secret values are not logged. The interface alone cannot verify that a custom implementation is correct.

**Switching a static configuration:** An existing Cipher keeps referring to its original Engine. First deploy a configuration that can read the old and the new generation to all readers. Stop accepting work on the old writers and drain running operations, transactions and delayed writes. Rebuild the Engine and what is bound to it with the new write generation, and then accept work again. The SQL does not need to be generated again. Following generations dynamically is offered only with managed.

**Integration test:** Decrypt a value that was encrypted directly with the same Scope on the user's side, and check the opposite direction as well. It fails with another ID or another key set, and succeeds when the storage location of the same ID is renamed. Check that a value written with the old generation can be read while the old and the new key are held, and that it can be read without the old key after re-encryption. The provider maintains the fixed data for decryption. An independent test module on the embedding side pins the versions of both and runs the compatibility test at every update.

## 6. Operational extensions (after the MVP)

The following are management features that the user opts into. Keys are configured through the Go API. The YAML is an example for operators who externalize the configuration; it is not part of the SQL generation settings of the application.

managed is an optional subpackage of the same Go module and shares the internal cryptographic processing with the Core. The Core does not import managed. A bound object of managed refers to the latest state at each call and offers the same four operations as §2. In the application of §5, only the argument type of the binder changes to the type of managed. The internal state of a static Engine is not changed from outside.

### 6.1 Rotation policy of a managed configuration

**The expiry is strictly enforced; the number of uses and the number of generations kept in production are targets.** The number of cache entries, the generations that can be decrypted and the retention period for restoration are managed separately. Eviction from memory does not remove a decryption permission or the history of generations. The following example applies when dynamic synchronization is selected.

#### When to switch keys

**Policy:** An external management process monitors the age and the number of encryptions of each key set and starts a switch in time for whichever limit is reached first. An operator can also start it. target_generations is a target that determines the priority of migrations and does not block the distribution of a new key.

```yaml
keys:
  pii:
    rotation:
      max_age: 90d
      max_encryptions: 1000000000
      target_generations: 3
    synchronization:
      poll_interval: 30s
      lease_duration: 120s
```

The synchronization defaults are 30 seconds for poll_interval and 120 seconds for lease_duration. The other numbers are operating examples. 90d is defined as 90 × 24 hours. The age, the count and the number of generations must be positive. A temporary excess of generations is no reason to stop the introduction of a safe new key. The configuration file holds only the policy; the current generation, the time the use began and the number of encryptions are persisted in the management system.

| Trigger | Decision and action |
|---|---|
| Age | Counted from the UTC time at which the real key was first enabled for writing. A restart or a rollback does not change the starting point. New encryptions at or after the expiry are refused |
| Number of uses | A number the administrator plans, added up over all processes and all columns that use the same real key. Neither the Core nor managed counts encryptions or refuses one because of it: the management process supplies the number. A configuration with a number above 2^32 is refused, and one without a number judges only the age |
| Manual instruction | A planned migration brings the usual distribution and switching procedure forward. When a leak is suspected, order the revocation at once, isolate old writers if necessary (§6.5) and switch to a safe new key immediately. Old data is handled by the incident response procedure |

The management process compares the shorter of the remaining time and "remaining planned encryptions ÷ expected peak encryptions per second" with the time needed for distribution, the necessary cleanup of old generations, verification and retries. It starts the preparation with a margin and monitors the expiry and the number of encryptions. A forecast only indicates when to start preparing. At 1,000 encryptions per second, for example, one billion is reached in about 11.6 days, so a 90-day cycle is too long.

RotationPolicy of managed takes as its configuration the maximum age, the maximum number of encryptions, the time needed to prepare a switch and the target number of generations. The management process asks for a decision and passes the time at which the real key was enabled for writing, the number of encryptions recorded so far, the expected maximum rate of encryption and the number of generations in production. There are three decisions, returned together with the reason, the deadline and the remaining planned encryptions.

| Decision | Condition |
|---|---|
| Stop writing | The expiry was reached, or the planned number of encryptions was reached or exceeded. The management process switches to the next generation at once |
| Prepare a switch | The time left until the expiry, or until the planned number is reached at the maximum rate, is no longer than the time needed for the preparation |
| Continue | Neither of the above |

What happens after "stop writing" depends on the reason. If the expiry was reached, every Engine refuses new encryptions. If the planned number was reached, the writers continue to encrypt until the switch reaches them.

When the number of generations in production exceeds the target, the policy also reports, separately from the decision, that old generations need to be migrated. Records that cannot be true, such as an evaluation before the key was enabled, are an error. More encryptions than planned are not: the decision is then to stop writing.

#### Who decides and who carries it out

| Party | Contract |
|---|---|
| RotationPolicy of the operational extension | Takes the configuration and the operating state and returns the decision to continue, prepare a switch or stop writing, with the reason. Offers an API for decisions and support of generation switches that external processes can call |
| External key management system and management jobs | Generate new keys, confirm the distribution to all readers, switch the current generation and audit. They switch atomically on the condition of the key set and the Revision before the change, and treat duplicate requests as idempotent |
| Synchronization and Engine | Before encryption, check the expiry, the revocation state and the Key Lease (§6.5) of the generation that the synchronized current pointer refers to. An application never advances a generation on its own |
| Dedicated batch | Performs the migration of §6.4 asynchronously to the usual switch of the write target. Monitors the remaining count, failures and retries |

### 6.2 Management ledger and least privilege

The contract stays the same when the static ledger of §4 moves to a management store. A real key ID is permanently bound to a format and a real key. There is one current pointer per key set, and it points only to an existing generation. The Revision never goes backwards, whether by a restart, a restoration or a rollback. The revocation of a real key applies to all its aliases.

```sql
-- PostgreSQL example of the mapping table. Changeable permissions and the current pointer are managed separately
CREATE TABLE encryption_key_versions (
    key_name text NOT NULL,
    key_version bigint NOT NULL CHECK (key_version BETWEEN 1 AND 4294967295),
    key_id text NOT NULL,
    PRIMARY KEY (key_name, key_version)
);
```

| Principal | Permitted |
|---|---|
| Application | Business SQL and authorized cryptographic operations. Direct updates of the management tables are forbidden |
| Metadata reader | Only reading the mapping and the permissions of the key sets it needs |
| Generation management | Appending mappings, switching, managing permissions and auditing. Destroying a key is a separate privilege |
| Migration worker | Scanning the given columns and updating them conditionally. Changing the ledger is forbidden |

The guarantees assume that the management store is neither tampered with nor rolled back. With SQLite, a process that can write to the file directly is inside that trust boundary. If arbitrary updates must be prevented, separate the OS privileges and go through another process. The privilege to fetch keys is separate from the privilege to read the database. Caches are separated by source and real key ID, and the permission is checked every time.

In a configuration where a key management service wraps the real keys, the user decides where the wrapped real keys (encrypted real keys) are stored. As one such place, each contrib module provides the table encryption_wrapped_keys and WrappedKeyStore. Its use is optional: any function that returns the encrypted real key for a real key ID can replace it with another store. The encrypted real key is the only copy of the real key, so this table guarantees the following.

| Guarantee | Mechanism |
|---|---|
| A stored encrypted real key is neither overwritten nor deleted | Rows can only be added. Triggers refuse every UPDATE and DELETE |
| The encrypted real key from before a rewrap is not lost | The result of a rewrap is added as a row with the next number for the same real key ID. A read returns the row with the highest number; the earlier rows remain |
| Another real key is not registered as the first one for a real key ID that is already registered | The first addition succeeds only for a real key ID without rows |
| Adding the result of a rewrap does not skip a change by another administrator | The addition succeeds only if the content of the latest row matches what the caller specified. A number that is not consecutive is refused |

WrappedKeyStore does not interpret the content and does not call the key management service. An encrypted real key cannot be decrypted without the key management service, so it can be placed in the same database as the business data.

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

Monitor the count per generation, the classes of failures, the processing speed and the delay of fetching. Do not record keys, plaintexts or ciphertexts. Automatic retirement and destruction are outside the MVP.

### 6.5 Synchronization of keys and permission to use them (Polling + Key Lease)

**First version of dynamic synchronization:** All writers fetch the management information of the keys periodically. The Key Lease limits until when a key may be used. The same rules apply to API servers, workers and migration batches. Whether decryption is permitted is decided by a separate key policy.

A snapshot of the management store is fetched in the background directly from the authoritative store, and the ordinary path uses the published state. The local state is never a reason to extend a deadline. Decryption looks up the permission by set name and generation. Apart from the write expiry, the freshness of a read permission is also limited to lease_duration from the start of the query, and reading stops when that deadline is reached until the permission is confirmed again. A revocation of writing only does not block reading. A change of a read permission also advances the Revision.

The KeyMetadataStore inside managed returns the Revision, the current generation, and the KeyMetadata and permission deadline of each generation together per key set. No API to replace StaticConfig is added. The management side reads the write permission from the authoritative store in a consistent state. The KeyProvider of §4 is responsible for key material. The business database and the management store may be different DBMSs. The condition is that all writers of the same real key follow a common permission state.

| Management store | How to fetch and what to note |
|---|---|
| PostgreSQL (first reference implementation) | Send a short SELECT to the primary. No permanently connected subscription session is needed |
| MySQL | Use an autocommit SELECT on the Primary, independent of the business transactions. Do not reuse an earlier snapshot |
| SQLite | Start a new read every time and close it promptly. If several instances with separate files use the same real key, manage the metadata in a shared store |

This common contract brings no dependency on the business database into the Core.

#### Management tables in PostgreSQL

The KeyStore of contrib/postgres reads, in one SELECT statement, the table of key sets encryption_key_sets (set name, Revision, seconds of a shortened lease) and the table of generations encryption_key_versions (set name, generation, real key ID, permissions to encrypt and decrypt, encryption expiry). Because it reads with one statement, the returned state is one snapshot. The KeyStore does not write to the tables.

| Rule | How it is achieved |
|---|---|
| The Revision increases whenever a row of a key set changes | A trigger increases the Revision by 1 when a generation row is added or changed and when the seconds of the lease change. An UPDATE that changes no value does not increase it |
| The Revision does not go backwards | Triggers refuse an UPDATE to a smaller Revision, a DELETE of a key set and TRUNCATE |
| The mapping of generations to real keys does not change | Triggers refuse an UPDATE of the set name, the generation or the real key ID of a generation row and a DELETE of a generation row. To retire a generation, an administrator removes both permissions |
| A set has at most one current generation | A partial unique index on the rows whose can_encrypt is true |
| The current generation can decrypt and has an encryption expiry | A CHECK constraint |
| The response of a standby does not extend the lease | The SELECT statement returns pg_is_in_recovery(), and the KeyStore returns an error if it is true |

An administrator begins the transaction with an UPDATE that increases the Revision by 1 on the condition of the key set name and the expected Revision, and changes the generation rows only if one row was updated. To switch the current generation, the administrator first removes can_encrypt of the old generation in the same transaction.

The role of the KeyStore receives only the SELECT permission on the two tables; only the role of the administrator receives write permission. The triggers prevent mistakes by administrators; they cannot prevent changes by the owner of the tables. After restoring the database to an old state, the administrator sets the Revision of each key set above the highest value the writers have seen.

#### Management tables in MySQL

The KeyStore of contrib/mysql reads the same two tables as PostgreSQL in one SELECT statement. The rules are the same as for the management tables in PostgreSQL; the following differs in how they are achieved.

| Rule | How it is achieved |
|---|---|
| A collation does not make two key set names or real key IDs equal | Both are stored as VARBINARY(255). Names longer than 255 bytes are not supported |
| A set has at most one current generation | A unique index on a generated column that holds the key set name only in rows whose can_encrypt is 1 |
| The encryption expiry does not change with the time zone | It is stored in UTC as DATETIME(6) and read as microseconds since 1970 |
| The response of a replica does not extend the lease | The SELECT statement returns read_only, super_read_only and innodb_read_only, and the KeyStore returns an error if any of them is enabled. Replicas are operated with read_only enabled |
| An earlier snapshot is not reused | The SELECT statement returns autocommit of the connection, and the KeyStore returns an error if it is disabled |
| Uncommitted changes are not read | The SELECT statement returns the isolation level of the connection, and the KeyStore returns an error unless it is READ COMMITTED, REPEATABLE READ or SERIALIZABLE |
| The Revision does not go backwards | Triggers refuse an UPDATE to a smaller Revision and a DELETE of a key set. TRUNCATE fires no trigger, so the account of the administrator does not receive the DROP permission on the table of generations |

#### Management tables in SQLite

The KeyStore of contrib/sqlite reads the same two tables as PostgreSQL in one SELECT statement and ends the read before it returns. The tables are placed in a dedicated file, not in the business database. The rules are the same as for the management tables in PostgreSQL; the following differs in how they are achieved.

| Rule | How it is achieved |
|---|---|
| The encryption expiry does not change with the time zone | It is stored as an integer of microseconds since 1970 (UTC) |
| The rules do not depend on the settings of the administrator's connection | Foreign key checks and the delete triggers of a replacement can be disabled by settings of a connection. Therefore triggers that run before a row is written check that the parent key set exists and refuse the reinsertion of a key set, the assignment of another real key to a generation and a second current generation |
| The type of a value does not change | The tables are defined as STRICT |
| Uncommitted changes are not read | On the connection that reads the key sets, the KeyStore first executes a PRAGMA statement to read the read_uncommitted setting; if it is enabled, it returns an error without reading the key sets on that connection. In shared cache mode, a connection with this setting can read uncommitted changes of another connection in the same process |
| A statement that conflicts with a row of another key set cannot be written | The tables are defined as WITHOUT ROWID. With a rowid, a statement with OR REPLACE could delete a row of another key set through a conflict of the rowid |

#### Startup, periodic fetching and switching

1. At startup, query the authoritative store at once and confirm a valid permission and key.
2. The synchronization is shared within the process per management source. The periodic runs after the first confirmation have a small random offset (jitter); for example, the interval to the next start is spread over 90 to 100% of the configured value. Queries for the same key set do not overlap and have a timeout.
3. A store that supports it may fetch several key sets at once. Only the sets whose permission was obtained are updated. A missing set, a failed fetch, a delayed replica or the result of an old transaction is no reason to extend the lease. An explicit revocation is applied as soon as it is detected.
4. After the preparation for decryption of §6.3, the management side atomically updates the current generation, the real key ID and the permission state on the condition of the key set name and the expected Revision, and increases the Revision. On a conflict, it fetches the authoritative state again. Each writer detects the change with its next successful query. Ordinary encryption makes no external query for synchronization.
5. When a fetch fails, retry without extending the deadline. The deadline is checked immediately before encryption even if the synchronization loop has stopped.

#### Local state and the order of a switch

For each key set, the verified state is held as one immutable value, which is replaced as a whole when the result of a query is applied. The management side advances the Revision with every change of a read or write permission, revocation and rollback. Going back from v2 to v1, for example, also increases the Revision. When the Revision reaches the maximum of uint64, the state of that key set can no longer change, so the management side increases the Revision by 1 at a time.

| State received | Handling |
|---|---|
| A Revision older than the current one | Not applied, and the lease is not extended |
| The same Revision with the same permissions | The lease is renewed only if the authoritative store was confirmed again successfully. |
| The same Revision with a contradicting real key or permission | Not applied, and writing stops. The lease is not extended. Writing does not resume until a newer Revision without a contradiction is received. Status shows whether there is a contradiction |
| A new Revision in which a generation of the applied state is missing or points to another real key | Not applied, and writing stops. The lease is not extended. It is recorded as the highest Revision seen, and writing does not resume until a newer Revision without a contradiction is received. To retire a generation, the management side keeps the row and removes its permissions |
| A new Revision | It is applied after new encryptions from the old state are stopped, and the highest Revision seen is recorded. |
| Revoked or disabled | Stops without waiting for a key. Writing does not resume until a new permission is confirmed from the management source |

After a new state is applied, the old state does not return even if the new real key cannot be resolved. After waiting for the resolution of the real key, check again that the state has not changed.

**Life cycle:** Synchronization has an explicit shutdown. A request to stop closes new operations, releases the waiters and ends the background work. The completion of a switch is not judged by Seal alone; arguments waiting to be sent, retry queues and unfinished transactions are drained as well.

**Races with encryption:** An atomic exchange of a reference alone cannot stop a goroutine that took the reference before the exchange. After the wait for the real key is over, check the current state, the deadline and the permission again under a read lock per key set and finish the local Seal. The side that switches closes the old state under the exclusive side of the same lock. No external I/O takes place under the lock. On the ordinary path with a valid key, no external communication is needed to check for a switch. Arguments that are already encrypted and SQL that is running are managed separately.

#### Loss of communication and what is guaranteed

- 0 < poll_interval < lease_duration is mandatory. In the example, the interval is 30 seconds and the permission lasts at most 120 seconds. The deadline of a permission is measured with the monotonic clock from the start of the query to the authoritative store and does not exceed the expiry of the key itself or a shorter deadline given by the management source. A delayed response does not extend the permission. Confirm again after the time became unreliable or after a long suspend.
- When a renewal fails, continue only within the last valid permission. New encryptions are refused from exactly the deadline on. A restart does not restore a permission. After a failed query, query again after waits that grow from 100 milliseconds to poll_interval. For example, if the last confirmation was at 12:00:00 and communication is lost immediately after it, the key cannot be used from 12:02:00 on.
- During **an ordinary switch**, writes of the old generation may be mixed in until all writers have detected the change by polling. The switch is complete once the applied Revision of each writer and the completion of old operations are confirmed. For a writer that does not respond, confirm that it is stopped or isolated. A successful update of the management table alone does not retire the old key.
- For **an emergency revocation**, disable the permission in the authoritative store and advance the Revision. Even in normal operation, detection is delayed until the next query. While communication is lost, the old key may be used for at most the rest of the lease. If writing must be blocked immediately, block the old path at the database and stop or check existing sessions and unfinished transactions. The lease does not control until when a ciphertext that was already created can be committed.
- Monitor the time since the last confirmation, the applied Revision, the time a switch takes, the number of stops because of an expired deadline and the number of writers that have not converged. Do not record key material or the values to encrypt.

#### Push notifications

If a KeyNotifier is set as the Notifier of EngineConfig, the KeyStore is queried when a change of a key set is notified, without waiting for the next poll. The Notifier is optional and requires PollInterval.

- A notification only makes the query of the KeyStore earlier; it is not used to apply a state or to extend a lease. The result of the query is handled by the same rules as the result of a periodic confirmation.
- Periodic confirmation and the check of deadlines continue when notifications are duplicated, lost or stopped.
- The query starts 50 to 100 milliseconds after a notification. Notifications that arrive in this time are combined into one query. The wait also spreads the queries of several processes that were notified at the same time.
- A notification only makes a query earlier, never later. If a periodic confirmation planned before the notification comes first, the query starts at that time.
- While queries fail, a notification does not make the next query earlier. The query starts after the wait that follows the failure. Continued notifications do not increase the queries to a management store that is failing.
- A KeyNotifier notifies once whenever it starts a subscription, because changes before the start of the subscription are not notified.
- When a subscription ends, a new one is started. The wait grows from 100 milliseconds to PollInterval and returns to 100 milliseconds after a subscription lasted at least PollInterval. Subscriptions that repeatedly break right after they start do not increase the queries through their initial notifications.
- Close ends the subscription.

Implementations that use PostgreSQL LISTEN / NOTIFY or Redis Pub/Sub are placed outside the core and managed.

contrib/postgres provides the trigger that sends the notifications and the channel name, and the Notifier of the separate module contrib/postgres/pgxnotifier receives them with LISTEN of PostgreSQL. LISTEN needs a pgx/v5 connection, so the Notifier is in a separate module. contrib/postgres itself uses only database/sql and does not require pgx.

- A statement-level trigger is added to the table of key sets. When a statement that adds or updates rows of key sets is committed, a notification is sent to the channel `reseal_key_sets`. A change of a generation increases the Revision of the key set, so it is notified as well. A change that is rolled back is not notified.
- A notification has no payload. It contains neither key set names nor real key IDs.
- The Notifier uses one dedicated connection per Engine. The connection goes to the primary. A standby refuses LISTEN.
- If no notification arrives for 30 seconds, it is checked whether the connection responds. If it does not, the subscription ends and the Engine starts a new one.

### 6.6 AWS integration

- **Simple configuration on AWS:** Fetch an application key protected by Secrets Manager or a similar service at startup. This avoids communication with KMS at every database access, but a long-lived key exists in the process.
- **Wrapping the real keys with KMS:** Use the KeyProvider of the separate module contrib/awskms. Only the real key that KMS generated and encrypted (the encrypted real key) is stored; the plaintext real key is not. The user decides where it is stored. The KeyProvider reads the encrypted real key per real key ID, obtains the real key with Decrypt of KMS and keeps it in memory only for the cache period (5 minutes by default). KMS is called once per real key ID and cache period, not in proportion to the number of values. The storage format v1 and the Key Lease do not change.

  | Guarantee | Mechanism |
  |---|---|
  | An encrypted real key cannot be swapped into the place of another real key ID | The EncryptionContext contains the real key ID as reseal:key_id. KMS refuses a decryption with a real key ID other than the one at generation |
  | A real key wrapped with a KMS key that is not permitted is not used | The Decrypt request specifies the KMS key |
  | Disabling a KMS key reaches all processes | The cache period counts from the time before the request to KMS is sent. The KeyProvider does not hand out a real key past the period, and it is erased from memory if KMS refuses. The period is judged when the key is handed to the Engine, not again before Seal |
  | Requests do not pile up while KMS fails | Simultaneous requests for the same real key ID are combined into one. For 1 second after a failure, a failure is returned without calling KMS |
  | The plaintext real key does not reach the administrator's machine | GenerateDataKeyWithoutPlaintext is used to generate a real key |
  | The content of an AWS error does not leave the module | A failure is returned as a single kind of error, and the cause is passed only to the destination the user configured |

  KMS keys and real keys are switched separately. Real keys are switched with the switch of generations of §6.3, which involves re-encrypting the values. A switch of the KMS key does not change the real key, so the ciphertexts of the values and the key generation stay the same.

  | Switch of the KMS key | Procedure |
  |---|---|
  | Rotation by KMS (automatic or by manual instruction) | Nothing to do. The ID of the KMS key does not change and KMS keeps the earlier key material, so existing encrypted real keys can be decrypted as they are |
  | Migration to another KMS key | (1) Configure all processes with the destination as the main KMS key and the source as a "previous KMS key". The KeyProvider requests decryption with the main KMS key and, if that fails, again with the previous KMS keys. (2) An administrator rewraps the encrypted real keys one by one with ReEncrypt of KMS and replaces them in the store. The plaintext real key does not leave KMS. (3) After all are replaced, remove the source from the configuration |

- **Extension with a DEK per value:** A separate module encrypts locally with a DEK obtained by GenerateDataKey and stores only the encrypted DEK. A read decrypts it with a permitted KMS key and the same non-secret EncryptionContext. The plaintext DEK is held as briefly as possible. The initial proposal works per value, so N rows × M columns can cause up to N×M decryption calls. Measure the cost, latency, rate limits and behavior on failures before introducing it.
- **Limit of the granularity:** This API works per column value. Sharing a DEK within one row, as kms_encrypted does, needs a separate contract that covers the life cycle of a row, partial UPDATEs and the reading and writing of an additional key column. An implicit global cache is no substitute.

To handle a different DEK per value with the fixed header, an RFC defines a new format version, what is authenticated, the limit of the ciphertext and the compatibility of rewrapping.

## 7. Future support for searching

A separate RFC considers the generation of exact-match tokens with a dedicated search key. Encryption keys and search keys are separate. The API is not fixed until normalization, the equality relations that leak and the double writes during a renewal of the search key are agreed with the users. Search SQL, indexes and paging are the responsibility of the storage.

## 8. Implementation plan and acceptance criteria

| PR | Acceptance criteria |
|---|---|
| 1. Format and encryption | The AAD bytes of §3 match (header and AAD for the generations 1, 256, 0x01020304 and 0xFFFFFFFF), fixed ciphertexts that were generated independently are decrypted, empty values, arbitrary bytes and values at the limit make the round trip, one byte too many and truncation are refused. Changes of the header, the tag and the Scope are detected, and the decoder is fuzzed |
| 2. Static management of generations | Key generations 1 and 2 coexist; decryption continues just before, exactly at and after the encryption expiry and after a restart past it; duplicates within one configuration are refused and the history is inspected at deployment; no new encryption uses the old key; the old key can be removed after re-encryption; restoration is tested |
| 3. Public API | Conformance to the local types of §5. Run go test -race and the compatibility test with existing ciphertexts |

PRs 1 to 3 are the MVP. It runs without a management service, and test data that shows that past ciphertexts can be decrypted is maintained for every release. Only test keys are used, and production keys are not recorded.

Test that changing the ledger input after construction does not change the selection, a read-only configuration, several Scopes that use the same real key, and an expiry while waiting in Resolve. The inspection of the history of old generations is tested on the deployment side. Tests of the expiry boundary replace a private clock held per Engine; no clock is added to the public API or to package variables.

The Core is verified with the following methods.

| Method | What it covers |
|---|---|
| Fuzzing | For any input, the decoder and the four operations do not panic, return a partial plaintext or change the input |
| Exhaustive comparison with a reference model | For all combinations of a ledger with two generations, the results and the error classes of NewStatic and the four operations match a specification written independently |
| Property-based tests | The encoding of the AAD is injective; the header makes the round trip |
| Mutation tests | The tests detect implementations in which one place is broken, such as the second check of the expiry, the AAD or the check of a length |
| Static analysis | go vet, staticcheck, govulncheck |
| Quint model (spec/lease.qnt) | For the Engine of managed together with a management store, across delayed and failed queries, responses with an old Revision, and switches and revocations during a wait: no Seal in a state that is not applied or does not permit encryption; no Seal once the lease period or more has passed since the store was read; the applied Revision does not go backwards; a Revision that contradicts the applied state is not applied, and there is no Seal until a newer Revision arrives; likewise no Seal after the applied Revision was returned with different content. The state the Engine reads first has nothing to be compared with, so it is applied as it is. It is also checked that a model without the second check after a wait, a model that counts the lease from the response, a model that applies an old Revision and a model that does not record a refused Revision are found to violate this |
| Quint model (spec/managed.qnt) | Checks the Engine of managed for two processes that write one key set with two real keys. Across delayed and failed queries, responses with an old Revision, restarts of a process and switches of the real key while a writer waits for its key: the real key used for Seal is the one of the state the Seal happens in; no Seal in a state that is not applied or does not permit encryption; no Seal after the lease period has passed since the start of the query that confirmed the applied state. All reachable states of a small configuration are explored, and a larger configuration is simulated. It is also checked that a model without the second check before Seal, a model that keeps the resolved real key after a switch and a model that counts the lease from the response are found to violate this |
| Model-based tests (spec/lease.qnt and managed.Engine) | The Engine executes traces of the model produced by Quint one step at a time, with a management store, a clock and a KeyProvider that the test controls. After each step, the state of the Engine (the applied Revision, the highest Revision seen, the deadline of the lease, whether there is a contradiction, the progress of the query and the writers) matches the state of the model; encryption succeeds in a step in which the model performs a Seal and does not succeed in a step in which the model aborts. Fixed traces are kept in the repository, and CI also generates and replays new traces every time |
| Quint model (spec/seal.qnt) | For several writers, there is no Seal at or after the expiry, even if time passes and operations are interrupted between the check of the expiry, the resolution of the key and Seal. It is also checked that a model without the second check of the expiry before Seal is found to violate this |

### Tests of later modules

The acceptance criteria for the management of generations are verified in the PR that introduces each feature.

- Check just before, exactly at and after the expiry with a fake clock. New encryptions stop, and permitted decryption continues.
- Inject duplicate manual switches, delayed distribution and an emergency revocation. No double switch happens, and there are zero Seals for writes whose safety cannot be confirmed.

- While v1 and v2 are mixed, both can be read. Writes after the switch use v2. An unknown generation, another key set and a revoked cache entry are refused.
- Verify fetching a generation again after its eviction from the cache, an expiry, concurrent fetching and a store failure with a fake clock and a fake store.

- A new key can be distributed even while the target of 3 generations is temporarily exceeded, and v4 can be read after a rollback. An existing decryption permission is not removed automatically.

Acceptance criteria for key synchronization and the lease

- Reproduce lost communication with a fake clock and distinguish just before from exactly at the deadline. Refuse an extension of the deadline by a late response, a failure or an old Revision. Check a revocation of reading only, an exceeded write expiry only and a stale read permission separately.
- With both a fake KeyMetadataStore and PostgreSQL, confirm that the switch happens at the next successful periodic query even without business SQL.
- Check a failed first fetch, the range of the jitter, a set missing from a combined fetch, a stopped synchronization loop and a reconnection after the deadline. Confirm by the number of calls that ordinary encryption causes no query.
- Inject reordering, duplicates, an intended rollback and a failure to obtain a new key. With concurrency tests, check that no Seal with the old key starts after the old state is closed.
- In Quint, verify that a generation whose revocation was applied is not used again, and that the writers converge on the assumption that, after communication recovers, the management state is stable and a retry succeeds. Immediate revocation without blocking from outside is not guaranteed.

**PR 4 (synchronization of the operational extension):** The PostgreSQL implementation of KeyMetadataStore, polling with jitter, Key Lease, and tests of the Revision and of races with a switch. Document the assumptions of distributed operation and the procedure for an emergency block.

## 9. References

- [C2SP XAES-256-GCM](https://c2sp.org/XAES-256-GCM): the scheme, its key derivation and its test vectors
- [Go crypto/cipher](https://pkg.go.dev/crypto/cipher#NewGCM): AEAD
- [AWS KMS GenerateDataKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKey.html) / [Encryption context](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html): DEKs and the non-secret authenticated context

- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html): key rotation and the handling of old data

- PostgreSQL [LISTEN](https://www.postgresql.org/docs/current/sql-listen.html) / [NOTIFY](https://www.postgresql.org/docs/current/sql-notify.html), for later features: the order of the start of a subscription, a commit, a notification and a resynchronization

