# Real keys wrapped by AWS KMS

This document describes the module
`github.com/moznion/go-reseal/contrib/awskms`: a `KeyProvider` whose real
keys are wrapped by AWS KMS. With it no real key is stored in plaintext,
and the permissions of a KMS key decide who can use the real keys.

## Overview

```mermaid
flowchart LR
    admin[Key administrator] -->|GenerateKey| kms[AWS KMS]
    admin -->|wrapped key| place[(Your store)]
    place -->|wrapped key| provider[awskms.Provider]
    provider <-->|Decrypt, once per real key and cache period| kms
    provider -->|real key| engine[Engine]
```

Only the wrapped key is stored; a process obtains the real key from KMS and
holds it in memory for a limited time. The stored format does not change.

```go
// Once per real key, by the administrator: KMS creates the key and returns
// it wrapped. Store the result where the processes can read it.
wrapped, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{
	Client: kmsClient, KMSKeyID: "alias/reseal", KeyID: "pii-key-001",
})

// In every process.
keys, err := awskms.NewProvider(awskms.Config{
	Client: kmsClient, KMSKeyID: "alias/reseal",
	Wrapped: func(ctx context.Context, keyID string) ([]byte, error) {
		return loadWrappedKey(ctx, keyID) // from your store
	},
})
// Pass keys as StaticConfig.Keys or managed.EngineConfig.Keys.
```

Wrapped keys can be kept anywhere the processes can read them;
[postgresql.md](postgresql.md#wrapped-real-keys) describes a table for them.

## How a key is obtained

- KMS is called once per real key and cache period (`CacheDuration`, 5
  minutes by default), not once per value. Callers that need the same key
  at the same time share one request. With the cache off (a negative
  `CacheDuration`) every call asks KMS or shares a request in flight, and a key is used within
  `UseWithin` (10 seconds by default) of its request.
- A request belongs to none of its callers. A caller whose context ends
  returns at once, and the request goes on for at most `RequestTimeout` (10
  seconds by default, never longer than the cache period or `UseWithin`).
  Its key serves the callers that still wait and the cache. The limit covers
  `Wrapped`, every KMS key that is asked and the retries of the client.
- A call to KMS that hangs holds up every caller of that key until
  `RequestTimeout`, and leaves no time to ask the KMS keys in
  `PreviousKMSKeyIDs`. Give the HTTP client of the KMS client a timeout
  so short that all attempts for all KMS keys, the pauses between them and
  `Wrapped` fit into `RequestTimeout` together. A call that hangs is then
  ended and tried again within the same request, and the next KMS key is
  asked after the last attempt.
- `Wrapped` receives a context with the values of the context of the caller
  that started the request, but without its cancellation and deadline. It can
  run after that caller returned, so it must not use, for example, the
  caller's database transaction. The values are read from the caller's
  context itself: do not pass a context object that is reset and used again
  after the call, as those of some web frameworks are. `Wrapped` and the client must return when
  their context ends: until they do, no other request for the key begins,
  and callers wait until their own contexts end.
- A result of `Wrapped` above 6144 bytes, the limit of KMS, fails the request
  without a call of KMS. The Provider cannot bound what `Wrapped` itself reads
  into memory: a function of your own has to check the size in the store.
  `WrappedKeyStore` does.
- A wrapped key is bound to its real key ID and to the KMS key: KMS refuses
  one that is presented for another real key ID. The binding is the
  encryption context `reseal:key_id`, which appears in CloudTrail; pairs of
  your own can be added with `Context`.
- A key leaves the Provider's memory when its cache period ends, also when
  nobody asks for it again. `MaxKeys` (1024 by default) limits how many keys
  are held: when a further key arrives at the limit, the key whose cache
  period ends first is erased, and it is requested again when it is needed.
  `Forget` erases the key of a retired real key, and `Purge` erases all of
  them. Copies that were handed to an Engine are not reached, and Go does
  not promise to overwrite freed memory.
- Failures are reported as `awskms.ErrUnavailable` without the error of AWS.
  `Config.OnError` receives the cause, which can contain sensitive AWS
  details. `OnError` must not block, because callers wait for their error
  until it returns, and it is called also when no caller waits any more. The
  context of a request ends at `RequestTimeout`; a request that returns an
  error for it, or in which `Wrapped` or the client panicked, has failed. A
  caller that gave up is no failure. After a failed request the Provider
  fails for that real key for a second without asking KMS.

## Taking the keys away

- Disabling the KMS key or removing `kms:Decrypt` stops every process
  within the cache period. While `PreviousKMSKeyIDs` is set, do so for each
  of those KMS keys as well. The Provider hands out no key beyond it. The
  period counts from before the request to KMS, and an answer that arrives
  after it is not used. For a Provider without a cache the period is
  `UseWithin`. The Provider decides this when it hands the key to the
  Engine. An encryption whose process or host is suspended between that and
  its seal still seals with that key when it resumes.
- The wrapped key is the only copy of the real key, and a value is readable
  only while both the wrapped key and the KMS key exist. Keep wrapped keys
  and back them up with the data for as long as any value encrypted with
  them must be readable. To take the keys away, disable the KMS key;
  schedule its deletion only when no value under it has to be read again,
  because a deleted KMS key cannot be restored.
- Deleting one KMS key does not destroy a real key if another KMS key
  can still unwrap a remaining copy. See
  [Destroying a real key](operations.md#destroying-a-real-key).

## Another KMS key

- The real keys do not change when the KMS key does, so no value is
  encrypted again. Rotation of a KMS key by KMS, automatic or on demand,
  needs nothing: the KMS key keeps its ID and its earlier key material. To
  move to another KMS key, start every process with the new one as
  `KMSKeyID` and the old one in `PreviousKMSKeyIDs`, replace every wrapped
  key by the result of `awskms.RewrapKey`, and then remove the old one
  from the configuration.
- While both KMS keys are configured, a process asks with the new one
  first and with the old one when that does not unwrap the key, whatever
  KMS answered. A new KMS key that a process cannot use yet therefore does
  not take the keys of the old one away.

## Permissions

- A process needs `kms:Decrypt` on the KMS key; the administrator needs
  `kms:GenerateDataKeyWithoutPlaintext`, and for `RewrapKey`
  `kms:ReEncryptFrom` on the old and `kms:ReEncryptTo` on the new KMS key.
- Give `kms:GenerateDataKey`, `kms:Encrypt`, `kms:ReEncrypt*` and write
  access to the wrapped keys to the administrator only: whoever holds them
  can store a real key they know, or bind an existing one to another real
  key ID. A key policy condition on
  `kms:EncryptionContext:reseal:key_id` limits a principal to the real
  keys it serves.
- Do not log response bodies of the KMS client
  (`aws.LogResponseWithBody`): the response of `kms:Decrypt` contains the
  real key.
