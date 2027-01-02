package awskms_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/moznion/go-reseal/contrib/awskms"
)

// The client of the AWS SDK is what the package expects.
var (
	_ awskms.Decrypter = (*kms.Client)(nil)
	_ awskms.Generator = (*kms.Client)(nil)
	_ awskms.Rewrapper = (*kms.Client)(nil)
)

const (
	kmsKey = "arn:aws:kms:us-east-1:111122223333:key/test-only"
	// detail stands for what an error of AWS can contain.
	detail = "RequestID-SECRET-DETAIL"
)

// fakeKMS behaves like KMS as far as the package relies on it: it returns
// a key only for the wrapped key, the KMS key and the encryption context it
// was generated with. Its keys are random and test-only.
type fakeKMS struct {
	mu        sync.Mutex
	keys      map[string]wrappedKey
	decrypts  int
	generates int
	inputs    []*kms.DecryptInput
	fail      error
	failFrom  int              // when set, Decrypt fails from this request on
	failKey   map[string]error // failures of single KMS keys
	plaintext []byte           // when set, Decrypt returns it
	entered   chan struct{}    // when set, Decrypt announces itself here
	release   chan struct{}    // when set, Decrypt waits for it or for ctx
}

type wrappedKey struct {
	key     []byte
	kmsKey  string
	context map[string]string
}

func (f *fakeKMS) GenerateDataKeyWithoutPlaintext(_ context.Context, in *kms.GenerateDataKeyWithoutPlaintextInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyWithoutPlaintextOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.generates++
	if f.fail != nil {
		return nil, f.fail
	}
	if in.KeySpec != types.DataKeySpecAes256 {
		return nil, errors.New("ValidationException: key spec")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if f.keys == nil {
		f.keys = map[string]wrappedKey{}
	}
	blob := fmt.Sprintf("wrapped-%d", len(f.keys)+1)
	f.keys[blob] = wrappedKey{key: key, kmsKey: aws.ToString(in.KeyId), context: in.EncryptionContext}
	return &kms.GenerateDataKeyWithoutPlaintextOutput{CiphertextBlob: []byte(blob), KeyId: in.KeyId}, nil
}

func (f *fakeKMS) Decrypt(ctx context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.mu.Lock()
	f.decrypts++
	f.inputs = append(f.inputs, in)
	entered, release, n := f.entered, f.release, f.decrypts
	f.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	if f.failFrom != 0 && n >= f.failFrom {
		return nil, errors.New("DisabledException: " + detail)
	}
	if err := f.failKey[aws.ToString(in.KeyId)]; err != nil {
		return nil, err
	}
	if f.plaintext != nil {
		return &kms.DecryptOutput{Plaintext: bytes.Clone(f.plaintext)}, nil
	}
	w, ok := f.keys[string(in.CiphertextBlob)]
	if !ok {
		return nil, errors.New("InvalidCiphertextException: " + detail)
	}
	if aws.ToString(in.KeyId) != w.kmsKey {
		return nil, &types.IncorrectKeyException{Message: aws.String(detail)}
	}
	if !reflect.DeepEqual(in.EncryptionContext, w.context) {
		return nil, errors.New("InvalidCiphertextException: " + detail)
	}
	return &kms.DecryptOutput{Plaintext: bytes.Clone(w.key), KeyId: in.KeyId}, nil
}

func (f *fakeKMS) ReEncrypt(_ context.Context, in *kms.ReEncryptInput, _ ...func(*kms.Options)) (*kms.ReEncryptOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	w, ok := f.keys[string(in.CiphertextBlob)]
	if !ok || !reflect.DeepEqual(in.SourceEncryptionContext, w.context) {
		return nil, errors.New("InvalidCiphertextException: " + detail)
	}
	if aws.ToString(in.SourceKeyId) != w.kmsKey {
		return nil, &types.IncorrectKeyException{Message: aws.String(detail)}
	}
	if in.SourceEncryptionAlgorithm != types.EncryptionAlgorithmSpecSymmetricDefault || in.DestinationEncryptionAlgorithm != types.EncryptionAlgorithmSpecSymmetricDefault {
		return nil, errors.New("ValidationException: algorithm")
	}
	blob := fmt.Sprintf("wrapped-%d", len(f.keys)+1)
	f.keys[blob] = wrappedKey{key: w.key, kmsKey: aws.ToString(in.DestinationKeyId), context: in.DestinationEncryptionContext}
	return &kms.ReEncryptOutput{CiphertextBlob: []byte(blob), KeyId: in.DestinationKeyId}, nil
}

func (f *fakeKMS) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.decrypts
}

func (f *fakeKMS) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// clock is a clock the test moves.
type clock struct {
	mu  sync.Mutex
	now time.Time
	// The clock moves by jump before the reading that brings reads to 0.
	reads int
	jump  time.Duration
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jump != 0 {
		if c.reads--; c.reads == 0 {
			c.now, c.jump = c.now.Add(c.jump), 0
		}
	}
	return c.now
}

// jumpBefore moves the clock by d immediately before its nth reading from
// now on: between two readings of the Provider, where add cannot reach.
func (c *clock) jumpBefore(nth int, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads, c.jump = nth, d
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fixture is a fake KMS with wrapped keys for the given real key IDs and a
// Provider on it.
type fixture struct {
	kms     *fakeKMS
	store   map[string][]byte
	p       *awskms.Provider
	clock   *clock
	mu      sync.Mutex
	causes  []error
	wrapped int
}

func (x *fixture) reads() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.wrapped
}

func newFixture(t *testing.T, tune func(*awskms.Config), keyIDs ...string) *fixture {
	t.Helper()
	x := &fixture{kms: &fakeKMS{}, store: map[string][]byte{}, clock: &clock{now: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}}
	for _, id := range keyIDs {
		w, err := awskms.GenerateKey(context.Background(), awskms.GenerateConfig{Client: x.kms, KMSKeyID: kmsKey, KeyID: id, Context: map[string]string{"env": "test"}})
		if err != nil {
			t.Fatal(err)
		}
		x.store[id] = w
	}
	cfg := awskms.Config{
		Client: x.kms, KMSKeyID: kmsKey, Context: map[string]string{"env": "test"},
		Wrapped: func(_ context.Context, keyID string) ([]byte, error) {
			x.mu.Lock()
			defer x.mu.Unlock()
			x.wrapped++
			w, ok := x.store[keyID]
			if !ok {
				return nil, errors.New("no such row: " + detail)
			}
			return bytes.Clone(w), nil
		},
		OnError: func(_ string, cause error) {
			x.mu.Lock()
			defer x.mu.Unlock()
			x.causes = append(x.causes, cause)
		},
	}
	if tune != nil {
		tune(&cfg)
	}
	p, err := awskms.NewProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.SetClock(x.clock.Now)
	x.p = p
	return x
}

func (x *fixture) key(id string) [32]byte {
	var key [32]byte
	copy(key[:], x.kms.keys[string(x.store[id])].key)
	return key
}

// unavailable checks that err is ErrUnavailable and carries nothing of its
// cause.
func unavailable(t *testing.T, what string, key [32]byte, err error) {
	t.Helper()
	if !errors.Is(err, awskms.ErrUnavailable) || key != ([32]byte{}) {
		t.Fatalf("%s: %v, %v", what, key != [32]byte{}, err)
	}
	if strings.Contains(err.Error(), detail) || strings.Contains(err.Error(), "Exception") || errors.Unwrap(errors.Unwrap(err)) != nil {
		t.Fatalf("%s: the error shows its cause: %v", what, err)
	}
}

func TestProviderArguments(t *testing.T) {
	wrapped := func(context.Context, string) ([]byte, error) { return nil, nil }
	for name, cfg := range map[string]awskms.Config{
		"no client":          {KMSKeyID: kmsKey, Wrapped: wrapped},
		"no KMS key":         {Client: &fakeKMS{}, Wrapped: wrapped},
		"no wrapped":         {Client: &fakeKMS{}, KMSKeyID: kmsKey},
		"empty previous":     {Client: &fakeKMS{}, KMSKeyID: kmsKey, Wrapped: wrapped, PreviousKMSKeyIDs: []string{""}},
		"previous is new":    {Client: &fakeKMS{}, KMSKeyID: kmsKey, Wrapped: wrapped, PreviousKMSKeyIDs: []string{kmsKey}},
		"previous twice":     {Client: &fakeKMS{}, KMSKeyID: kmsKey, Wrapped: wrapped, PreviousKMSKeyIDs: []string{"alias/old", "alias/old"}},
		"reserved name":      {Client: &fakeKMS{}, KMSKeyID: kmsKey, Wrapped: wrapped, Context: map[string]string{awskms.ContextKeyID: "k1"}},
		"empty name":         {Client: &fakeKMS{}, KMSKeyID: kmsKey, Wrapped: wrapped, Context: map[string]string{"": "x"}},
		"invalid UTF-8 name": {Client: &fakeKMS{}, KMSKeyID: kmsKey, Wrapped: wrapped, Context: map[string]string{"a\xff": "x"}},
		"invalid UTF-8":      {Client: &fakeKMS{}, KMSKeyID: kmsKey, Wrapped: wrapped, Context: map[string]string{"a": "\xff"}},
		"negative timeout":   {Client: &fakeKMS{}, KMSKeyID: kmsKey, Wrapped: wrapped, RequestTimeout: -1},
	} {
		if p, err := awskms.NewProvider(cfg); !errors.Is(err, awskms.ErrInvalidArgument) || p != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	x := newFixture(t, nil, "k1")
	for name, id := range map[string]string{"empty": "", "invalid UTF-8": "k\xff"} {
		key, err := x.p.Resolve(context.Background(), id)
		unavailable(t, name, key, err)
	}
	if x.kms.calls() != 0 || x.reads() != 0 {
		t.Fatalf("%d requests, %d reads for IDs that need none", x.kms.calls(), x.reads())
	}
}

// The Provider returns the key KMS generated, and tells KMS which KMS key
// and which real key ID the wrapped key must belong to.
func TestResolve(t *testing.T) {
	x := newFixture(t, nil, "k1", "k2")
	for _, id := range []string{"k1", "k2"} {
		key, err := x.p.Resolve(context.Background(), id)
		if err != nil || key != x.key(id) || key == ([32]byte{}) {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if x.key("k1") == x.key("k2") {
		t.Fatal("the test keys are equal")
	}
	in := x.kms.inputs[0]
	want := map[string]string{"env": "test", awskms.ContextKeyID: "k1"}
	if aws.ToString(in.KeyId) != kmsKey || !reflect.DeepEqual(in.EncryptionContext, want) || in.EncryptionAlgorithm != types.EncryptionAlgorithmSpecSymmetricDefault {
		t.Fatalf("request: %q, %v, %v", aws.ToString(in.KeyId), in.EncryptionContext, in.EncryptionAlgorithm)
	}
}

// The configuration is copied: changing the caller's map afterwards does
// not change what is sent.
func TestContextIsCopied(t *testing.T) {
	pairs := map[string]string{"env": "test"}
	x := newFixture(t, func(c *awskms.Config) { c.Context = pairs }, "k1")
	pairs["env"] = "other"
	pairs[awskms.ContextKeyID] = "k2"
	if _, err := x.p.Resolve(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}
}

// KMS refuses a wrapped key that is presented for another real key ID, with
// other pairs or under another KMS key; the Provider then has no key.
func TestWrappedKeyIsBound(t *testing.T) {
	t.Run("another real key ID", func(t *testing.T) {
		x := newFixture(t, nil, "k1", "k2")
		x.store["k1"] = x.store["k2"]
		key, err := x.p.Resolve(context.Background(), "k1")
		unavailable(t, "swapped", key, err)
	})
	t.Run("other pairs", func(t *testing.T) {
		x := newFixture(t, func(c *awskms.Config) { c.Context = map[string]string{"env": "production"} }, "k1")
		key, err := x.p.Resolve(context.Background(), "k1")
		unavailable(t, "pairs", key, err)
	})
	t.Run("no pairs", func(t *testing.T) {
		x := newFixture(t, func(c *awskms.Config) { c.Context = nil }, "k1")
		key, err := x.p.Resolve(context.Background(), "k1")
		unavailable(t, "no pairs", key, err)
	})
	t.Run("another KMS key", func(t *testing.T) {
		x := newFixture(t, func(c *awskms.Config) { c.KMSKeyID = "alias/another" }, "k1")
		key, err := x.p.Resolve(context.Background(), "k1")
		unavailable(t, "KMS key", key, err)
	})
}

// Every failure is ErrUnavailable without its cause; OnError receives the
// cause.
func TestFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		break_ func(x *fixture)
		cause  string
	}{
		"unknown real key":   {func(x *fixture) { delete(x.store, "k1") }, "read the wrapped key: no such row"},
		"empty wrapped key":  {func(x *fixture) { x.store["k1"] = nil }, "read the wrapped key: it is empty"},
		"large wrapped key":  {func(x *fixture) { x.store["k1"] = make([]byte, 6145) }, "read the wrapped key: it has 6145 bytes, KMS accepts 6144"},
		"KMS fails":          {func(x *fixture) { x.kms.fail = errors.New("AccessDeniedException: " + detail) }, "decrypt: AccessDeniedException"},
		"short key":          {func(x *fixture) { x.kms.plaintext = make([]byte, 31) }, "decrypt: the result has 31 bytes"},
		"long key":           {func(x *fixture) { x.kms.plaintext = make([]byte, 33) }, "decrypt: the result has 33 bytes"},
		"no key in response": {func(x *fixture) { x.kms.plaintext = []byte{} }, "decrypt: the result has 0 bytes"},
	} {
		x := newFixture(t, nil, "k1")
		tc.break_(x)
		key, err := x.p.Resolve(context.Background(), "k1")
		unavailable(t, name, key, err)
		if len(x.causes) != 1 || !strings.HasPrefix(x.causes[0].Error(), tc.cause) {
			t.Errorf("%s: causes %v", name, x.causes)
		}
	}
	// Without OnError a failure is reported the same way.
	x := newFixture(t, func(c *awskms.Config) { c.OnError = nil })
	key, err := x.p.Resolve(context.Background(), "k1")
	unavailable(t, "no OnError", key, err)
}

// A wrapped key of the largest size that KMS accepts is sent to it. A larger
// one is not, as every request would hold another copy of it.
func TestLargeWrappedKeyIsNotSent(t *testing.T) {
	x := newFixture(t, nil)
	x.kms.plaintext = make([]byte, 32)
	x.store["k1"], x.store["k2"] = make([]byte, 6144), make([]byte, 6145)
	if _, err := x.p.Resolve(context.Background(), "k1"); err != nil || x.kms.calls() != 1 {
		t.Fatalf("6144 bytes: %v, %d requests", err, x.kms.calls())
	}
	key, err := x.p.Resolve(context.Background(), "k2")
	unavailable(t, "6145 bytes", key, err)
	if x.kms.calls() != 1 {
		t.Fatalf("6145 bytes: %d requests", x.kms.calls()-1)
	}
}

type nilOutput struct{}

func (nilOutput) Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	return nil, nil
}

func TestClientWithoutOutput(t *testing.T) {
	p, err := awskms.NewProvider(awskms.Config{Client: nilOutput{}, KMSKeyID: kmsKey, Wrapped: func(context.Context, string) ([]byte, error) { return []byte("w"), nil }})
	if err != nil {
		t.Fatal(err)
	}
	key, err := p.Resolve(context.Background(), "k1")
	unavailable(t, "nil output", key, err)
}

// A key is used for the cache period and not at its end: then KMS is asked
// again, and when it refuses, the old key is not used.
func TestCachePeriod(t *testing.T) {
	x := newFixture(t, nil, "k1")
	ctx := context.Background()
	resolve := func(want int) {
		t.Helper()
		key, err := x.p.Resolve(ctx, "k1")
		if err != nil || key != x.key("k1") {
			t.Fatal(err)
		}
		if x.kms.calls() != want || x.reads() != want {
			t.Fatalf("%d requests, %d reads, want %d", x.kms.calls(), x.reads(), want)
		}
	}
	resolve(1)
	resolve(1)
	x.clock.add(awskms.DefaultCacheDuration - time.Nanosecond)
	resolve(1)
	x.clock.add(time.Nanosecond)
	resolve(2)
	x.clock.add(awskms.DefaultCacheDuration)
	x.kms.set(func() { x.kms.fail = errors.New("DisabledException: " + detail) })
	key, err := x.p.Resolve(ctx, "k1")
	unavailable(t, "disabled KMS key", key, err)
	if n := x.p.HeldKeys(); n != 0 {
		t.Fatalf("%d keys in memory after KMS refused", n)
	}
	// KMS answers again: so does the Provider, after the hold.
	x.kms.set(func() { x.kms.fail = nil })
	x.clock.add(awskms.FailureHold)
	resolve(4)
}

// The period counts from before the request, not from the response.
func TestCachePeriodCountsFromTheRequest(t *testing.T) {
	x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = time.Minute }, "k1")
	x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := x.p.Resolve(context.Background(), "k1")
		done <- err
	}()
	<-x.kms.entered
	x.clock.add(40 * time.Second) // KMS takes its time
	close(x.kms.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	x.kms.set(func() { x.kms.entered = nil })
	x.clock.add(20*time.Second - time.Nanosecond)
	if _, err := x.p.Resolve(context.Background(), "k1"); err != nil || x.kms.calls() != 1 {
		t.Fatalf("within the period: %d requests, %v", x.kms.calls(), err)
	}
	x.clock.add(time.Nanosecond)
	if _, err := x.p.Resolve(context.Background(), "k1"); err != nil || x.kms.calls() != 2 {
		t.Fatalf("at the end of the period: %d requests, %v", x.kms.calls(), err)
	}
}

func TestCacheOff(t *testing.T) {
	x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = -1 }, "k1")
	for i := 1; i <= 3; i++ {
		key, err := x.p.Resolve(context.Background(), "k1")
		if err != nil || key != x.key("k1") || x.kms.calls() != i {
			t.Fatalf("call %d: %d requests, %v", i, x.kms.calls(), err)
		}
		if n := x.p.HeldKeys(); n != 0 {
			t.Fatalf("%d keys in memory without a cache", n)
		}
	}
}

// For a second after a failure the Provider fails without a request, per
// real key.
func TestFailureHold(t *testing.T) {
	x := newFixture(t, nil, "k1", "k2")
	ctx := context.Background()
	x.kms.set(func() { x.kms.fail = errors.New("ThrottlingException") })
	for range 3 {
		key, err := x.p.Resolve(ctx, "k1")
		unavailable(t, "held", key, err)
	}
	if x.kms.calls() != 1 || len(x.causes) != 1 {
		t.Fatalf("%d requests, %d causes during the hold", x.kms.calls(), len(x.causes))
	}
	x.kms.set(func() { x.kms.fail = nil })
	if _, err := x.p.Resolve(ctx, "k2"); err != nil {
		t.Fatalf("another real key is held too: %v", err)
	}
	x.clock.add(awskms.FailureHold - time.Nanosecond)
	if _, err := x.p.Resolve(ctx, "k1"); err == nil {
		t.Fatal("asked before the end of the hold")
	}
	x.clock.add(time.Nanosecond)
	if key, err := x.p.Resolve(ctx, "k1"); err != nil || key != x.key("k1") {
		t.Fatal(err)
	}
}

// Callers that ask for one real key at the same time share one request.
func TestConcurrentCallersShareOneRequest(t *testing.T) {
	x := newFixture(t, nil, "k1")
	x.kms.entered, x.kms.release = make(chan struct{}, 1), make(chan struct{})
	const callers = 32
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key, err := x.p.Resolve(context.Background(), "k1")
			if err == nil && key != x.key("k1") {
				err = errors.New("another key")
			}
			errs <- err
		}()
	}
	<-x.kms.entered
	time.Sleep(20 * time.Millisecond) // let the others arrive
	close(x.kms.release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if x.kms.calls() != 1 {
		t.Fatalf("%d requests for %d callers", x.kms.calls(), callers)
	}
}

// waitSpy is a context that tells when its Done channel is asked for: a
// caller that waits for another caller's request does that once.
type waitSpy struct {
	context.Context
	waiting chan struct{}
}

func (w waitSpy) Done() <-chan struct{} {
	w.waiting <- struct{}{}
	return w.Context.Done()
}

// Callers that arrive while a request is in flight share its result, also
// without a cache and also when it fails.
func TestWaitingCallersShareTheResult(t *testing.T) {
	for name, fail := range map[string]bool{"key": false, "failure": true} {
		x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = -1 }, "k1")
		x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
		if fail {
			x.kms.fail = errors.New("ThrottlingException")
		}
		const waiters = 8
		results := make(chan error, waiters+1)
		resolve := func(ctx context.Context) {
			key, err := x.p.Resolve(ctx, "k1")
			if err == nil && key != x.key("k1") {
				err = errors.New("another key")
			}
			results <- err
		}
		go resolve(context.Background())
		<-x.kms.entered
		waiting := make(chan struct{})
		for range waiters {
			go resolve(waitSpy{context.Background(), waiting})
		}
		for range waiters {
			<-waiting
		}
		close(x.kms.release)
		for range waiters + 1 {
			err := <-results
			if fail != errors.Is(err, awskms.ErrUnavailable) || (!fail && err != nil) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if x.kms.calls() != 1 || len(x.causes) != map[bool]int{false: 0, true: 1}[fail] {
			t.Fatalf("%s: %d requests, %d causes for %d callers", name, x.kms.calls(), len(x.causes), waiters+1)
		}
		if n := x.p.HeldKeys(); n != 0 {
			t.Fatalf("%s: %d keys in memory without a cache", name, n)
		}
	}
}

// A caller whose context ends gets the context's error at once. The request
// it started goes on: whoever waited for it receives its key, and nothing is
// reported as a failure.
func TestCanceledCaller(t *testing.T) {
	x := newFixture(t, nil, "k1")
	x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
	first, cancel := context.WithCancel(context.Background())
	firstDone := make(chan error, 1)
	go func() {
		key, err := x.p.Resolve(first, "k1")
		if key != ([32]byte{}) {
			err = errors.New("a key for a canceled caller")
		}
		firstDone <- err
	}()
	<-x.kms.entered
	joined := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		key, err := x.p.Resolve(waitSpy{context.Background(), joined}, "k1")
		if err == nil && key != x.key("k1") {
			err = errors.New("another key")
		}
		secondDone <- err
	}()
	<-joined
	cancel()
	if err := <-firstDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("the canceled caller: %v", err)
	}
	close(x.kms.release)
	if err := <-secondDone; err != nil {
		t.Fatalf("the waiting caller: %v", err)
	}
	if n := x.kms.calls(); n != 1 || x.reads() != 1 {
		t.Fatalf("%d requests, %d reads, want 1", n, x.reads())
	}
	if len(x.causes) != 0 {
		t.Fatalf("a canceled caller was reported as a failure: %v", x.causes)
	}

	// A waiting caller whose own context ends stops waiting.
	y := newFixture(t, nil, "k1")
	y.kms.entered, y.kms.release = make(chan struct{}), make(chan struct{})
	go func() { _, _ = y.p.Resolve(context.Background(), "k1") }()
	<-y.kms.entered
	waiting, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if _, err := y.p.Resolve(waiting, "k1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the waiting caller: %v", err)
	}
	close(y.kms.release)

	// A context that has ended asks nothing.
	z := newFixture(t, nil, "k1")
	ended, end := context.WithCancel(context.Background())
	end()
	if _, err := z.p.Resolve(ended, "k1"); !errors.Is(err, context.Canceled) || z.kms.calls() != 0 || z.reads() != 0 {
		t.Fatalf("%v, %d requests", err, z.kms.calls())
	}
}

func TestPurge(t *testing.T) {
	x := newFixture(t, nil, "k1", "k2")
	ctx := context.Background()
	for _, id := range []string{"k1", "k2"} {
		if _, err := x.p.Resolve(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if n := x.p.HeldKeys(); n != 2 {
		t.Fatalf("%d keys in memory, want 2", n)
	}
	x.p.Purge()
	if n := x.p.HeldKeys(); n != 0 {
		t.Fatalf("%d keys in memory after the purge", n)
	}
	for i, id := range []string{"k1", "k2", "k1"} {
		key, err := x.p.Resolve(ctx, id)
		if err != nil || key != x.key(id) {
			t.Fatal(err)
		}
		if want := []int{3, 4, 4}[i]; x.kms.calls() != want {
			t.Fatalf("%d requests after the purge, want %d", x.kms.calls(), want)
		}
	}
}

func TestGenerateKey(t *testing.T) {
	ctx := context.Background()
	for name, cfg := range map[string]awskms.GenerateConfig{
		"no client":     {KMSKeyID: kmsKey, KeyID: "k1"},
		"no KMS key":    {Client: &fakeKMS{}, KeyID: "k1"},
		"no key ID":     {Client: &fakeKMS{}, KMSKeyID: kmsKey},
		"invalid UTF-8": {Client: &fakeKMS{}, KMSKeyID: kmsKey, KeyID: "k\xff"},
		"reserved name": {Client: &fakeKMS{}, KMSKeyID: kmsKey, KeyID: "k1", Context: map[string]string{awskms.ContextKeyID: "k2"}},
	} {
		if w, err := awskms.GenerateKey(ctx, cfg); !errors.Is(err, awskms.ErrInvalidArgument) || w != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	f := &fakeKMS{}
	w, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{Client: f, KMSKeyID: kmsKey, KeyID: "k1", Context: map[string]string{"env": "test"}})
	if err != nil || len(w) == 0 {
		t.Fatal(err)
	}
	got := f.keys[string(w)]
	if got.kmsKey != kmsKey || !reflect.DeepEqual(got.context, map[string]string{"env": "test", awskms.ContextKeyID: "k1"}) {
		t.Fatalf("generated with %q, %v", got.kmsKey, got.context)
	}
	// Every call creates another key.
	w2, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{Client: f, KMSKeyID: kmsKey, KeyID: "k1", Context: map[string]string{"env": "test"}})
	if err != nil || bytes.Equal(w, w2) || f.generates != 2 {
		t.Fatalf("second key: %v", err)
	}
	// The administrator sees the error of KMS.
	f.fail = errors.New("AccessDeniedException")
	if _, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{Client: f, KMSKeyID: kmsKey, KeyID: "k1"}); err == nil || !errors.Is(err, f.fail) || errors.Is(err, awskms.ErrInvalidArgument) {
		t.Fatalf("a failing KMS: %v", err)
	}
	if _, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{Client: emptyGenerator{}, KMSKeyID: kmsKey, KeyID: "k1"}); err == nil {
		t.Fatal("no wrapped key was accepted")
	}
	if _, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{Client: emptyGenerator{nilOut: true}, KMSKeyID: kmsKey, KeyID: "k1"}); err == nil {
		t.Fatal("no output was accepted")
	}
}

type emptyGenerator struct{ nilOut bool }

func (g emptyGenerator) GenerateDataKeyWithoutPlaintext(context.Context, *kms.GenerateDataKeyWithoutPlaintextInput, ...func(*kms.Options)) (*kms.GenerateDataKeyWithoutPlaintextOutput, error) {
	if g.nilOut {
		return nil, nil
	}
	return &kms.GenerateDataKeyWithoutPlaintextOutput{}, nil
}

const newKMSKey = "arn:aws:kms:us-east-1:111122223333:key/test-only-new"

func rewrap(t *testing.T, x *fixture, id, from, to string) {
	t.Helper()
	w, err := awskms.RewrapKey(context.Background(), awskms.RewrapConfig{
		Client: x.kms, KMSKeyID: from, NewKMSKeyID: to, KeyID: id, Context: map[string]string{"env": "test"},
	}, x.store[id])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(w, x.store[id]) {
		t.Fatal("the wrapped key did not change")
	}
	x.mu.Lock()
	x.store[id] = w
	x.mu.Unlock()
}

func TestRewrapKeyArguments(t *testing.T) {
	ctx := context.Background()
	f := &fakeKMS{}
	for name, tc := range map[string]struct {
		cfg     awskms.RewrapConfig
		wrapped []byte
	}{
		"no client":     {awskms.RewrapConfig{KMSKeyID: kmsKey, NewKMSKeyID: newKMSKey, KeyID: "k1"}, []byte("w")},
		"no KMS key":    {awskms.RewrapConfig{Client: f, NewKMSKeyID: newKMSKey, KeyID: "k1"}, []byte("w")},
		"no new key":    {awskms.RewrapConfig{Client: f, KMSKeyID: kmsKey, KeyID: "k1"}, []byte("w")},
		"no key ID":     {awskms.RewrapConfig{Client: f, KMSKeyID: kmsKey, NewKMSKeyID: newKMSKey}, []byte("w")},
		"invalid UTF-8": {awskms.RewrapConfig{Client: f, KMSKeyID: kmsKey, NewKMSKeyID: newKMSKey, KeyID: "k\xff"}, []byte("w")},
		"reserved name": {awskms.RewrapConfig{Client: f, KMSKeyID: kmsKey, NewKMSKeyID: newKMSKey, KeyID: "k1", Context: map[string]string{awskms.ContextKeyID: "k2"}}, []byte("w")},
		"no wrapped":    {awskms.RewrapConfig{Client: f, KMSKeyID: kmsKey, NewKMSKeyID: newKMSKey, KeyID: "k1"}, nil},
	} {
		if w, err := awskms.RewrapKey(ctx, tc.cfg, tc.wrapped); !errors.Is(err, awskms.ErrInvalidArgument) || w != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	x := newFixture(t, nil, "k1", "k2")
	good := awskms.RewrapConfig{Client: x.kms, KMSKeyID: kmsKey, NewKMSKeyID: newKMSKey, KeyID: "k1", Context: map[string]string{"env": "test"}}
	for name, change := range map[string]func(*awskms.RewrapConfig){
		"another real key ID": func(c *awskms.RewrapConfig) { c.KeyID = "k2" },
		"other pairs":         func(c *awskms.RewrapConfig) { c.Context = nil },
		"another KMS key":     func(c *awskms.RewrapConfig) { c.KMSKeyID = "alias/another" },
		"no output":           func(c *awskms.RewrapConfig) { c.Client = emptyRewrapper{nilOut: true} },
		"no wrapped key":      func(c *awskms.RewrapConfig) { c.Client = emptyRewrapper{} },
	} {
		cfg := good
		change(&cfg)
		if w, err := awskms.RewrapKey(ctx, cfg, x.store["k1"]); err == nil || w != nil || errors.Is(err, awskms.ErrInvalidArgument) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The administrator sees the error of KMS.
	x.kms.fail = errors.New("AccessDeniedException")
	if _, err := awskms.RewrapKey(ctx, good, x.store["k1"]); !errors.Is(err, x.kms.fail) {
		t.Fatalf("a failing KMS: %v", err)
	}
}

type emptyRewrapper struct{ nilOut bool }

func (r emptyRewrapper) ReEncrypt(context.Context, *kms.ReEncryptInput, ...func(*kms.Options)) (*kms.ReEncryptOutput, error) {
	if r.nilOut {
		return nil, nil
	}
	return &kms.ReEncryptOutput{}, nil
}

// Moving to another KMS key: processes that accept both KMS keys read every
// wrapped key before, during and after the move, and the real keys stay
// the same.
func TestMoveToAnotherKMSKey(t *testing.T) {
	ctx := context.Background()
	x := newFixture(t, func(c *awskms.Config) {
		c.KMSKeyID, c.PreviousKMSKeyIDs, c.CacheDuration = newKMSKey, []string{kmsKey}, -1
	}, "k1", "k2")
	k1, k2 := x.key("k1"), x.key("k2")
	provider := func(kmsKeyID string) *awskms.Provider {
		p, err := awskms.NewProvider(awskms.Config{Client: x.kms, KMSKeyID: kmsKeyID, Context: map[string]string{"env": "test"}, CacheDuration: -1,
			Wrapped: func(_ context.Context, id string) ([]byte, error) {
				x.mu.Lock()
				defer x.mu.Unlock()
				return x.store[id], nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// New processes each time: a failure holds a Provider for a second.
	oldOnly, newOnly := func() *awskms.Provider { return provider(kmsKey) }, func() *awskms.Provider { return provider(newKMSKey) }
	check := func(step string, p *awskms.Provider, id string, want [32]byte, requests int) {
		t.Helper()
		before := x.kms.calls()
		key, err := p.Resolve(ctx, id)
		if requests == 0 {
			unavailable(t, step, key, err)
			return
		}
		if err != nil || key != want {
			t.Fatalf("%s: %s: %v", step, id, err)
		}
		if got := x.kms.calls() - before; got != requests {
			t.Fatalf("%s: %s: %d requests, want %d", step, id, got, requests)
		}
	}
	// Before: everything is wrapped by the old KMS key. A process that
	// accepts both asks with the new one first.
	check("before", x.p, "k1", k1, 2)
	check("before", x.p, "k2", k2, 2)
	check("before", oldOnly(), "k1", k1, 1)
	check("before", newOnly(), "k1", k1, 0)

	rewrap(t, x, "k1", kmsKey, newKMSKey)
	check("during", x.p, "k1", k1, 1)
	check("during", x.p, "k2", k2, 2)
	check("during", newOnly(), "k1", k1, 1)
	check("during", oldOnly(), "k1", k1, 0)

	rewrap(t, x, "k2", kmsKey, newKMSKey)
	check("after", x.p, "k2", k2, 1)
	check("after", newOnly(), "k1", k1, 1)
	check("after", newOnly(), "k2", k2, 1)

	// Wrapping again under the same KMS key gives another wrapped key of
	// the same real key.
	rewrap(t, x, "k1", newKMSKey, newKMSKey)
	check("same KMS key", newOnly(), "k1", k1, 1)
}

// A KMS key that does not unwrap the key, whatever it answers, leads to the
// next one: a new KMS key that cannot be used yet does not take the keys of
// the old one away.
func TestPreviousKMSKeysAreAskedAfterAnyFailure(t *testing.T) {
	ctx := context.Background()
	both := func(c *awskms.Config) { c.KMSKeyID, c.PreviousKMSKeyIDs = newKMSKey, []string{kmsKey} }
	x := newFixture(t, both, "k1")
	x.kms.failKey = map[string]error{newKMSKey: errors.New("AccessDeniedException: " + detail)}
	if key, err := x.p.Resolve(ctx, "k1"); err != nil || key != x.key("k1") || x.kms.calls() != 2 {
		t.Fatalf("the new KMS key is denied: %d requests, %v", x.kms.calls(), err)
	}
	if len(x.causes) != 0 {
		t.Fatalf("a key that was unwrapped was reported as a failure: %v", x.causes)
	}

	// No KMS key unwraps the key: every one was asked once, and OnError
	// receives what each answered.
	y := newFixture(t, func(c *awskms.Config) {
		c.KMSKeyID, c.PreviousKMSKeyIDs = newKMSKey, []string{"alias/a", kmsKey}
	}, "k1")
	y.kms.failKey = map[string]error{
		newKMSKey: errors.New("AccessDeniedException"), kmsKey: errors.New("DisabledException"),
	}
	key, err := y.p.Resolve(ctx, "k1")
	unavailable(t, "no KMS key unwraps", key, err)
	if y.kms.calls() != 3 || len(y.causes) != 1 {
		t.Fatalf("%d requests, %d causes", y.kms.calls(), len(y.causes))
	}
	for _, answer := range []string{"AccessDeniedException", "IncorrectKeyException", "DisabledException"} {
		if !strings.Contains(y.causes[0].Error(), answer) {
			t.Errorf("the cause lacks %s: %v", answer, y.causes[0])
		}
	}
	for i, want := range []string{newKMSKey, "alias/a", kmsKey} {
		if got := aws.ToString(y.kms.inputs[i].KeyId); got != want {
			t.Errorf("request %d names %q, want %q", i, got, want)
		}
	}

	// A caller that gives up does not end the search: the next KMS key
	// unwraps the key for the cache.
	z := newFixture(t, both, "k1")
	z.kms.entered, z.kms.release = make(chan struct{}), make(chan struct{})
	canceled, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		_, err := z.p.Resolve(canceled, "k1")
		done <- err
	}()
	<-z.kms.entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	over := z.p.InFlight("k1")
	close(z.kms.release)
	<-z.kms.entered // the request that names the previous KMS key
	<-over
	if key, err := z.p.Resolve(ctx, "k1"); err != nil || key != z.key("k1") || z.kms.calls() != 2 {
		t.Fatalf("%v, %d requests", err, z.kms.calls())
	}

	// The end of the request's time does: the next KMS key is not asked.
	late := newFixture(t, func(c *awskms.Config) {
		both(c)
		c.RequestTimeout = time.Millisecond
		inner := c.Wrapped
		c.Wrapped = func(ctx context.Context, id string) ([]byte, error) { <-ctx.Done(); return inner(ctx, id) }
	}, "k1")
	late.kms.release = make(chan struct{})
	key, err = late.p.Resolve(ctx, "k1")
	unavailable(t, "no answer in time", key, err)
	if n := late.kms.calls(); n != 1 {
		t.Fatalf("%d requests, want 1", n)
	}
}

// A key that was asked for before a purge is not used: its caller asks KMS
// again, and that key is kept.
func TestPurgeCoversARequestInFlight(t *testing.T) {
	x := newFixture(t, nil, "k1", "k2")
	ctx := context.Background()
	if _, err := x.p.Resolve(ctx, "k2"); err != nil {
		t.Fatal(err)
	}
	x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		key, err := x.p.Resolve(ctx, "k1")
		if err == nil && key != x.key("k1") {
			err = errors.New("another key")
		}
		done <- err
	}()
	<-x.kms.entered
	before := x.kms.calls()
	x.p.Purge()
	close(x.kms.release)
	select {
	case <-x.kms.entered: // the second request for k1
	case err := <-done:
		t.Fatalf("the caller of the purged request made no other one: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := x.p.HeldKeys(); n != 1 {
		t.Fatalf("%d keys in memory after the second request", n)
	}
	x.kms.set(func() { x.kms.entered, x.kms.release = nil, nil })
	for _, id := range []string{"k1", "k2"} {
		if _, err := x.p.Resolve(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if got := x.kms.calls() - before; got != 2 {
		t.Fatalf("%d requests after the purge, want 2", got)
	}
	// Without another purge the keys are kept again.
	if _, err := x.p.Resolve(ctx, "k1"); err != nil || x.kms.calls()-before != 2 {
		t.Fatalf("%d requests for a cached key, %v", x.kms.calls()-before, err)
	}
}

// A failure that ended before a purge does not hold back the Resolve after
// it: that one asks KMS, at the same instant.
func TestPurgeEndsTheFailureHold(t *testing.T) {
	x := newFixture(t, nil, "k1")
	ctx := context.Background()
	x.kms.fail = errors.New("ThrottlingException")
	key, err := x.p.Resolve(ctx, "k1")
	unavailable(t, "the failing request", key, err)
	x.kms.set(func() { x.kms.fail = nil })
	// The clock stands still: the hold is in effect.
	key, err = x.p.Resolve(ctx, "k1")
	unavailable(t, "during the hold", key, err)
	if x.kms.calls() != 1 {
		t.Fatalf("%d requests during the hold", x.kms.calls())
	}
	x.p.Purge()
	if key, err := x.p.Resolve(ctx, "k1"); err != nil || key != x.key("k1") {
		t.Fatalf("after the purge: %v", err)
	}
	if x.kms.calls() != 2 {
		t.Fatalf("%d requests, want the failed one and one after the purge", x.kms.calls())
	}
}

// A Resolve that begins after a purge does not take the result of a request
// from before it, key or failure: it waits until that request is over and
// takes the one of a request after the purge, its own or that of the caller
// from before, whose key was not used. What KMS answers then stays in the
// cache.
func TestCallerAfterPurgeAsksAgain(t *testing.T) {
	for name, fail := range map[string]bool{"key": false, "failure": true} {
		x := newFixture(t, nil, "k1")
		x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
		if fail {
			x.kms.fail = errors.New("ThrottlingException")
		}
		resolve := func(ctx context.Context, done chan<- error) {
			key, err := x.p.Resolve(ctx, "k1")
			if err == nil && key != x.key("k1") {
				err = errors.New("another key")
			}
			done <- err
		}
		before, after := make(chan error, 1), make(chan error, 1)
		go resolve(context.Background(), before)
		<-x.kms.entered
		x.p.Purge()
		// Buffered: the caller's own request asks for Done again.
		waiting := make(chan struct{}, 8)
		go resolve(waitSpy{context.Background(), waiting}, after)
		<-waiting
		close(x.kms.release)
		if fail {
			if err := <-before; !errors.Is(err, awskms.ErrUnavailable) {
				t.Fatalf("%s: the request from before the purge: %v", name, err)
			}
		}
		x.kms.set(func() { x.kms.fail = nil })
		select {
		case <-x.kms.entered:
		case err := <-after:
			t.Fatalf("%s: the caller after the purge got %v without another request", name, err)
		}
		if !fail {
			if err := <-before; err != nil {
				t.Fatalf("%s: the caller from before the purge: %v", name, err)
			}
		}
		if err := <-after; err != nil {
			t.Fatalf("%s: the caller after the purge: %v", name, err)
		}
		if x.kms.calls() != 2 {
			t.Fatalf("%s: %d requests, want one before and one after the purge", name, x.kms.calls())
		}
		x.kms.set(func() { x.kms.entered = nil })
		if _, err := x.p.Resolve(context.Background(), "k1"); err != nil || x.kms.calls() != 2 || x.p.HeldKeys() != 1 {
			t.Fatalf("%s: the key from after the purge was not kept: %d requests, %d keys, %v", name, x.kms.calls(), x.p.HeldKeys(), err)
		}
	}
}

// The cache period ends on whichever clock reaches it first: the wall clock
// when a suspended host was away, the monotonic clock when the wall clock
// was set back.
func TestCachePeriodOnBothClocks(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		monotonic, wallJump time.Duration
		requests            int
	}{
		"within both":              {time.Minute, 0, 1},
		"the host was suspended":   {time.Minute, time.Hour, 2},
		"the wall clock went back": {awskms.DefaultCacheDuration, -time.Hour, 2},
		"both went on":             {awskms.DefaultCacheDuration, 0, 2},
	} {
		x := newFixture(t, nil, "k1")
		var jump time.Duration
		var mu sync.Mutex
		x.p.SetWall(func(at time.Time) time.Time {
			mu.Lock()
			defer mu.Unlock()
			return at.Add(jump)
		})
		if _, err := x.p.Resolve(ctx, "k1"); err != nil {
			t.Fatal(err)
		}
		x.clock.add(tc.monotonic)
		mu.Lock()
		jump = tc.wallJump
		mu.Unlock()
		if _, err := x.p.Resolve(ctx, "k1"); err != nil || x.kms.calls() != tc.requests {
			t.Errorf("%s: %d requests, want %d (%v)", name, x.kms.calls(), tc.requests, err)
		}
	}
}
