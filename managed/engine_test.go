package managed_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
	"github.com/moznion/go-reseal/managed"
)

// fakeStore is a test-only metadata store. The test changes its states as an
// administrator would.
type fakeStore struct {
	mu     sync.Mutex
	states map[string]managed.KeySetState
	calls  int
	fail   error
	panics any
	omit   map[string]bool       // key sets left out of the answer
	extra  []managed.KeySetState // appended to the answer as is
	during func()                // runs inside Load, before it answers
	late   bool                  // answer only after ctx ended
}

func newStore(states ...managed.KeySetState) *fakeStore {
	s := &fakeStore{states: map[string]managed.KeySetState{}}
	for _, st := range states {
		s.states[st.KeyName] = st
	}
	return s
}

func (s *fakeStore) Load(ctx context.Context, keyNames []string) ([]managed.KeySetState, error) {
	s.mu.Lock()
	s.calls++
	during, late := s.during, s.late
	s.mu.Unlock()
	if during != nil {
		during()
	}
	if late {
		<-ctx.Done()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.panics != nil {
		panic(s.panics)
	}
	if s.fail != nil {
		return nil, s.fail
	}
	var out []managed.KeySetState
	for _, name := range keyNames {
		if st, ok := s.states[name]; ok && !s.omit[name] {
			st.Versions = append([]reseal.KeyMetadata(nil), st.Versions...)
			out = append(out, st)
		}
	}
	return append(out, s.extra...), nil
}

func (s *fakeStore) set(f func(*fakeStore)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *fakeStore) put(st managed.KeySetState) {
	s.set(func(s *fakeStore) { s.states[st.KeyName] = st })
}

func (s *fakeStore) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// fakeClock is a manually advanced clock. Tests never sleep.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func wantIs(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

// keys is a test-only KeyProvider.
type keys map[string][32]byte

func (k keys) Resolve(_ context.Context, keyID string) ([32]byte, error) {
	key, ok := k[keyID]
	if !ok {
		return [32]byte{}, errors.New("test: unknown key")
	}
	return key, nil
}

// watchedKeys is a test-only KeyProvider that counts its calls per real key
// and lets the test act while Resolve waits.
type watchedKeys struct {
	keys
	mu     sync.Mutex
	calls  map[string]int
	during func(keyID string) // runs inside Resolve, before it answers
}

func watch(k keys) *watchedKeys { return &watchedKeys{keys: k, calls: map[string]int{}} }

func (k *watchedKeys) Resolve(ctx context.Context, keyID string) ([32]byte, error) {
	k.mu.Lock()
	k.calls[keyID]++
	during := k.during
	k.mu.Unlock()
	if during != nil {
		during(keyID)
	}
	return k.keys.Resolve(ctx, keyID)
}

func (k *watchedKeys) whileResolving(during func(keyID string)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.during = during
}

func (k *watchedKeys) Calls(keyID string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.calls[keyID]
}

// Test-only keys. Never use them outside tests.
var engineKeys = keys{"k1": {1}, "k2": {2}, "k3": {3}, "audit1": {9}}

var farFuture = time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)

func row(name, keyID string, version uint32, write bool) reseal.KeyMetadata {
	m := reseal.KeyMetadata{KeyName: name, KeyID: keyID, Version: version, Status: reseal.KeyDecryptOnly}
	if write {
		m.Status, m.ExpiresAt = reseal.KeyCurrent, farFuture
	}
	return m
}

func state(name string, revision uint64, rows ...reseal.KeyMetadata) managed.KeySetState {
	return managed.KeySetState{KeyName: name, Revision: revision, Versions: rows}
}

// pii at revision 1: generation 1 (k1) is current.
// retired is a disabled generation.
func retired(keyName, keyID string, version uint32) reseal.KeyMetadata {
	return reseal.KeyMetadata{KeyName: keyName, KeyID: keyID, Version: version}
}

func piiV1() managed.KeySetState { return state("pii", 1, row("pii", "k1", 1, true)) }

// pii at a later revision: generation 2 (k2) is current, generation 1 readable.
func piiV2(revision uint64) managed.KeySetState {
	return state("pii", revision, row("pii", "k1", 1, false), row("pii", "k2", 2, true))
}

const (
	lease       = 120 * time.Second
	loadTimeout = 5 * time.Second
)

type fixture struct {
	e     *managed.Engine
	store *fakeStore
	clock *fakeClock
	keys  *watchedKeys
}

func newEngine(t testing.TB, store *fakeStore, names ...string) fixture {
	t.Helper()
	clock := newClock()
	keys := watch(engineKeys)
	e, err := managed.NewEngineWithClock(context.Background(), managed.EngineConfig{
		NoMinRevisions: true,
		Store:          store, Keys: keys, KeyNames: names,
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{e: e, store: store, clock: clock, keys: keys}
}

var (
	ctx   = context.Background()
	email = reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
)

func generationOf(ct []byte) uint32 { return binary.BigEndian.Uint32(ct[1:5]) }

func mustEncrypt(t testing.TB, e *managed.Engine, scope reseal.Scope, plaintext string) []byte {
	t.Helper()
	ct, err := unboundtest.Encrypt(ctx, e, scope, []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

func mustDecrypt(t testing.TB, e *managed.Engine, scope reseal.Scope, ct []byte, want string) {
	t.Helper()
	pt, err := unboundtest.Decrypt(ctx, e, scope, ct)
	if err != nil || string(pt) != want {
		t.Fatalf("got %q, %v, want %q", pt, err, want)
	}
}

func refresh(t testing.TB, e *managed.Engine) {
	t.Helper()
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestEngineConfigValidation(t *testing.T) {
	store := newStore(piiV1())
	ok := managed.EngineConfig{
		NoMinRevisions: true,
		Store:          store, Keys: engineKeys, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}
	if _, err := managed.NewEngine(ctx, ok); err != nil {
		t.Fatal(err)
	}
	calls := store.Calls()
	for name, change := range map[string]func(*managed.EngineConfig){
		"nil store":             func(c *managed.EngineConfig) { c.Store = nil },
		"nil keys":              func(c *managed.EngineConfig) { c.Keys = nil },
		"no key names":          func(c *managed.EngineConfig) { c.KeyNames = nil },
		"empty key name":        func(c *managed.EngineConfig) { c.KeyNames = []string{""} },
		"invalid UTF-8":         func(c *managed.EngineConfig) { c.KeyNames = []string{"\xff"} },
		"duplicate key name":    func(c *managed.EngineConfig) { c.KeyNames = []string{"pii", "pii"} },
		"no lease":              func(c *managed.EngineConfig) { c.LeaseDuration = 0 },
		"no load timeout":       func(c *managed.EngineConfig) { c.LoadTimeout = 0 },
		"timeout equals lease":  func(c *managed.EngineConfig) { c.LoadTimeout = lease },
		"timeout exceeds lease": func(c *managed.EngineConfig) { c.LoadTimeout = lease + 1 },
	} {
		cfg := ok
		change(&cfg)
		e, err := managed.NewEngine(ctx, cfg)
		if !errors.Is(err, managed.ErrInvalidConfig) || e != nil {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if store.Calls() != calls {
		t.Fatal("an invalid configuration reached the store")
	}
}

// The first Load must confirm every key set; otherwise no Engine is built.
func TestInitialLoadMustConfirmEveryKeySet(t *testing.T) {
	build := func(store *fakeStore, names ...string) error {
		e, err := managed.NewEngine(ctx, managed.EngineConfig{
			NoMinRevisions: true,
			Store:          store, Keys: engineKeys, KeyNames: names,
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		})
		if (e == nil) == (err == nil) {
			t.Fatalf("engine %v, error %v", e, err)
		}
		return err
	}
	failing := newStore(piiV1())
	failing.fail = errors.New("down")
	wantIs(t, build(failing, "pii"), managed.ErrStoreUnavailable)
	wantIs(t, build(newStore(piiV1()), "pii", "audit"), managed.ErrStoreUnavailable)
	if err := build(newStore(piiV1(), state("audit", 7, row("audit", "audit1", 1, true))), "pii", "audit"); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	store := newStore(piiV1())
	_, err := managed.NewEngine(canceled, managed.EngineConfig{
		NoMinRevisions: true,
		Store:          store, Keys: engineKeys, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	})
	wantIs(t, err, context.Canceled)
	if store.Calls() != 0 {
		t.Fatal("an ended context reached the store")
	}
}

// A state that breaks the rules of the ledger is not applied.
func TestInvalidStatesAreNotApplied(t *testing.T) {
	good := row("pii", "k2", 2, true)
	for name, st := range map[string]managed.KeySetState{
		"revision 0":             state("pii", 0, good),
		"negative lease":         {KeyName: "pii", Revision: 2, Versions: []reseal.KeyMetadata{good}, Lease: -1},
		"row of another key set": state("pii", 2, row("audit", "k2", 2, true)),
		"empty key ID":           state("pii", 2, row("pii", "", 2, true)),
		"version 0":              state("pii", 2, row("pii", "k2", 0, true)),
		"duplicate version":      state("pii", 2, row("pii", "k1", 2, false), good),
		"key ID used twice":      state("pii", 2, row("pii", "k2", 1, false), good),
		"two encryption keys":    state("pii", 2, row("pii", "k1", 1, true), good),
		"unknown status": state("pii", 2, func() reseal.KeyMetadata {
			m := good
			m.Status = reseal.KeyCurrent + 1
			return m
		}()),
		"write without deadline": state("pii", 2, func() reseal.KeyMetadata {
			m := good
			m.ExpiresAt = time.Time{}
			return m
		}()),
	} {
		f := newEngine(t, newStore(piiV1()), "pii")
		f.store.put(st)
		wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
		if got, _ := f.e.Status("pii"); got.Revision != 1 || got.CurrentVersion != 1 {
			t.Errorf("%s: applied: %+v", name, got)
		}
		if generationOf(mustEncrypt(t, f.e, email, "v")) != 1 {
			t.Errorf("%s: sealed with another generation", name)
		}
	}
}

func TestRoundTripAndScope(t *testing.T) {
	f := newEngine(t, newStore(piiV1(), state("audit", 1, row("audit", "audit1", 1, true))), "pii", "audit")
	for _, plaintext := range []string{"", "alice", strings.Repeat("x", 1<<20)} {
		ct := mustEncrypt(t, f.e, email, plaintext)
		if len(ct) != len(plaintext)+45 || generationOf(ct) != 1 {
			t.Fatalf("length %d, generation %d", len(ct), generationOf(ct))
		}
		mustDecrypt(t, f.e, email, ct, plaintext)
	}
	_, err := unboundtest.Encrypt(ctx, f.e, email, make([]byte, 1<<20+1))
	wantIs(t, err, reseal.ErrInvalidLength)

	ct := mustEncrypt(t, f.e, email, "alice")
	for name, scope := range map[string]reseal.Scope{
		"other ID":      {ID: "account.phone.v1", KeyName: "pii"},
		"other key set": {ID: "account.email.v1", KeyName: "audit"},
	} {
		if _, err := unboundtest.Decrypt(ctx, f.e, scope, ct); !errors.Is(err, reseal.ErrAuthenticationFailed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, scope := range map[string]reseal.Scope{
		"empty ID":        {ID: "", KeyName: "pii"},
		"empty key name":  {ID: "x", KeyName: ""},
		"unknown key set": {ID: "x", KeyName: "billing"},
	} {
		if _, err := unboundtest.Encrypt(ctx, f.e, scope, nil); !errors.Is(err, reseal.ErrInvalidScope) {
			t.Errorf("%s: encrypt: %v", name, err)
		}
		if _, err := unboundtest.Decrypt(ctx, f.e, scope, ct); !errors.Is(err, reseal.ErrInvalidScope) {
			t.Errorf("%s: decrypt: %v", name, err)
		}
		if c, err := f.e.ForUnbound(scope); !errors.Is(err, reseal.ErrInvalidScope) || c != nil {
			t.Errorf("%s: for: %v", name, err)
		}
	}
	for name, in := range map[string][]byte{
		"empty":        nil,
		"short":        ct[:44],
		"format":       append([]byte{2}, ct[1:]...),
		"generation 0": append([]byte{1, 0, 0, 0, 0}, ct[5:]...),
	} {
		_, err := unboundtest.Decrypt(ctx, f.e, email, in)
		if !errors.Is(err, reseal.ErrInvalidLength) && !errors.Is(err, reseal.ErrInvalidFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	unknown := bytes.Clone(ct)
	unknown[4] = 9
	_, err = unboundtest.Decrypt(ctx, f.e, email, unknown)
	wantIs(t, err, reseal.ErrKeyUnavailable)
}

// The managed Engine reads and writes the format of the core: the fixed
// vectors, which were produced outside this library, and the output of a
// static Engine, in both directions. It refuses the vectors with the key of
// 32 zero bytes, as the core does.
func TestSameFormatAsTheCore(t *testing.T) {
	raw, err := os.ReadFile("../testdata/v1_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		ID         string `json:"id"`
		KeyName    string `json:"key_name"`
		Generation uint32 `json:"generation"`
		KeyHex     string `json:"key_hex"`
		Plaintext  string `json:"plaintext_hex"`
		Ciphertext string `json:"ciphertext_hex"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for i, v := range vectors {
		var key [32]byte
		if n, err := hex.Decode(key[:], []byte(v.KeyHex)); err != nil || n != 32 {
			t.Fatal(err)
		}
		want, _ := hex.DecodeString(v.Plaintext)
		ct, _ := hex.DecodeString(v.Ciphertext)
		e, err := managed.NewEngine(ctx, managed.EngineConfig{
			NoMinRevisions: true,
			Store:          newStore(state(v.KeyName, 1, reseal.KeyMetadata{KeyName: v.KeyName, KeyID: "vector", Version: v.Generation, Status: reseal.KeyDecryptOnly})),
			Keys:           keys{"vector": key},
			KeyNames:       []string{v.KeyName}, LeaseDuration: lease, LoadTimeout: loadTimeout,
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := unboundtest.Decrypt(ctx, e, reseal.Scope{ID: v.ID, KeyName: v.KeyName}, ct)
		if key == ([32]byte{}) {
			wantIs(t, err, reseal.ErrKeyUnavailable)
			if got != nil {
				t.Fatalf("vector %d: plaintext %x under the zero key", i, got)
			}
			continue
		}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("vector %d: %x, %v", i, got, err)
		}
	}

	f := newEngine(t, newStore(piiV1()), "pii")
	static, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{row("pii", "k1", 1, true)}, Keys: engineKeys,
	})
	if err != nil {
		t.Fatal(err)
	}
	fromStatic, err := unboundtest.Encrypt(ctx, static, email, []byte("from static"))
	if err != nil {
		t.Fatal(err)
	}
	mustDecrypt(t, f.e, email, fromStatic, "from static")
	got, err := unboundtest.Decrypt(ctx, static, email, mustEncrypt(t, f.e, email, "from managed"))
	if err != nil || string(got) != "from managed" {
		t.Fatalf("%q, %v", got, err)
	}
}

// The lease ends exactly LeaseDuration after the start of the last Load that
// confirmed the state. Encryption and decryption stop; a successful Refresh resumes both.
func TestLeaseBoundary(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	ct := mustEncrypt(t, f.e, email, "alice")

	f.clock.Advance(lease - time.Nanosecond)
	mustDecrypt(t, f.e, email, mustEncrypt(t, f.e, email, "just before"), "just before")
	if rotate, err := unboundtest.NeedsRotation(ctx, f.e, email, ct); err != nil || rotate {
		t.Fatalf("%v, %v", rotate, err)
	}

	f.clock.Advance(time.Nanosecond)
	used := f.keys.Calls("k1")
	_, err := unboundtest.Encrypt(ctx, f.e, email, []byte("at the end"))
	wantIs(t, err, managed.ErrLeaseExpired)
	_, err = unboundtest.Decrypt(ctx, f.e, email, ct)
	wantIs(t, err, managed.ErrLeaseExpired)
	_, err = unboundtest.Reencrypt(ctx, f.e, email, ct)
	wantIs(t, err, managed.ErrLeaseExpired)
	_, err = unboundtest.NeedsRotation(ctx, f.e, email, ct)
	wantIs(t, err, managed.ErrLeaseExpired)
	if f.keys.Calls("k1") != used {
		t.Fatal("a refused operation reached the key provider")
	}

	refresh(t, f.e)
	mustDecrypt(t, f.e, email, mustEncrypt(t, f.e, email, "again"), "again")
}

// The lease runs from the start of the Load, not from its answer: a slow
// store does not lengthen it.
func TestLeaseRunsFromTheStartOfTheLoad(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	f.clock.Advance(10 * time.Second)
	started := f.clock.Now()
	f.store.set(func(s *fakeStore) { s.during = func() { f.clock.Advance(4 * time.Second) } })
	refresh(t, f.e)
	f.store.set(func(s *fakeStore) { s.during = nil })
	if got, _ := f.e.Status("pii"); !got.LeaseUntil.Equal(started.Add(lease)) {
		t.Fatalf("lease until %v, want %v", got.LeaseUntil, started.Add(lease))
	}
	f.clock.Advance(lease - 4*time.Second - time.Nanosecond)
	mustEncrypt(t, f.e, email, "v")
	f.clock.Advance(time.Nanosecond)
	_, err := unboundtest.Encrypt(ctx, f.e, email, nil)
	wantIs(t, err, managed.ErrLeaseExpired)
}

// Nothing but a confirmation by the store extends the lease.
func TestWhatDoesNotExtendTheLease(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(f fixture)
		want    error
	}{
		"store error":    {func(f fixture) { f.store.set(func(s *fakeStore) { s.fail = errors.New("down") }) }, managed.ErrStoreUnavailable},
		"store panic":    {func(f fixture) { f.store.set(func(s *fakeStore) { s.panics = "boom" }) }, managed.ErrStoreUnavailable},
		"missing":        {func(f fixture) { f.store.set(func(s *fakeStore) { s.omit = map[string]bool{"pii": true} }) }, managed.ErrStoreUnavailable},
		"returned twice": {func(f fixture) { f.store.set(func(s *fakeStore) { s.extra = []managed.KeySetState{piiV2(5)} }) }, managed.ErrStoreUnavailable},
		"older revision": {func(f fixture) {
			f.store.put(piiV2(3))
			refresh(t, f.e)
			f.clock.Advance(time.Second)
			f.store.put(piiV1())
		}, managed.ErrStoreUnavailable},
	} {
		f := newEngine(t, newStore(piiV1()), "pii")
		tc.prepare(f)
		before, _ := f.e.Status("pii")
		f.clock.Advance(time.Minute)
		wantIs(t, f.e.Refresh(ctx), tc.want)
		after, _ := f.e.Status("pii")
		if after != before {
			t.Errorf("%s: status changed from %+v to %+v", name, before, after)
		}
		// The state confirmed earlier keeps working until its own lease ends.
		mustEncrypt(t, f.e, email, "v")
		f.clock.Advance(before.LeaseUntil.Sub(f.clock.Now()))
		if _, err := unboundtest.Encrypt(ctx, f.e, email, nil); !errors.Is(err, managed.ErrLeaseExpired) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A Load that answers after its timeout confirms nothing, even if the
// answer is valid.
func TestLateLoadIsDiscarded(t *testing.T) {
	store := newStore(piiV1())
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true,
		Store:          store, Keys: engineKeys, KeyNames: []string{"pii"},
		LeaseDuration: time.Hour, LoadTimeout: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := e.Status("pii")
	store.put(piiV2(2))
	store.set(func(s *fakeStore) { s.late = true })
	wantIs(t, e.Refresh(ctx), managed.ErrStoreUnavailable)
	if after, _ := e.Status("pii"); after != before {
		t.Fatalf("a late answer was applied: %+v", after)
	}
}

// The same Revision with the same content extends the lease and nothing
// else: no key is resolved and the state stays in place.
func TestSameRevisionExtendsTheLease(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	mustEncrypt(t, f.e, email, "v")
	for range 5 {
		f.clock.Advance(lease - time.Second)
		refresh(t, f.e)
	}
	got, _ := f.e.Status("pii")
	if got.Revision != 1 || !got.LeaseUntil.Equal(f.clock.Now().Add(lease)) || f.keys.Calls("k1") != 1 {
		t.Fatalf("status %+v, %d keys resolved", got, f.keys.Calls("k1"))
	}
	mustEncrypt(t, f.e, email, "v")
}

// The administrator can set a shorter lease for a state, never a longer one.
func TestLeaseOfTheState(t *testing.T) {
	short := piiV1()
	short.Lease = 30 * time.Second
	f := newEngine(t, newStore(short), "pii")
	f.clock.Advance(30*time.Second - time.Nanosecond)
	mustEncrypt(t, f.e, email, "v")
	f.clock.Advance(time.Nanosecond)
	_, err := unboundtest.Encrypt(ctx, f.e, email, nil)
	wantIs(t, err, managed.ErrLeaseExpired)

	long := piiV1()
	long.Lease = time.Hour
	g := newEngine(t, newStore(long), "pii")
	g.clock.Advance(lease)
	_, err = unboundtest.Encrypt(ctx, g.e, email, nil)
	wantIs(t, err, managed.ErrLeaseExpired)
}

// A higher Revision switches the generation with the next Refresh, without
// any encryption in between. Old values stay readable.
func TestSwitchAndRollBack(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	old := mustEncrypt(t, f.e, email, "old")

	f.store.put(piiV2(2))
	if generationOf(mustEncrypt(t, f.e, email, "v")) != 1 {
		t.Fatal("switched without a Refresh")
	}
	refresh(t, f.e)
	fresh := mustEncrypt(t, f.e, email, "new")
	if generationOf(fresh) != 2 {
		t.Fatalf("generation %d", generationOf(fresh))
	}
	mustDecrypt(t, f.e, email, old, "old")
	mustDecrypt(t, f.e, email, fresh, "new")
	if rotate, err := unboundtest.NeedsRotation(ctx, f.e, email, old); err != nil || !rotate {
		t.Fatalf("%v, %v", rotate, err)
	}
	moved, err := unboundtest.Reencrypt(ctx, f.e, email, old)
	if err != nil || generationOf(moved) != 2 {
		t.Fatal(err)
	}
	mustDecrypt(t, f.e, email, moved, "old")

	// Rolling back is a new Revision too. Generation 2 stays readable.
	f.store.put(state("pii", 3, row("pii", "k1", 1, true), row("pii", "k2", 2, false)))
	refresh(t, f.e)
	if generationOf(mustEncrypt(t, f.e, email, "v")) != 1 {
		t.Fatal("did not roll back")
	}
	mustDecrypt(t, f.e, email, fresh, "new")

	// The old state at its old Revision is never applied again.
	f.store.put(piiV2(2))
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	if got, _ := f.e.Status("pii"); got.Revision != 3 || got.CurrentVersion != 1 {
		t.Fatalf("%+v", got)
	}
}

// Revoking the permission to encrypt stops encryption with the Refresh that
// sees it. Decryption continues. A revoked permission to decrypt stops that
// generation only.
func TestRevocation(t *testing.T) {
	f := newEngine(t, newStore(piiV2(1)), "pii")
	v2 := mustEncrypt(t, f.e, email, "two")

	f.store.put(state("pii", 2, row("pii", "k1", 1, false), row("pii", "k2", 2, false)))
	refresh(t, f.e)
	used := f.keys.Calls("k2")
	_, err := unboundtest.Encrypt(ctx, f.e, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	_, err = unboundtest.Reencrypt(ctx, f.e, email, v2)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	_, err = unboundtest.NeedsRotation(ctx, f.e, email, v2)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	// Reencrypt resolved the key once, to open the value.
	if f.keys.Calls("k2") != used+1 {
		t.Fatal("a revoked key was resolved to seal")
	}

	unreadable := row("pii", "k2", 2, false)
	unreadable.Status = reseal.KeyDisabled
	f.store.put(state("pii", 3, row("pii", "k1", 1, false), unreadable))
	refresh(t, f.e)
	_, err = unboundtest.Decrypt(ctx, f.e, email, v2)
	wantIs(t, err, reseal.ErrKeyUnavailable)

	// A generation that was never in the state is unknown.
	g := newEngine(t, newStore(piiV1()), "pii")
	_, err = unboundtest.Decrypt(ctx, g.e, email, v2)
	wantIs(t, err, reseal.ErrKeyUnavailable)
}

// The same Revision with other content stops encryption until a higher
// Revision arrives. Decryption continues while the lease lasts, and the
// lease is not extended.
func TestConflictingStateStopsEncryption(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	ct := mustEncrypt(t, f.e, email, "v")
	before, _ := f.e.Status("pii")

	for name, other := range map[string]managed.KeySetState{
		"another key": state("pii", 1, row("pii", "k3", 1, true)),
		"another deadline": state("pii", 1, func() reseal.KeyMetadata {
			m := row("pii", "k1", 1, true)
			m.ExpiresAt = farFuture.Add(time.Hour)
			return m
		}()),
		"an extra row":  state("pii", 1, row("pii", "k1", 1, true), row("pii", "k2", 2, false)),
		"another lease": {KeyName: "pii", Revision: 1, Versions: []reseal.KeyMetadata{row("pii", "k1", 1, true)}, Lease: time.Second},
	} {
		g := newEngine(t, newStore(piiV1()), "pii")
		g.store.put(other)
		wantIs(t, g.e.Refresh(ctx), managed.ErrStoreUnavailable)
		if got, _ := g.e.Status("pii"); !got.Conflict {
			t.Errorf("%s: not reported as a conflict", name)
		}
	}

	f.store.put(state("pii", 1, row("pii", "k3", 1, true)))
	f.clock.Advance(time.Second)
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	after, _ := f.e.Status("pii")
	if !after.Conflict || !after.LeaseUntil.Equal(before.LeaseUntil) || after.Revision != 1 {
		t.Fatalf("%+v", after)
	}
	_, err := unboundtest.Encrypt(ctx, f.e, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	mustDecrypt(t, f.e, email, ct, "v")

	// The original content again does not clear the conflict: which of the
	// two answers was right is unknown.
	f.store.put(piiV1())
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	_, err = unboundtest.Encrypt(ctx, f.e, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)

	f.store.put(piiV2(2))
	refresh(t, f.e)
	if got, _ := f.e.Status("pii"); got.Conflict {
		t.Fatal("conflict not cleared by a higher revision")
	}
	if generationOf(mustEncrypt(t, f.e, email, "v")) != 2 {
		t.Fatal("did not switch")
	}
}

// A generation whose status alone changed under the same Revision is other
// content too: a store that withdraws the permission to decrypt without a
// new Revision does not extend the lease.
func TestChangedStatusUnderTheSameRevisionConflicts(t *testing.T) {
	f := newEngine(t, newStore(piiV2(1)), "pii")
	before, _ := f.e.Status("pii")
	f.store.put(state("pii", 1, retired("pii", "k1", 1), row("pii", "k2", 2, true)))
	f.clock.Advance(time.Second)
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	after, _ := f.e.Status("pii")
	if !after.Conflict || !after.LeaseUntil.Equal(before.LeaseUntil) {
		t.Fatalf("%+v", after)
	}
	_, err := unboundtest.Encrypt(ctx, f.e, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)
}

// The real key behind a generation never changes. A higher Revision that
// maps a known generation to another key is refused: the applied state
// stays, encryption stops, the lease is not renewed, and no older answer
// clears the conflict. A corrected, still higher Revision recovers.
func TestRemappedGenerationIsRefused(t *testing.T) {
	for name, remapped := range map[string]managed.KeySetState{
		"current generation":  state("pii", 2, row("pii", "k2", 1, true)),
		"readable generation": state("pii", 2, row("pii", "k3", 1, false), row("pii", "k2", 2, true)),
	} {
		f := newEngine(t, newStore(piiV1()), "pii")
		old := mustEncrypt(t, f.e, email, "old")
		before, _ := f.e.Status("pii")
		used := f.keys.Calls("k1") + f.keys.Calls("k2")

		f.clock.Advance(time.Second)
		f.store.put(remapped)
		wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
		after, _ := f.e.Status("pii")
		if after.Revision != 1 || after.CurrentVersion != 1 || !after.Conflict || !after.LeaseUntil.Equal(before.LeaseUntil) {
			t.Fatalf("%s: %+v", name, after)
		}
		_, err := unboundtest.Encrypt(ctx, f.e, email, nil)
		wantIs(t, err, reseal.ErrKeyUnavailable)
		mustDecrypt(t, f.e, email, old, "old")
		if rotate, err := unboundtest.NeedsRotation(ctx, f.e, email, old); err != nil || rotate {
			t.Fatalf("%s: %v, %v", name, rotate, err)
		}

		// Neither the state that was applied, nor the refused one again,
		// nor another state at the refused Revision resumes encryption.
		for _, st := range []managed.KeySetState{piiV1(), remapped, piiV2(2)} {
			f.store.put(st)
			wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
			if got, _ := f.e.Status("pii"); got != after {
				t.Fatalf("%s: revision %d changed the state to %+v", name, st.Revision, got)
			}
		}
		// A higher Revision that is still remapped is refused as well.
		worse := remapped
		worse.Revision = 3
		f.store.put(worse)
		wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
		f.store.put(piiV2(3))
		wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
		// The Decrypt above resolved one key; no refused Encrypt did.
		if f.keys.Calls("k1")+f.keys.Calls("k2") != used+1 {
			t.Fatalf("%s: a refused Encrypt resolved a key", name)
		}

		f.store.put(piiV2(4))
		refresh(t, f.e)
		if got, _ := f.e.Status("pii"); got.Revision != 4 || got.Conflict {
			t.Fatalf("%s: %+v after the correction", name, got)
		}
		if generationOf(mustEncrypt(t, f.e, email, "v")) != 2 {
			t.Fatalf("%s: did not switch", name)
		}
		mustDecrypt(t, f.e, email, old, "old")
	}
}

// The rule covers every generation the Engine knows, not only the current
// one: remapping a generation that is only readable would make its values
// unreadable.
func TestRemappedReadableGenerationIsRefused(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	old := mustEncrypt(t, f.e, email, "old")
	f.store.put(piiV2(2))
	refresh(t, f.e)

	f.store.put(state("pii", 3, row("pii", "k3", 1, false), row("pii", "k2", 2, true)))
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	if got, _ := f.e.Status("pii"); got.Revision != 2 || !got.Conflict {
		t.Fatalf("%+v", got)
	}
	_, err := unboundtest.Encrypt(ctx, f.e, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	mustDecrypt(t, f.e, email, old, "old")

	// Retiring a generation by disabling it and adding a new
	// one is no contradiction.
	f.store.put(state("pii", 4, retired("pii", "k1", 1), row("pii", "k2", 2, false), row("pii", "k3", 3, true)))
	refresh(t, f.e)
	_, err = unboundtest.Decrypt(ctx, f.e, email, old)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	if generationOf(mustEncrypt(t, f.e, email, "v")) != 3 {
		t.Fatal("did not switch")
	}
}

// A generation never leaves its key set. Otherwise it could come back with
// another real key without the Engine seeing both at once: revision 1 has
// generation 1 on k1, revision 2 only generation 2, revision 3 generation 1
// on k2.
func TestDroppedGenerationIsRefused(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	old := mustEncrypt(t, f.e, email, "old")
	before, _ := f.e.Status("pii")

	f.clock.Advance(time.Second)
	f.store.put(state("pii", 2, row("pii", "k2", 2, true)))
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	after, _ := f.e.Status("pii")
	if after.Revision != 1 || !after.Conflict || !after.LeaseUntil.Equal(before.LeaseUntil) {
		t.Fatalf("%+v", after)
	}
	_, err := unboundtest.Encrypt(ctx, f.e, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)

	// The generation comes back on another key: refused as a remap.
	f.store.put(state("pii", 3, row("pii", "k2", 1, true)))
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	if got, _ := f.e.Status("pii"); got != after {
		t.Fatalf("%+v", got)
	}
	_, err = unboundtest.Encrypt(ctx, f.e, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	mustDecrypt(t, f.e, email, old, "old")

	// A read-only generation is protected in the same way.
	f.store.put(piiV2(4))
	refresh(t, f.e)
	f.store.put(state("pii", 5, row("pii", "k2", 2, true)))
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	if got, _ := f.e.Status("pii"); got.Revision != 4 || !got.Conflict {
		t.Fatalf("%+v", got)
	}

	// Recovery: every known generation is back, with its key.
	f.store.put(state("pii", 6, retired("pii", "k1", 1), row("pii", "k2", 2, true)))
	refresh(t, f.e)
	if got, _ := f.e.Status("pii"); got.Revision != 6 || got.Conflict {
		t.Fatalf("%+v", got)
	}
	if generationOf(mustEncrypt(t, f.e, email, "v")) != 2 {
		t.Fatal("did not resume")
	}
}

// A slow Load can use up the whole lease. The state still replaces an older
// one — a revocation must not wait — but the key set is not confirmed.
func TestLeaseAlreadyOverWhenApplied(t *testing.T) {
	short := func(revision uint64, write bool) managed.KeySetState {
		st := state("pii", revision, row("pii", "k1", 1, write))
		st.Lease = time.Second
		return st
	}
	for name, tc := range map[string]struct {
		took time.Duration
		ok   bool
	}{
		"just in time":    {time.Second - time.Nanosecond, true},
		"exactly the end": {time.Second, false},
		"too slow":        {2 * time.Second, false},
	} {
		f := newEngine(t, newStore(piiV1()), "pii")
		f.store.put(short(2, true))
		f.store.set(func(s *fakeStore) { s.during = func() { f.clock.Advance(tc.took) } })
		err := f.e.Refresh(ctx)
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, managed.ErrStoreUnavailable)) {
			t.Fatalf("%s: %v", name, err)
		}
		// Applied in every case: there is no way back to revision 1.
		if got, _ := f.e.Status("pii"); got.Revision != 2 {
			t.Fatalf("%s: %+v", name, got)
		}
		_, err = unboundtest.Encrypt(ctx, f.e, email, nil)
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, managed.ErrLeaseExpired)) {
			t.Fatalf("%s: encrypt: %v", name, err)
		}
	}

	// At start: an Engine without a usable lease is not built.
	for name, tc := range map[string]struct {
		took time.Duration
		ok   bool
	}{"just in time": {time.Second - time.Nanosecond, true}, "exactly the end": {time.Second, false}} {
		clock := newClock()
		store := newStore(short(1, true))
		store.during = func() { clock.Advance(tc.took) }
		e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
			NoMinRevisions: true,
			Store:          store, Keys: engineKeys, KeyNames: []string{"pii"},
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		}, clock.Now)
		if tc.ok != (err == nil) || tc.ok != (e != nil) || (!tc.ok && !errors.Is(err, managed.ErrStoreUnavailable)) {
			t.Fatalf("at start, %s: %v", name, err)
		}
	}
}

// A Refresh that waits for another one gives up when its context ends,
// without calling the store.
func TestQueuedRefreshIsCancellable(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	entered, release := make(chan struct{}), make(chan struct{})
	f.store.set(func(s *fakeStore) {
		s.during = func() {
			close(entered)
			<-release
		}
	})
	first := make(chan error, 1)
	go func() { first <- f.e.Refresh(ctx) }()
	<-entered

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	wantIs(t, f.e.Refresh(canceled), context.Canceled)
	short, cancelShort := context.WithTimeout(ctx, 5*time.Millisecond)
	defer cancelShort()
	wantIs(t, f.e.Refresh(short), context.DeadlineExceeded)
	// A waiting call that is canceled later returns then.
	later, cancelLater := context.WithCancel(ctx)
	waiting := make(chan error, 1)
	go func() { waiting <- f.e.Refresh(later) }()
	select {
	case err := <-waiting:
		t.Fatalf("the queued call returned %v before it was canceled", err)
	case <-time.After(20 * time.Millisecond):
	}
	cancelLater()
	wantIs(t, <-waiting, context.Canceled)

	if f.store.Calls() != 2 {
		t.Fatalf("%d store calls, want the initial one and the one in flight", f.store.Calls())
	}
	f.store.set(func(s *fakeStore) { s.during = nil })
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	refresh(t, f.e)
}

// With several key sets, those the store confirms are updated and the
// others keep their state and their lease.
func TestPartialAnswer(t *testing.T) {
	audit := reseal.Scope{ID: "log.actor.v1", KeyName: "audit"}
	f := newEngine(t, newStore(piiV1(), state("audit", 1, row("audit", "audit1", 1, true))), "pii", "audit")
	f.clock.Advance(lease - time.Second)
	f.store.put(piiV2(2))
	f.store.set(func(s *fakeStore) { s.omit = map[string]bool{"audit": true} })
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	if generationOf(mustEncrypt(t, f.e, email, "v")) != 2 {
		t.Fatal("the confirmed key set was not updated")
	}
	mustEncrypt(t, f.e, audit, "v")
	f.clock.Advance(time.Second)
	_, err := unboundtest.Encrypt(ctx, f.e, audit, nil)
	wantIs(t, err, managed.ErrLeaseExpired)
	mustEncrypt(t, f.e, email, "v")
	if _, ok := f.e.Status("billing"); ok {
		t.Fatal("status of a key set that is not served")
	}
}

// The deadline of the key applies as in the core.
func TestDeadline(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	deadline := f.clock.Now().Add(time.Minute)
	expiring := row("pii", "k1", 1, true)
	expiring.ExpiresAt = deadline
	f.store.put(state("pii", 2, expiring))
	refresh(t, f.e)
	f.clock.Advance(time.Minute - time.Nanosecond)
	ct := mustEncrypt(t, f.e, email, "v")
	f.clock.Advance(time.Nanosecond)
	_, err := unboundtest.Encrypt(ctx, f.e, email, nil)
	wantIs(t, err, reseal.ErrEncryptionExpired)
	_, err = unboundtest.Reencrypt(ctx, f.e, email, ct)
	wantIs(t, err, reseal.ErrEncryptionExpired)
	mustDecrypt(t, f.e, email, ct, "v")

}

// Encrypting and decrypting never call the store.
func TestOperationsDoNotCallTheStore(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	c, err := f.e.ForUnbound(email)
	if err != nil {
		t.Fatal(err)
	}
	calls := f.store.Calls()
	for range 100 {
		ct, err := c.Encrypt(ctx, []byte("v"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Decrypt(ctx, ct); err != nil {
			t.Fatal(err)
		}
		if _, err := c.NeedsRotation(ctx, ct); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Reencrypt(ctx, ct); err != nil {
			t.Fatal(err)
		}
	}
	if f.store.Calls() != calls || calls != 1 {
		t.Fatalf("%d store calls, want the single initial one", f.store.Calls())
	}
}

// A switch while the old key fails: the failure of a key that is no longer
// the current one does not fail the call. Encrypt starts over with the new
// state.
func TestSwitchWhileTheOldKeyFails(t *testing.T) {
	store := newStore(piiV1())
	provider := &failingKeys{keys: engineKeys, fail: map[string]bool{"k1": true}}
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true,
		Store:          store, Keys: provider, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Without a switch the failure is reported.
	_, err = unboundtest.Encrypt(ctx, e, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	var once sync.Once
	provider.during = func() {
		once.Do(func() {
			store.put(piiV2(2))
			refresh(t, e)
		})
	}
	if ct := mustEncrypt(t, e, email, "v"); generationOf(ct) != 2 {
		t.Fatalf("generation %d", generationOf(ct))
	}
	// An ended context wins over the retry.
	canceled, cancel := context.WithCancel(ctx)
	provider.fail["k2"] = true
	provider.during = cancel
	_, err = unboundtest.Encrypt(canceled, e, email, nil)
	wantIs(t, err, context.Canceled)
}

// failingKeys is a KeyProvider that fails for chosen keys.
type failingKeys struct {
	keys
	fail   map[string]bool
	during func()
}

func (k *failingKeys) Resolve(ctx context.Context, keyID string) ([32]byte, error) {
	if k.during != nil {
		k.during()
	}
	if k.fail[keyID] {
		return [32]byte{}, errors.New("test: key store down")
	}
	return k.keys.Resolve(ctx, keyID)
}

// When the state is revoked or expires while the key is resolved, the value
// is not sealed at all.
func TestRevocationAndExpiryWhileResolvingTheKey(t *testing.T) {
	for name, tc := range map[string]struct {
		during func(f fixture)
		want   error
	}{
		"revoked": {func(f fixture) {
			f.store.put(state("pii", 2, row("pii", "k1", 1, false)))
			refresh(t, f.e)
		}, reseal.ErrKeyUnavailable},
		"lease ended":    {func(f fixture) { f.clock.Advance(lease) }, managed.ErrLeaseExpired},
		"deadline ended": {func(f fixture) { f.clock.Advance(farFuture.Sub(f.clock.Now())); refresh(t, f.e) }, reseal.ErrEncryptionExpired},
		"conflict": {func(f fixture) {
			f.store.put(state("pii", 1, row("pii", "k3", 1, true)))
			_ = f.e.Refresh(ctx)
		}, reseal.ErrKeyUnavailable},
	} {
		f := newEngine(t, newStore(piiV1()), "pii")
		var once sync.Once
		f.keys.whileResolving(func(string) { once.Do(func() { tc.during(f) }) })
		ct, err := unboundtest.Encrypt(ctx, f.e, email, []byte("v"))
		if !errors.Is(err, tc.want) || ct != nil {
			t.Errorf("%s: %x, %v", name, ct, err)
		}
		if f.keys.Calls("k1") != 1 {
			t.Errorf("%s: %d keys resolved, want 1", name, f.keys.Calls("k1"))
		}
	}
}

// A store that switches on every attempt cannot make Encrypt loop forever.
func TestEndlessSwitchingIsBounded(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	revision := uint64(1)
	f.keys.whileResolving(func(string) {
		revision++
		f.store.put(piiV2(revision))
		refresh(t, f.e)
	})
	_, err := unboundtest.Encrypt(ctx, f.e, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	if revision != 4 {
		t.Fatalf("%d attempts, want 3", revision-1)
	}
}

// blockingKeys is a KeyProvider that lets the test act while Resolve waits,
// and fails when the test says so.
type blockingKeys struct {
	keys
	during func(keyID string)
	fail   error
}

func (k *blockingKeys) Resolve(ctx context.Context, keyID string) ([32]byte, error) {
	if k.during != nil {
		k.during(keyID)
	}
	if k.fail != nil {
		return [32]byte{}, k.fail
	}
	return k.keys.Resolve(ctx, keyID)
}

// A switch while the key is being resolved: Encrypt does not seal under the
// old state and starts over with the new one. A decryption whose permission is revoked
// while its key is being resolved is refused.
func TestStateChangeWhileResolvingTheKey(t *testing.T) {
	store := newStore(piiV1())
	clock := newClock()
	provider := &blockingKeys{keys: engineKeys}
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true,
		Store:          store, Keys: provider, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	old := mustEncrypt(t, e, email, "old")

	var once sync.Once
	provider.during = func(string) {
		once.Do(func() {
			store.put(piiV2(2))
			refresh(t, e)
		})
	}
	ct := mustEncrypt(t, e, email, "v")
	if generationOf(ct) != 2 {
		t.Fatalf("sealed with generation %d after the switch", generationOf(ct))
	}
	mustDecrypt(t, e, email, ct, "v")

	once = sync.Once{}
	provider.during = func(string) {
		once.Do(func() {
			unreadable := row("pii", "k1", 1, false)
			unreadable.Status = reseal.KeyDisabled
			store.put(state("pii", 3, unreadable, row("pii", "k2", 2, true)))
			refresh(t, e)
		})
	}
	_, err = unboundtest.Decrypt(ctx, e, email, old)
	wantIs(t, err, reseal.ErrKeyUnavailable)

	provider.during = nil
	const marker = "SECRET-key-provider"
	provider.fail = errors.New(marker)
	_, err = unboundtest.Encrypt(ctx, e, email, nil)
	if !errors.Is(err, reseal.ErrKeyUnavailable) || strings.Contains(fmt.Sprintf("%v %#v", err, err), marker) {
		t.Fatalf("%#v", err)
	}
}

// Neither a store error nor a panic value reaches the caller.
func TestStoreDetailsAreNotExposed(t *testing.T) {
	const marker = "SECRET-store-dsn"
	cause := errors.New("connect: " + marker)
	for name, setup := range map[string]func(*fakeStore){
		"error": func(s *fakeStore) { s.fail = cause },
		"panic": func(s *fakeStore) { s.panics = cause },
	} {
		f := newEngine(t, newStore(piiV1()), "pii")
		f.store.set(setup)
		err := f.e.Refresh(ctx)
		if !errors.Is(err, managed.ErrStoreUnavailable) || errors.Is(err, cause) || strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), marker) {
			t.Errorf("%s: %#v", name, err)
		}
		s := newStore(piiV1())
		setup(s)
		_, err = managed.NewEngine(ctx, managed.EngineConfig{
			NoMinRevisions: true,
			Store:          s, Keys: engineKeys, KeyNames: []string{"pii"},
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		})
		if !errors.Is(err, managed.ErrStoreUnavailable) || strings.Contains(fmt.Sprintf("%v %#v", err, err), marker) {
			t.Errorf("%s at start: %#v", name, err)
		}
	}
}

func TestEndedContext(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	ct := mustEncrypt(t, f.e, email, "v")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	calls, used := f.store.Calls(), f.keys.Calls("k1")
	_, err := unboundtest.Encrypt(canceled, f.e, email, nil)
	wantIs(t, err, context.Canceled)
	_, err = unboundtest.Decrypt(canceled, f.e, email, ct)
	wantIs(t, err, context.Canceled)
	_, err = unboundtest.Reencrypt(canceled, f.e, email, ct)
	wantIs(t, err, context.Canceled)
	_, err = unboundtest.NeedsRotation(canceled, f.e, email, ct)
	wantIs(t, err, context.Canceled)
	wantIs(t, f.e.Refresh(canceled), context.Canceled)
	if f.store.Calls() != calls || f.keys.Calls("k1") != used {
		t.Fatal("an ended context reached the store or the key provider")
	}
}

// Writers encrypt while the administrator switches generations and the
// Engine refreshes. Once a Refresh that applied a Revision has returned, no
// writer seals with an older state, and every value stays readable.
func TestConcurrentSwitching(t *testing.T) {
	store := newStore(piiV1())
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true,
		Store:          store, Keys: engineKeys, KeyNames: []string{"pii"},
		LeaseDuration: time.Hour, LoadTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	// epoch counts the switches: it is odd while a Refresh that applies a
	// new state runs, and even otherwise. applied is the generation of the
	// state of the last even epoch.
	var epoch atomic.Uint64
	var applied atomic.Uint32
	applied.Store(1)
	var stop atomic.Bool
	var wg sync.WaitGroup
	const writers = 8
	// done counts the seals of each writer. The administrator waits for
	// every writer between two switches, so that one call meets at most one
	// switch: a call that met three in a row would give up, by design.
	var done [writers]atomic.Int64
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				before, want := epoch.Load(), applied.Load()
				ct, err := unboundtest.Encrypt(ctx, e, email, []byte("v"))
				after := epoch.Load()
				if err != nil {
					t.Errorf("encrypt: %v", err)
					return
				}
				done[w].Add(1)
				// A call that ran entirely between two switches must have
				// sealed with the state applied in that interval.
				if g := generationOf(ct); before == after && before%2 == 0 && g != want {
					t.Errorf("sealed with generation %d while %d was applied", g, want)
					return
				}
				if _, err := unboundtest.Decrypt(ctx, e, email, ct); err != nil {
					t.Errorf("decrypt: %v", err)
					return
				}
			}
		}()
	}
	for revision := uint64(2); revision <= 40; revision++ {
		// Let every writer finish a call between two switches.
		var seen [writers]int64
		for w := range seen {
			seen[w] = done[w].Load()
		}
		for w := range seen {
			for done[w].Load() <= seen[w] && !t.Failed() {
				runtime.Gosched()
			}
		}
		next := uint32(revision%2 + 1) // alternates between generation 1 and 2
		if next == 2 {
			store.put(state("pii", revision, row("pii", "k1", 1, false), row("pii", "k2", 2, true)))
		} else {
			store.put(state("pii", revision, row("pii", "k1", 1, true), row("pii", "k2", 2, false)))
		}
		epoch.Add(1)
		if err := e.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		applied.Store(next)
		epoch.Add(1)
	}
	stop.Store(true)
	wg.Wait()
}

// zeroKeys is a KeyProvider with the mistake of returning no error for a key
// it does not have.
type zeroKeys struct{}

func (zeroKeys) Resolve(context.Context, string) ([32]byte, error) { return [32]byte{}, nil }

// A provider that returns the key of 32 zero bytes without an error does not
// get a value sealed under it.
func TestZeroKeyIsRefused(t *testing.T) {
	store := newStore(state("pii", 1, row("pii", "k1", 1, true)))
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true,
		Store:          store, Keys: zeroKeys{}, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	out, err := unboundtest.Encrypt(ctx, e, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
}

// A value that somebody made under the key of 32 zero bytes does not open when
// the provider returns that key without an error.
func TestManagedZeroKeyOpensNothing(t *testing.T) {
	provider := watch(keys{"missing": {}, "k2": {2}})
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true,
		Store:          newStore(state("pii", 1, row("pii", "missing", 1, false), row("pii", "k2", 2, true))),
		Keys:           provider, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	unbound, err := e.ForUnbound(email)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := e.For(email, "tenant", "user")
	if err != nil {
		t.Fatal(err)
	}
	record := []reseal.Identifier{reseal.ID("tenant", "tenant-7"), reseal.ID("user", "user-42")}
	// The two ciphertexts that FORMAT.md writes out.
	forged, _ := hex.DecodeString("0100000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a336228f1d86866f22c2446229d9383ccb1d95")
	forgedBound, _ := hex.DecodeString("0100000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a336226200cfbc49fbce9d642bffe3715166aa")
	for name, open := range map[string]func() ([]byte, error){
		"Decrypt, unbound":   func() ([]byte, error) { return unbound.Decrypt(ctx, forged) },
		"Reencrypt, unbound": func() ([]byte, error) { return unbound.Reencrypt(ctx, forged) },
		"Decrypt, bound":     func() ([]byte, error) { return bound.Decrypt(ctx, forgedBound, record...) },
		"Reencrypt, bound":   func() ([]byte, error) { return bound.Reencrypt(ctx, forgedBound, record...) },
	} {
		t.Run(name, func(t *testing.T) {
			out, err := open()
			wantIs(t, err, reseal.ErrKeyUnavailable)
			if out != nil {
				t.Fatalf("got %x", out)
			}
		})
	}
	if provider.calls["k2"] != 0 {
		t.Fatal("Reencrypt resolved the sealing key")
	}
}

// closingContext closes an Engine from inside its n-th call of Err: a Close
// that arrives at exactly that point of an operation.
type closingContext struct {
	context.Context
	calls, at int
	fired     bool
	close     func()
}

func (c *closingContext) Err() error {
	c.calls++
	if c.calls == c.at {
		c.fired = true
		c.close()
	}
	return c.Context.Err()
}

// Whatever the point at which Close arrives during an Encrypt, nothing is
// sealed afterwards: the last check runs under the lock that orders sealing,
// after the last point where the call can be interrupted.
func TestNothingIsSealedAfterClose(t *testing.T) {
	for at := 1; ; at++ {
		f := newEngine(t, newStore(piiV1()), "pii")
		c := &closingContext{Context: ctx, at: at, close: func() { _ = f.e.Close() }}
		out, err := unboundtest.Encrypt(c, f.e, email, []byte("v"))
		if !c.fired {
			// The call ended before its at-th check: every point was tried.
			if err != nil || at == 1 {
				t.Fatalf("no check of the context was reached: %v", err)
			}
			return
		}
		if out != nil || !errors.Is(err, managed.ErrClosed) {
			t.Fatalf("Close at check %d of the context: got %x, %v, want ErrClosed", at, out, err)
		}
	}
}

// endingContext ends right after the next call of Err once it is armed:
// that call still finds the context alive.
type endingContext struct {
	context.Context
	armed, ended bool
}

func (c *endingContext) Err() error {
	if c.ended {
		return context.Canceled
	}
	c.ended = c.armed
	return nil
}

// A context that ends after the check that follows Resolve is noticed by the
// last check before the seal.
func TestContextThatEndsBeforeTheSeal(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	c := &endingContext{Context: ctx}
	f.keys.whileResolving(func(string) { c.armed = true })
	out, err := unboundtest.Encrypt(c, f.e, email, []byte("v"))
	wantIs(t, err, context.Canceled)
	if out != nil {
		t.Fatalf("got %x", out)
	}
}
