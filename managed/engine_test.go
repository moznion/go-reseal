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

// counter is a test-only Consume with a finite number of slots per real key.
type counter struct {
	mu     sync.Mutex
	left   map[string]int
	used   map[string]int
	before func(req reseal.UsageRequest) // runs inside Consume, before the slot is taken
}

func newCounter(left map[string]int) *counter {
	return &counter{left: left, used: map[string]int{}}
}

func (c *counter) Consume(_ context.Context, req reseal.UsageRequest) error {
	c.mu.Lock()
	before := c.before
	c.mu.Unlock()
	if before != nil {
		before(req)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.left[req.KeyID] <= 0 {
		return errors.New("test: exhausted")
	}
	c.left[req.KeyID]--
	c.used[req.KeyID]++
	return nil
}

func (c *counter) Used(keyID string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used[keyID]
}

// Test-only keys. Never use them outside tests.
var engineKeys = keys{"k1": {1}, "k2": {2}, "k3": {3}, "audit1": {9}}

var farFuture = time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)

func row(name, keyID string, version uint32, write bool) reseal.KeyMetadata {
	m := reseal.KeyMetadata{KeyName: name, KeyID: keyID, Version: version, CanDecrypt: true}
	if write {
		m.CanEncrypt, m.ExpiresAt, m.MaxEncryptions = true, farFuture, 1000
	}
	return m
}

func state(name string, revision uint64, rows ...reseal.KeyMetadata) managed.KeySetState {
	return managed.KeySetState{KeyName: name, Revision: revision, Versions: rows}
}

// pii at revision 1: generation 1 (k1) is current.
// retired is a generation without permissions.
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
	slots *counter
}

func newEngine(t testing.TB, store *fakeStore, names ...string) fixture {
	t.Helper()
	clock := newClock()
	slots := newCounter(map[string]int{"k1": 1000, "k2": 1000, "k3": 1000, "audit1": 1000})
	e, err := managed.NewEngineWithClock(context.Background(), managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: slots.Consume, KeyNames: names,
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{e: e, store: store, clock: clock, slots: slots}
}

var (
	ctx   = context.Background()
	email = reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
)

func generationOf(ct []byte) uint32 { return binary.BigEndian.Uint32(ct[1:5]) }

func mustEncrypt(t testing.TB, e *managed.Engine, scope reseal.Scope, plaintext string) []byte {
	t.Helper()
	ct, err := e.Encrypt(ctx, scope, []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

func mustDecrypt(t testing.TB, e *managed.Engine, scope reseal.Scope, ct []byte, want string) {
	t.Helper()
	pt, err := e.Decrypt(ctx, scope, ct)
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
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}
	if _, err := managed.NewEngine(ctx, ok); err != nil {
		t.Fatal(err)
	}
	calls := store.Calls()
	for name, change := range map[string]func(*managed.EngineConfig){
		"nil store":             func(c *managed.EngineConfig) { c.Store = nil },
		"nil keys":              func(c *managed.EngineConfig) { c.Keys = nil },
		"nil consume":           func(c *managed.EngineConfig) { c.Consume = nil },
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
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: store, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: names,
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
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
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
		"write without read": state("pii", 2, func() reseal.KeyMetadata {
			m := good
			m.CanDecrypt = false
			return m
		}()),
		"write without deadline": state("pii", 2, func() reseal.KeyMetadata {
			m := good
			m.ExpiresAt = time.Time{}
			return m
		}()),
		"limit above 2^32": state("pii", 2, func() reseal.KeyMetadata {
			m := good
			m.MaxEncryptions = 1<<32 + 1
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
	// The limit of 2^32 itself is valid.
	f := newEngine(t, newStore(piiV1()), "pii")
	max := row("pii", "k2", 2, true)
	max.MaxEncryptions = 1 << 32
	f.store.put(state("pii", 2, row("pii", "k1", 1, false), max))
	refresh(t, f.e)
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
	_, err := f.e.Encrypt(ctx, email, make([]byte, 1<<20+1))
	wantIs(t, err, reseal.ErrInvalidLength)

	ct := mustEncrypt(t, f.e, email, "alice")
	for name, scope := range map[string]reseal.Scope{
		"other ID":      {ID: "account.phone.v1", KeyName: "pii"},
		"other key set": {ID: "account.email.v1", KeyName: "audit"},
	} {
		if _, err := f.e.Decrypt(ctx, scope, ct); !errors.Is(err, reseal.ErrAuthenticationFailed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, scope := range map[string]reseal.Scope{
		"empty ID":        {ID: "", KeyName: "pii"},
		"empty key name":  {ID: "x", KeyName: ""},
		"unknown key set": {ID: "x", KeyName: "billing"},
	} {
		if _, err := f.e.Encrypt(ctx, scope, nil); !errors.Is(err, reseal.ErrInvalidScope) {
			t.Errorf("%s: encrypt: %v", name, err)
		}
		if _, err := f.e.Decrypt(ctx, scope, ct); !errors.Is(err, reseal.ErrInvalidScope) {
			t.Errorf("%s: decrypt: %v", name, err)
		}
		if c, err := f.e.For(scope); !errors.Is(err, reseal.ErrInvalidScope) || c != nil {
			t.Errorf("%s: for: %v", name, err)
		}
	}
	for name, in := range map[string][]byte{
		"empty":        nil,
		"short":        ct[:44],
		"format":       append([]byte{2}, ct[1:]...),
		"generation 0": append([]byte{1, 0, 0, 0, 0}, ct[5:]...),
	} {
		_, err := f.e.Decrypt(ctx, email, in)
		if !errors.Is(err, reseal.ErrInvalidLength) && !errors.Is(err, reseal.ErrInvalidFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	unknown := bytes.Clone(ct)
	unknown[4] = 9
	_, err = f.e.Decrypt(ctx, email, unknown)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	if f.slots.Used("k1") != 4 {
		t.Fatalf("used %d slots, want 4: one per seal, none for decryption or refusals", f.slots.Used("k1"))
	}
}

// The managed Engine reads and writes the format of the core: the fixed
// vectors, which were produced outside this library, and the output of a
// static Engine, in both directions.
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
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store:    newStore(state(v.KeyName, 1, reseal.KeyMetadata{KeyName: v.KeyName, KeyID: "vector", Version: v.Generation, CanDecrypt: true})),
			Keys:     keys{"vector": key},
			Consume:  newCounter(nil).Consume,
			KeyNames: []string{v.KeyName}, LeaseDuration: lease, LoadTimeout: loadTimeout,
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.Decrypt(ctx, reseal.Scope{ID: v.ID, KeyName: v.KeyName}, ct)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("vector %d: %x, %v", i, got, err)
		}
	}

	f := newEngine(t, newStore(piiV1()), "pii")
	static, err := reseal.NewStatic(reseal.StaticConfig{
		Unbound:  reseal.AllowUnbound,
		Metadata: []reseal.KeyMetadata{row("pii", "k1", 1, true)}, Keys: engineKeys, Consume: newCounter(map[string]int{"k1": 10}).Consume,
	})
	if err != nil {
		t.Fatal(err)
	}
	fromStatic, err := static.Encrypt(ctx, email, []byte("from static"))
	if err != nil {
		t.Fatal(err)
	}
	mustDecrypt(t, f.e, email, fromStatic, "from static")
	got, err := static.Decrypt(ctx, email, mustEncrypt(t, f.e, email, "from managed"))
	if err != nil || string(got) != "from managed" {
		t.Fatalf("%q, %v", got, err)
	}
}

// The lease ends exactly LeaseDuration after the start of the last Load that
// confirmed the state, whatever slots are left. Encryption and decryption
// stop; a successful Refresh resumes both.
func TestLeaseBoundary(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	ct := mustEncrypt(t, f.e, email, "alice")

	f.clock.Advance(lease - time.Nanosecond)
	mustDecrypt(t, f.e, email, mustEncrypt(t, f.e, email, "just before"), "just before")
	if rotate, err := f.e.NeedsRotation(ctx, email, ct); err != nil || rotate {
		t.Fatalf("%v, %v", rotate, err)
	}

	f.clock.Advance(time.Nanosecond)
	used := f.slots.Used("k1")
	_, err := f.e.Encrypt(ctx, email, []byte("at the end"))
	wantIs(t, err, managed.ErrLeaseExpired)
	_, err = f.e.Decrypt(ctx, email, ct)
	wantIs(t, err, managed.ErrLeaseExpired)
	_, err = f.e.Reencrypt(ctx, email, ct)
	wantIs(t, err, managed.ErrLeaseExpired)
	_, err = f.e.NeedsRotation(ctx, email, ct)
	wantIs(t, err, managed.ErrLeaseExpired)
	if f.slots.Used("k1") != used {
		t.Fatal("a refused operation consumed a slot")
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
	_, err := f.e.Encrypt(ctx, email, nil)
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
		if _, err := f.e.Encrypt(ctx, email, nil); !errors.Is(err, managed.ErrLeaseExpired) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A Load that answers after its timeout confirms nothing, even if the
// answer is valid.
func TestLateLoadIsDiscarded(t *testing.T) {
	store := newStore(piiV1())
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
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
// else: no slot is consumed and the state stays in place.
func TestSameRevisionExtendsTheLease(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	mustEncrypt(t, f.e, email, "v")
	for range 5 {
		f.clock.Advance(lease - time.Second)
		refresh(t, f.e)
	}
	got, _ := f.e.Status("pii")
	if got.Revision != 1 || !got.LeaseUntil.Equal(f.clock.Now().Add(lease)) || f.slots.Used("k1") != 1 {
		t.Fatalf("status %+v, used %d", got, f.slots.Used("k1"))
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
	_, err := f.e.Encrypt(ctx, email, nil)
	wantIs(t, err, managed.ErrLeaseExpired)

	long := piiV1()
	long.Lease = time.Hour
	g := newEngine(t, newStore(long), "pii")
	g.clock.Advance(lease)
	_, err = g.e.Encrypt(ctx, email, nil)
	wantIs(t, err, managed.ErrLeaseExpired)
}

// A higher Revision switches the generation with the next Refresh, without
// any encryption or usage refill in between. Old values stay readable.
func TestSwitchAndRollBack(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	old := mustEncrypt(t, f.e, email, "old")

	f.store.put(piiV2(2))
	if generationOf(mustEncrypt(t, f.e, email, "v")) != 1 {
		t.Fatal("switched without a Refresh")
	}
	refresh(t, f.e)
	fresh := mustEncrypt(t, f.e, email, "new")
	if generationOf(fresh) != 2 || f.slots.Used("k2") != 1 {
		t.Fatalf("generation %d, used %d", generationOf(fresh), f.slots.Used("k2"))
	}
	mustDecrypt(t, f.e, email, old, "old")
	mustDecrypt(t, f.e, email, fresh, "new")
	if rotate, err := f.e.NeedsRotation(ctx, email, old); err != nil || !rotate {
		t.Fatalf("%v, %v", rotate, err)
	}
	moved, err := f.e.Reencrypt(ctx, email, old)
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
	used := f.slots.Used("k2")
	_, err := f.e.Encrypt(ctx, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	_, err = f.e.Reencrypt(ctx, email, v2)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	_, err = f.e.NeedsRotation(ctx, email, v2)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	mustDecrypt(t, f.e, email, v2, "two")
	if f.slots.Used("k2") != used {
		t.Fatal("a revoked key consumed a slot")
	}

	unreadable := row("pii", "k2", 2, false)
	unreadable.CanDecrypt = false
	f.store.put(state("pii", 3, row("pii", "k1", 1, false), unreadable))
	refresh(t, f.e)
	_, err = f.e.Decrypt(ctx, email, v2)
	wantIs(t, err, reseal.ErrKeyUnavailable)

	// A generation that was never in the state is unknown.
	g := newEngine(t, newStore(piiV1()), "pii")
	_, err = g.e.Decrypt(ctx, email, v2)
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
		"another limit": state("pii", 1, func() reseal.KeyMetadata { m := row("pii", "k1", 1, true); m.MaxEncryptions = 5; return m }()),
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
	_, err := f.e.Encrypt(ctx, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	mustDecrypt(t, f.e, email, ct, "v")

	// The original content again does not clear the conflict: which of the
	// two answers was right is unknown.
	f.store.put(piiV1())
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	_, err = f.e.Encrypt(ctx, email, nil)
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
		used := f.slots.Used("k1") + f.slots.Used("k2")

		f.clock.Advance(time.Second)
		f.store.put(remapped)
		wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
		after, _ := f.e.Status("pii")
		if after.Revision != 1 || after.CurrentVersion != 1 || !after.Conflict || !after.LeaseUntil.Equal(before.LeaseUntil) {
			t.Fatalf("%s: %+v", name, after)
		}
		_, err := f.e.Encrypt(ctx, email, nil)
		wantIs(t, err, reseal.ErrKeyUnavailable)
		mustDecrypt(t, f.e, email, old, "old")
		if rotate, err := f.e.NeedsRotation(ctx, email, old); err != nil || rotate {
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
		if f.slots.Used("k1")+f.slots.Used("k2") != used {
			t.Fatalf("%s: a refused state consumed a slot", name)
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
	_, err := f.e.Encrypt(ctx, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)
	mustDecrypt(t, f.e, email, old, "old")

	// Retiring a generation by clearing its permissions and adding a new
	// one is no contradiction.
	f.store.put(state("pii", 4, retired("pii", "k1", 1), row("pii", "k2", 2, false), row("pii", "k3", 3, true)))
	refresh(t, f.e)
	_, err = f.e.Decrypt(ctx, email, old)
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
	_, err := f.e.Encrypt(ctx, email, nil)
	wantIs(t, err, reseal.ErrKeyUnavailable)

	// The generation comes back on another key: refused as a remap.
	f.store.put(state("pii", 3, row("pii", "k2", 1, true)))
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	if got, _ := f.e.Status("pii"); got != after {
		t.Fatalf("%+v", got)
	}
	_, err = f.e.Encrypt(ctx, email, nil)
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
		_, err = f.e.Encrypt(ctx, email, nil)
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
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: store, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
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
	_, err := f.e.Encrypt(ctx, audit, nil)
	wantIs(t, err, managed.ErrLeaseExpired)
	mustEncrypt(t, f.e, email, "v")
	if _, ok := f.e.Status("billing"); ok {
		t.Fatal("status of a key set that is not served")
	}
}

// The deadline of the key and the usage limit apply as in the core.
func TestDeadlineAndUsageLimit(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	deadline := f.clock.Now().Add(time.Minute)
	expiring := row("pii", "k1", 1, true)
	expiring.ExpiresAt = deadline
	f.store.put(state("pii", 2, expiring))
	refresh(t, f.e)
	f.clock.Advance(time.Minute - time.Nanosecond)
	ct := mustEncrypt(t, f.e, email, "v")
	f.clock.Advance(time.Nanosecond)
	_, err := f.e.Encrypt(ctx, email, nil)
	wantIs(t, err, reseal.ErrEncryptionExpired)
	_, err = f.e.Reencrypt(ctx, email, ct)
	wantIs(t, err, reseal.ErrEncryptionExpired)
	mustDecrypt(t, f.e, email, ct, "v")

	g := newEngine(t, newStore(piiV1()), "pii")
	g.slots.mu.Lock()
	g.slots.left["k1"] = 3
	g.slots.mu.Unlock()
	for range 3 {
		ct = mustEncrypt(t, g.e, email, "v")
	}
	_, err = g.e.Encrypt(ctx, email, nil)
	wantIs(t, err, reseal.ErrUsageDenied)
	mustDecrypt(t, g.e, email, ct, "v")
}

// Encrypting and decrypting never call the store.
func TestOperationsDoNotCallTheStore(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	c, err := f.e.For(email)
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

// A switch that happens while Encrypt waits for its slot: the value is not
// sealed under the old state. Encrypt starts over with the new one, and the
// slot of the old key stays spent.
func TestSwitchWhileWaitingForASlot(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	var once sync.Once
	f.slots.mu.Lock()
	f.slots.before = func(reseal.UsageRequest) {
		once.Do(func() {
			f.store.put(piiV2(2))
			refresh(t, f.e)
		})
	}
	f.slots.mu.Unlock()
	ct := mustEncrypt(t, f.e, email, "v")
	if generationOf(ct) != 2 {
		t.Fatalf("sealed with generation %d after the switch", generationOf(ct))
	}
	if f.slots.Used("k1") != 1 || f.slots.Used("k2") != 1 {
		t.Fatalf("used k1 %d, k2 %d, want 1 and 1", f.slots.Used("k1"), f.slots.Used("k2"))
	}
	mustDecrypt(t, f.e, email, ct, "v")
}

// A switch while the old key fails: the failure of a key that is no longer
// the current one does not fail the call. Encrypt starts over with the new
// state, whether the old key had no slot left or could not be resolved.
func TestSwitchWhileTheOldKeyFails(t *testing.T) {
	t.Run("no slot left", func(t *testing.T) {
		f := newEngine(t, newStore(piiV1()), "pii")
		f.slots.mu.Lock()
		f.slots.left["k1"] = 0
		var once sync.Once
		f.slots.before = func(reseal.UsageRequest) {
			once.Do(func() {
				f.store.put(piiV2(2))
				refresh(t, f.e)
			})
		}
		f.slots.mu.Unlock()
		ct := mustEncrypt(t, f.e, email, "v")
		if generationOf(ct) != 2 || f.slots.Used("k1") != 0 || f.slots.Used("k2") != 1 {
			t.Fatalf("generation %d, used k1 %d, k2 %d", generationOf(ct), f.slots.Used("k1"), f.slots.Used("k2"))
		}
		// Without a switch the refusal is reported.
		g := newEngine(t, newStore(piiV1()), "pii")
		g.slots.mu.Lock()
		g.slots.left["k1"] = 0
		g.slots.mu.Unlock()
		_, err := g.e.Encrypt(ctx, email, nil)
		wantIs(t, err, reseal.ErrUsageDenied)
	})
	t.Run("key not resolved", func(t *testing.T) {
		store := newStore(piiV1())
		slots := newCounter(map[string]int{"k1": 10, "k2": 10})
		provider := &failingKeys{keys: engineKeys, fail: map[string]bool{"k1": true}}
		e, err := managed.NewEngine(ctx, managed.EngineConfig{
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: store, Keys: provider, Consume: slots.Consume, KeyNames: []string{"pii"},
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.Encrypt(ctx, email, nil)
		wantIs(t, err, reseal.ErrKeyUnavailable)
		var once sync.Once
		provider.during = func() {
			once.Do(func() {
				store.put(piiV2(2))
				refresh(t, e)
			})
		}
		ct := mustEncrypt(t, e, email, "v")
		if generationOf(ct) != 2 || slots.Used("k1") != 0 || slots.Used("k2") != 1 {
			t.Fatalf("generation %d, used k1 %d, k2 %d", generationOf(ct), slots.Used("k1"), slots.Used("k2"))
		}
		// An ended context wins over the retry.
		canceled, cancel := context.WithCancel(ctx)
		provider.fail["k2"] = true
		provider.during = cancel
		_, err = e.Encrypt(canceled, email, nil)
		wantIs(t, err, context.Canceled)
	})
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

// When the state the slot was taken for is revoked or expires meanwhile,
// the value is not sealed at all.
func TestRevocationAndExpiryWhileWaitingForASlot(t *testing.T) {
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
		f.slots.mu.Lock()
		f.slots.before = func(reseal.UsageRequest) { once.Do(func() { tc.during(f) }) }
		f.slots.mu.Unlock()
		ct, err := f.e.Encrypt(ctx, email, []byte("v"))
		if !errors.Is(err, tc.want) || ct != nil {
			t.Errorf("%s: %x, %v", name, ct, err)
		}
		if f.slots.Used("k1") != 1 {
			t.Errorf("%s: used %d, want the one slot that stays spent", name, f.slots.Used("k1"))
		}
	}
}

// A store that switches on every attempt cannot make Encrypt loop forever.
func TestEndlessSwitchingIsBounded(t *testing.T) {
	f := newEngine(t, newStore(piiV1()), "pii")
	revision := uint64(1)
	f.slots.mu.Lock()
	f.slots.before = func(reseal.UsageRequest) {
		revision++
		f.store.put(piiV2(revision))
		refresh(t, f.e)
	}
	f.slots.mu.Unlock()
	_, err := f.e.Encrypt(ctx, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	if revision != 4 {
		t.Fatalf("%d attempts, want 3", revision-1)
	}
}

// blockingKeys is a KeyProvider that lets the test act while Resolve waits.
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

// A switch while the key is being resolved: Encrypt starts over before it
// takes a slot of the old key. A decryption whose permission is revoked
// while its key is being resolved is refused.
func TestStateChangeWhileResolvingTheKey(t *testing.T) {
	store := newStore(piiV1())
	clock := newClock()
	slots := newCounter(map[string]int{"k1": 10, "k2": 10})
	provider := &blockingKeys{keys: engineKeys}
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: provider, Consume: slots.Consume, KeyNames: []string{"pii"},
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
	if generationOf(ct) != 2 || slots.Used("k1") != 1 || slots.Used("k2") != 1 {
		t.Fatalf("generation %d, used k1 %d, k2 %d", generationOf(ct), slots.Used("k1"), slots.Used("k2"))
	}

	once = sync.Once{}
	provider.during = func(string) {
		once.Do(func() {
			unreadable := row("pii", "k1", 1, false)
			unreadable.CanDecrypt = false
			store.put(state("pii", 3, unreadable, row("pii", "k2", 2, true)))
			refresh(t, e)
		})
	}
	_, err = e.Decrypt(ctx, email, old)
	wantIs(t, err, reseal.ErrKeyUnavailable)

	provider.during = nil
	const marker = "SECRET-key-provider"
	provider.fail = errors.New(marker)
	_, err = e.Encrypt(ctx, email, nil)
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
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: s, Keys: engineKeys, Consume: newCounter(nil).Consume, KeyNames: []string{"pii"},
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
	calls, used := f.store.Calls(), f.slots.Used("k1")
	_, err := f.e.Encrypt(canceled, email, nil)
	wantIs(t, err, context.Canceled)
	_, err = f.e.Decrypt(canceled, email, ct)
	wantIs(t, err, context.Canceled)
	_, err = f.e.Reencrypt(canceled, email, ct)
	wantIs(t, err, context.Canceled)
	_, err = f.e.NeedsRotation(canceled, email, ct)
	wantIs(t, err, context.Canceled)
	wantIs(t, f.e.Refresh(canceled), context.Canceled)
	if f.store.Calls() != calls || f.slots.Used("k1") != used {
		t.Fatal("an ended context reached the store or consumed a slot")
	}
}

// Writers encrypt while the administrator switches generations and the
// Engine refreshes. Once a Refresh that applied a Revision has returned, no
// writer seals with an older state; every value stays readable; and usage
// never exceeds what Consume granted.
func TestConcurrentSwitching(t *testing.T) {
	store := newStore(piiV1())
	slots := newCounter(map[string]int{"k1": 1 << 30, "k2": 1 << 30})
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: slots.Consume, KeyNames: []string{"pii"},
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
	var sealedCount atomic.Int64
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
				ct, err := e.Encrypt(ctx, email, []byte("v"))
				after := epoch.Load()
				if err != nil {
					t.Errorf("encrypt: %v", err)
					return
				}
				sealedCount.Add(1)
				done[w].Add(1)
				// A call that ran entirely between two switches must have
				// sealed with the state applied in that interval.
				if g := generationOf(ct); before == after && before%2 == 0 && g != want {
					t.Errorf("sealed with generation %d while %d was applied", g, want)
					return
				}
				if _, err := e.Decrypt(ctx, email, ct); err != nil {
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
	if int64(slots.Used("k1")+slots.Used("k2")) < sealedCount.Load() {
		t.Fatalf("sealed %d values with %d slots", sealedCount.Load(), slots.Used("k1")+slots.Used("k2"))
	}
}

// The Engine works with UsageBudget as its Consume: after a switch the new
// real key draws on its own slots, and nothing moves from the old key.
func TestEngineWithUsageBudget(t *testing.T) {
	a := newAllocator(map[string]uint64{"k1": 1000, "k2": 1000})
	budget, _ := newBudget(t, a, 10, 0)
	store := newStore(piiV1())
	e, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: engineKeys, Consume: budget.Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		mustEncrypt(t, e, email, "v")
	}
	store.put(piiV2(2))
	refresh(t, e)
	mustEncrypt(t, e, email, "v")
	if budget.Remaining("k1") != 7 || budget.Remaining("k2") != 9 || a.Allocated("k1") != 10 || a.Allocated("k2") != 10 {
		t.Fatalf("remaining k1 %d, k2 %d; allocated k1 %d, k2 %d",
			budget.Remaining("k1"), budget.Remaining("k2"), a.Allocated("k1"), a.Allocated("k2"))
	}
}

// A real key has one limit. Key sets that declare different limits for the
// same real key are not confirmed, at the start and later, also when the
// other key set is one the store left out of its answer.
func TestOneLimitPerRealKey(t *testing.T) {
	audit := reseal.Scope{ID: "log.actor.v1", KeyName: "audit"}
	shared := func(revision uint64, limit uint64) managed.KeySetState {
		r := row("audit", "k1", 1, true)
		r.MaxEncryptions = limit
		return state("audit", revision, r)
	}
	pii := func(revision uint64, limit uint64) managed.KeySetState {
		r := row("pii", "k1", 1, true)
		r.MaxEncryptions = limit
		return state("pii", revision, r)
	}

	_, err := managed.NewEngine(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: newStore(piiV1(), shared(1, 500)), Keys: engineKeys, Consume: newCounter(nil).Consume,
		KeyNames: []string{"pii", "audit"}, LeaseDuration: lease, LoadTimeout: loadTimeout,
	})
	wantIs(t, err, managed.ErrStoreUnavailable)

	// A row that may encrypt without a limit disputes the limit of another
	// key set, whichever of them has it.
	for name, states := range map[string][]managed.KeySetState{
		"the second has no limit": {pii(1, 1000), shared(1, 0)},
		"the first has no limit":  {pii(1, 0), shared(1, 1000)},
	} {
		_, err := managed.NewEngine(ctx, managed.EngineConfig{
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: newStore(states...), Keys: engineKeys, Consume: newCounter(nil).Consume,
			KeyNames: []string{"pii", "audit"}, LeaseDuration: lease, LoadTimeout: loadTimeout,
		})
		if !errors.Is(err, managed.ErrStoreUnavailable) {
			t.Fatalf("%s: %v", name, err)
		}
	}

	// A row that only decrypts and has no limit declares nothing.
	f := newEngine(t, newStore(piiV1(), state("audit", 1, retired("audit", "k1", 1), row("audit", "audit1", 2, true))), "pii", "audit")
	mustEncrypt(t, f.e, email, "v")
	mustEncrypt(t, f.e, audit, "v")

	f = newEngine(t, newStore(piiV1(), shared(1, 1000)), "pii", "audit")
	mustEncrypt(t, f.e, email, "v")
	mustEncrypt(t, f.e, audit, "v")
	before, _ := f.e.Status("pii")

	// One key set changes the limit: neither is confirmed, and nothing is
	// applied or extended.
	f.clock.Advance(lease / 2)
	f.store.put(shared(2, 500))
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	for _, name := range []string{"pii", "audit"} {
		got, _ := f.e.Status(name)
		if got.Revision != 1 || !got.LeaseUntil.Equal(before.LeaseUntil) || got.Conflict {
			t.Fatalf("%s: %+v", name, got)
		}
	}

	// The other key set is left out of the answer: its applied state
	// still disputes the limit.
	f.store.set(func(s *fakeStore) { s.omit = map[string]bool{"pii": true} })
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	if got, _ := f.e.Status("audit"); got.Revision != 1 {
		t.Fatalf("audit: %+v", got)
	}
	f.store.set(func(s *fakeStore) { s.omit = nil })

	// Without a confirmation the leases run out.
	f.clock.Advance(lease / 2)
	_, err = f.e.Encrypt(ctx, email, []byte("v"))
	wantIs(t, err, managed.ErrLeaseExpired)
	_, err = f.e.Encrypt(ctx, audit, []byte("v"))
	wantIs(t, err, managed.ErrLeaseExpired)

	// Both declare the new limit: the real key keeps the one it had.
	f.store.put(pii(2, 500))
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	for _, name := range []string{"pii", "audit"} {
		if got, _ := f.e.Status(name); got.Revision != 1 {
			t.Fatalf("%s: %+v", name, got)
		}
	}

	// Both declare the old limit: confirmed again.
	f.store.put(pii(3, 1000))
	f.store.put(shared(3, 1000))
	refresh(t, f.e)
	for _, name := range []string{"pii", "audit"} {
		if got, _ := f.e.Status(name); got.Revision != 3 {
			t.Fatalf("%s: %+v", name, got)
		}
	}
}

// A Refresh that brings a key set that seals without a limit with a real
// key that is limited elsewhere, or the other way round, applies neither.
func TestRefreshRefusesAnUnlimitedAlias(t *testing.T) {
	audit := reseal.Scope{ID: "log.actor.v1", KeyName: "audit"}
	of := func(name string, revision, limit uint64) managed.KeySetState {
		r := row(name, "k1", 1, true)
		r.MaxEncryptions = limit
		return state(name, revision, r)
	}
	for name, limits := range map[string]struct{ before, after uint64 }{
		"the limit is gone": {1000, 0},
		"the limit is new":  {0, 1000},
	} {
		f := newEngine(t, newStore(of("pii", 1, limits.before), of("audit", 1, limits.before)), "pii", "audit")
		f.store.put(of("audit", 2, limits.after))
		wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
		for _, set := range []string{"pii", "audit"} {
			if got, _ := f.e.Status(set); got.Revision != 1 || got.Conflict {
				t.Fatalf("%s, %s: %+v", name, set, got)
			}
		}
		// The states from before stay in effect until their lease ends.
		mustEncrypt(t, f.e, email, "v")
		mustEncrypt(t, f.e, audit, "v")
		// Both agree on the new policy: the real key keeps the one it had.
		f.store.put(of("pii", 2, limits.after))
		wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
		// Both declare the old one again.
		f.store.put(of("pii", 3, limits.before))
		f.store.put(of("audit", 3, limits.before))
		refresh(t, f.e)
		for _, set := range []string{"pii", "audit"} {
			if got, _ := f.e.Status(set); got.Revision != 3 {
				t.Fatalf("%s, %s: %+v", name, set, got)
			}
		}
	}
}

// A real key keeps its limit across the Revisions of one key set: no state
// takes it away, brings one or changes it, also not after an interval in
// which the key only decrypts and its row says nothing about the limit.
func TestARealKeyKeepsItsLimit(t *testing.T) {
	writes := func(revision, limit uint64) managed.KeySetState {
		r := row("pii", "k1", 1, true)
		r.MaxEncryptions = limit
		return state("pii", revision, r)
	}
	reads := func(revision, limit uint64) managed.KeySetState {
		r := row("pii", "k1", 1, false)
		r.MaxEncryptions = limit
		return state("pii", revision, r)
	}
	for name, tc := range map[string]struct{ first, other uint64 }{
		"a limit, then none":    {1, 0},
		"none, then a limit":    {0, 1},
		"a limit, then higher":  {1, 2},
		"a limit, then a lower": {2, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEngine(t, newStore(writes(1, tc.first)), "pii")
			var limits []uint64
			f.slots.mu.Lock()
			f.slots.before = func(req reseal.UsageRequest) { limits = append(limits, req.MaxEncryptions) }
			f.slots.mu.Unlock()
			applied := func(revision uint64) {
				t.Helper()
				if got, _ := f.e.Status("pii"); got.Revision != revision || got.Conflict {
					t.Fatalf("%+v, want Revision %d", got, revision)
				}
			}
			refused := func(st managed.KeySetState, revision uint64) {
				t.Helper()
				f.store.put(st)
				wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
				applied(revision)
			}
			accepted := func(st managed.KeySetState) {
				t.Helper()
				f.store.put(st)
				refresh(t, f.e)
				applied(st.Revision)
			}

			mustEncrypt(t, f.e, email, "v")
			refused(writes(2, tc.other), 1)
			mustEncrypt(t, f.e, email, "v")
			accepted(writes(3, tc.first))
			mustEncrypt(t, f.e, email, "v")

			// The row says nothing, twice: the limit is still known.
			accepted(reads(4, 0))
			accepted(reads(5, 0))
			refused(writes(6, tc.other), 5)
			if tc.other != 0 {
				refused(reads(7, tc.other), 5)
			}
			accepted(writes(8, tc.first))
			mustEncrypt(t, f.e, email, "v")

			// Another real key starts with a policy of its own.
			old, next := row("pii", "k1", 1, false), row("pii", "k2", 2, true)
			old.MaxEncryptions, next.MaxEncryptions = tc.first, tc.other
			for _, limit := range limits {
				if limit != tc.first {
					t.Fatalf("slots were requested with the limits %v", limits)
				}
			}
			accepted(state("pii", 9, old, next))
			mustEncrypt(t, f.e, email, "v")
		})
	}
}

// A state that is applied counts also when its lease ran out during the
// Load, so that the key set was not confirmed.
func TestALimitAppliedTooLateIsKept(t *testing.T) {
	first := row("pii", "k1", 1, false)
	first.MaxEncryptions = 0
	limited := func(revision, limit uint64) managed.KeySetState {
		r := row("pii", "k1", 1, true)
		r.MaxEncryptions = limit
		return state("pii", revision, r)
	}
	f := newEngine(t, newStore(state("pii", 1, first)), "pii")
	late := limited(2, 1)
	late.Lease = time.Nanosecond
	f.store.put(late)
	f.store.set(func(s *fakeStore) { s.during = func() { f.clock.Advance(time.Millisecond) } })
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	f.store.set(func(s *fakeStore) { s.during = nil })
	if got, _ := f.e.Status("pii"); got.Revision != 2 {
		t.Fatalf("%+v", got)
	}
	f.store.put(limited(3, 0))
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	if got, _ := f.e.Status("pii"); got.Revision != 2 {
		t.Fatalf("%+v", got)
	}
}

// The limits are compared between the states that stay in effect. An answer
// that is not applied, because it is outdated or contradicts, leaves the
// applied state of its key set in place, and that state decides: an answer
// for another key set that agrees with the refused answer, but not with the
// applied state, is not applied either.
func TestLimitsAreComparedBetweenTheStatesInEffect(t *testing.T) {
	audit := reseal.Scope{ID: "log.actor.v1", KeyName: "audit"}
	of := func(name string, revision, limit uint64, keyIDs ...string) managed.KeySetState {
		rows := make([]reseal.KeyMetadata, len(keyIDs))
		for i, keyID := range keyIDs {
			rows[i] = row(name, keyID, uint32(i+1), i == len(keyIDs)-1)
			rows[i].MaxEncryptions = limit
		}
		return state(name, revision, rows...)
	}
	for name, tc := range map[string]struct {
		pii managed.KeySetState // the answer for pii; audit answers revision 3 with the limit 500
		// what the Engine holds for pii afterwards
		conflict bool
	}{
		"an outdated answer":       {pii: of("pii", 1, 500, "k1")},
		"a contradicting answer":   {pii: of("pii", 3, 500, "other"), conflict: true},
		"an answer with a dispute": {pii: of("pii", 3, 700, "k1")},
	} {
		f := newEngine(t, newStore(of("pii", 2, 1000, "k1"), of("audit", 2, 1000, "k1")), "pii", "audit")
		var limits []uint64
		f.slots.mu.Lock()
		f.slots.before = func(req reseal.UsageRequest) { limits = append(limits, req.MaxEncryptions) }
		f.slots.mu.Unlock()
		mustEncrypt(t, f.e, email, "v")
		mustEncrypt(t, f.e, audit, "v")
		before, _ := f.e.Status("pii")
		f.clock.Advance(lease / 2)
		f.store.put(tc.pii)
		f.store.put(of("audit", 3, 500, "k1"))
		wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
		for _, set := range []string{"pii", "audit"} {
			got, _ := f.e.Status(set)
			if got.Revision != 2 || !got.LeaseUntil.Equal(before.LeaseUntil) || got.Conflict != (tc.conflict && set == "pii") {
				t.Fatalf("%s, %s: %+v, was %+v", name, set, got, before)
			}
		}
		// Neither limit of the answer is in effect: the applied one is
		// what both key sets declare to the usage budget.
		for _, scope := range []reseal.Scope{email, audit} {
			if tc.conflict && scope == email {
				continue // a conflict stops the key set
			}
			mustEncrypt(t, f.e, scope, "v")
		}
		for _, limit := range limits {
			if limit != 1000 {
				t.Fatalf("%s: slots were requested with the limits %v", name, limits)
			}
		}
		// Without a confirmation the leases run out.
		f.clock.Advance(lease / 2)
		for _, scope := range []reseal.Scope{email, audit} {
			if _, err := f.e.Encrypt(ctx, scope, []byte("v")); err == nil {
				t.Fatalf("%s: %s is still written after its lease", name, scope.KeyName)
			}
		}
	}

	// A chain: the answer for a third key set agrees with an answer that
	// is left out. With that one gone it disputes the applied state, and
	// is left out as well.
	third := reseal.Scope{ID: "doc.body.v1", KeyName: "docs"}
	f := newEngine(t, newStore(of("pii", 2, 1000, "k1"), of("audit", 2, 1000, "k1", "k2"), of("docs", 2, 1000, "k2")), "pii", "audit", "docs")
	mustEncrypt(t, f.e, third, "v")
	f.store.put(of("pii", 1, 500, "k1"))         // outdated: pii keeps 1000 for k1
	f.store.put(of("audit", 3, 500, "k1", "k2")) // disputes pii on k1: left out
	f.store.put(of("docs", 3, 500, "k2"))        // agrees with the answer for audit only
	wantIs(t, f.e.Refresh(ctx), managed.ErrStoreUnavailable)
	for _, set := range []string{"pii", "audit", "docs"} {
		if got, _ := f.e.Status(set); got.Revision != 2 {
			t.Fatalf("chain, %s: %+v", set, got)
		}
	}
}

// zeroKeys is a KeyProvider with the mistake of returning no error for a key
// it does not have.
type zeroKeys struct{}

func (zeroKeys) Resolve(context.Context, string) ([32]byte, error) { return [32]byte{}, nil }

// A provider that returns the key of 32 zero bytes without an error does not
// get a value sealed under it.
func TestZeroKeyIsRefused(t *testing.T) {
	store := newStore(state("pii", 1, row("pii", "k1", 1, true)))
	slots := newCounter(map[string]int{"k1": 10})
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: store, Keys: zeroKeys{}, Consume: slots.Consume, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	out, err := e.Encrypt(ctx, email, []byte("v"))
	wantIs(t, err, reseal.ErrKeyUnavailable)
	if out != nil || slots.Used("k1") != 0 {
		t.Fatalf("partial result, or %d slots used", slots.Used("k1"))
	}
}

// A generation without a limit takes no usage slot. A switch from a
// generation with one moves values over with Reencrypt.
func TestNoLimitNeedsNoUsageSlot(t *testing.T) {
	store := newStore(piiV1())
	f := newEngine(t, store, "pii")
	v1 := mustEncrypt(t, f.e, email, "alice")
	if f.slots.Used("k1") != 1 {
		t.Fatalf("%d slots", f.slots.Used("k1"))
	}
	noLimit := row("pii", "k2", 2, true)
	noLimit.MaxEncryptions = 0
	store.put(state("pii", 2, row("pii", "k1", 1, false), noLimit))
	refresh(t, f.e)
	v2, err := f.e.Reencrypt(ctx, email, v1)
	if err != nil || generationOf(v2) != 2 || len(v2) != len("alice")+45 {
		t.Fatalf("%x, %v", v2, err)
	}
	if f.slots.Used("k2") != 0 || f.slots.Used("k1") != 1 {
		t.Fatalf("slots: k1 %d, k2 %d", f.slots.Used("k1"), f.slots.Used("k2"))
	}
	mustDecrypt(t, f.e, email, v1, "alice")
	mustDecrypt(t, f.e, email, v2, "alice")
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
		out, err := f.e.Encrypt(c, email, []byte("v"))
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
