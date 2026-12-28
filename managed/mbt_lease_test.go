package managed_test

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// Model-based test of the Engine against spec/lease.qnt.
//
// Quint writes runs of the model as traces: for every step the action that
// was taken, what it chose, and the state of the model after it. The test
// makes the Engine take the same steps, with a store, a clock and a source
// of usage slots it controls, and compares what the Engine holds with the
// state of the model after every step. A step the Engine cannot take, or a
// state that differs, fails the test: the model and the code disagree.
//
// The traces in testdata/mbt/lease.json.gz were written by
// spec/mbt-traces.sh. RESEAL_MBT_LEASE_DIR names a directory of other
// traces (*.itf.json) to replay instead.

const (
	// mbtLease is LEASE of the module leaseMVP in spec/lease.qnt.
	mbtLease = 3
	// mbtUnit is the time of one tick of the model.
	mbtUnit = time.Minute
	// mbtWait bounds the wait for the Engine to reach a step.
	mbtWait = 10 * time.Second
)

// leaseModel is the state of the model after one step.
type leaseModel struct {
	action string

	now, storeRevision           int64
	applied, highest, leaseUntil int64
	refreshStart, readRevision   int64
	conflict, readAltered        bool
	refresh, writer              string
	writable, contradicts        map[int64]bool
}

type itfTrace struct {
	States []map[string]json.RawMessage `json:"states"`
}

func itfInt(raw json.RawMessage) (int64, error) {
	var big struct {
		Value string `json:"#bigint"`
	}
	if err := json.Unmarshal(raw, &big); err == nil && big.Value != "" {
		var n int64
		_, err := fmt.Sscan(big.Value, &n)
		return n, err
	}
	var n int64
	err := json.Unmarshal(raw, &n)
	return n, err
}

func itfBoolMap(raw json.RawMessage) (map[int64]bool, error) {
	var m struct {
		Pairs [][2]json.RawMessage `json:"#map"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	out := make(map[int64]bool, len(m.Pairs))
	for _, pair := range m.Pairs {
		k, err := itfInt(pair[0])
		if err != nil {
			return nil, err
		}
		var v bool
		if err := json.Unmarshal(pair[1], &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// decodeLease reads one state of a trace. The variables carry the names of
// their modules as a prefix.
func decodeLease(state map[string]json.RawMessage) (leaseModel, error) {
	var m leaseModel
	ints := map[string]*int64{
		"now": &m.now, "storeRevision": &m.storeRevision, "applied": &m.applied, "highest": &m.highest,
		"leaseUntil": &m.leaseUntil, "refreshStart": &m.refreshStart, "readRevision": &m.readRevision,
	}
	seen := 0
	for name, raw := range state {
		short := name[strings.LastIndex(name, ":")+1:]
		var err error
		switch {
		case name == "mbt::actionTaken":
			err = json.Unmarshal(raw, &m.action)
		case ints[short] != nil:
			*ints[short], err = itfInt(raw)
		case short == "conflict":
			err = json.Unmarshal(raw, &m.conflict)
		case short == "readAltered":
			err = json.Unmarshal(raw, &m.readAltered)
		case short == "refresh":
			err = json.Unmarshal(raw, &m.refresh)
		case short == "writer":
			err = json.Unmarshal(raw, &m.writer)
		case short == "writable":
			m.writable, err = itfBoolMap(raw)
		case short == "contradicts":
			m.contradicts, err = itfBoolMap(raw)
		default:
			continue
		}
		if err != nil {
			return m, fmt.Errorf("%s: %w", name, err)
		}
		seen++
	}
	if seen != len(ints)+7 {
		return m, fmt.Errorf("%d of %d variables found", seen, len(ints)+7)
	}
	return m, nil
}

func loadLeaseTraces(t *testing.T) []itfTrace {
	t.Helper()
	if dir := os.Getenv("RESEAL_MBT_LEASE_DIR"); dir != "" {
		names, err := filepath.Glob(filepath.Join(dir, "*.itf.json"))
		if err != nil || len(names) == 0 {
			t.Fatalf("no traces in %s: %v", dir, err)
		}
		sort.Strings(names)
		traces := make([]itfTrace, len(names))
		for i, name := range names {
			raw, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &traces[i]); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		return traces
	}
	f, err := os.Open(filepath.Join("testdata", "mbt", "lease.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var traces []itfTrace
	if err := json.NewDecoder(zr).Decode(&traces); err != nil {
		t.Fatal(err)
	}
	return traces
}

// mbtKeys resolves every real key ID to a key made from it. Test only.
type mbtKeys struct{}

func (mbtKeys) Resolve(_ context.Context, keyID string) ([32]byte, error) {
	return sha256.Sum256([]byte("test-only key " + keyID)), nil
}

type mbtReply struct {
	states []managed.KeySetState
	err    error
}

// mbtStore answers a Load when the test says so.
type mbtStore struct {
	entered chan struct{}
	reply   chan mbtReply
}

func (s *mbtStore) Load(ctx context.Context, _ []string) ([]managed.KeySetState, error) {
	select {
	case s.entered <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case r := <-s.reply:
		return r.states, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type mbtSealed struct {
	ciphertext []byte
	err        error
}

// leaseDriver makes one Engine follow one trace.
type leaseDriver struct {
	t     *testing.T
	base  time.Time
	clock *fakeClock
	store *mbtStore
	e     *managed.Engine

	refreshing chan error // the Refresh in flight, or nil

	// The writer: an Encrypt that waits in Consume, or nil.
	sealing chan mbtSealed
	cancel  context.CancelFunc
	waiting chan struct{} // an Encrypt entered Consume
	release chan struct{} // lets it take its slot
}

func newLeaseDriver(t *testing.T) *leaseDriver {
	t.Helper()
	d := &leaseDriver{
		t: t, clock: newClock(),
		store:   &mbtStore{entered: make(chan struct{}), reply: make(chan mbtReply)},
		waiting: make(chan struct{}), release: make(chan struct{}),
	}
	d.base = d.clock.Now()
	e, err := managed.NewUnloadedEngine(managed.EngineConfig{
		Store: d.store, Keys: mbtKeys{}, Consume: d.consume, KeyNames: []string{"pii"},
		LeaseDuration: mbtLease * mbtUnit, LoadTimeout: mbtUnit,
	}, d.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	d.e = e
	t.Cleanup(d.stop)
	return d
}

// consume is the source of usage slots: the writer waits in it, as the
// writer of the model waits between its check and its seal.
func (d *leaseDriver) consume(ctx context.Context, _ reseal.UsageRequest) error {
	select {
	case d.waiting <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-d.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// stop ends what the trace left in flight. It may be called again.
func (d *leaseDriver) stop() {
	if d.cancel != nil {
		d.cancel()
		<-d.sealing
		d.cancel, d.sealing = nil, nil
	}
	_ = d.e.Close()
	if d.refreshing != nil {
		// Close ended the Load in flight.
		if err := <-d.refreshing; err == nil {
			d.t.Error("a Refresh that was cut off by Close returned nil")
		}
		d.refreshing = nil
	}
}

// stateOf builds the answer of the store for a Revision of the model. A
// Revision that is off the history maps the generation to a real key of
// its own, and so does altered content, so that each of them contradicts
// every other state.
func stateOf(revision int64, altered bool, m leaseModel) managed.KeySetState {
	row := reseal.KeyMetadata{KeyName: "pii", KeyID: "k-genuine", Version: 1, CanDecrypt: true}
	switch {
	case altered:
		row.KeyID = fmt.Sprintf("k-altered-%d", revision)
	case m.contradicts[revision]:
		row.KeyID = fmt.Sprintf("k-off-%d", revision)
	}
	if m.writable[revision] {
		row.CanEncrypt, row.ExpiresAt, row.MaxEncryptions = true, farFuture, 1000
	}
	return managed.KeySetState{KeyName: "pii", Revision: uint64(revision), Versions: []reseal.KeyMetadata{row}}
}

func (d *leaseDriver) at(model int64) time.Time {
	if model == 0 {
		return time.Time{}
	}
	return d.base.Add(time.Duration(model) * mbtUnit)
}

// step makes the Engine take the step that led the model from pre to post.
func (d *leaseDriver) step(pre, post leaseModel) error {
	timeout := time.After(mbtWait)
	switch post.action {
	case "init", "administer", "read":
		// Nothing happens in the Engine: the store answers from the
		// model when it is asked.
	case "tick":
		d.clock.Advance(mbtUnit)
	case "send":
		done := make(chan error, 1)
		d.refreshing = done
		go func() { done <- d.e.Refresh(context.Background()) }()
		select {
		case <-d.store.entered:
		case err := <-done:
			return fmt.Errorf("Refresh returned %v without calling the store", err)
		case <-timeout:
			return errors.New("Refresh did not call the store")
		}
	case "answer":
		d.store.reply <- mbtReply{states: []managed.KeySetState{stateOf(pre.readRevision, pre.readAltered, post)}}
		err := <-d.refreshing
		d.refreshing = nil
		// The model confirms the key set when it applied the answer or
		// extended its lease, and the lease is still running.
		confirmed := post.applied == pre.readRevision && !post.conflict && post.now < post.leaseUntil
		if confirmed && post.leaseUntil != pre.refreshStart+mbtLease {
			return fmt.Errorf("the traces were written with another LEASE than %d", mbtLease)
		}
		switch {
		case confirmed && err != nil:
			return fmt.Errorf("Refresh failed with %v, the model confirmed the key set", err)
		case !confirmed && !errors.Is(err, managed.ErrStoreUnavailable):
			return fmt.Errorf("Refresh returned %v, the model did not confirm the key set", err)
		}
	case "lose":
		d.store.reply <- mbtReply{err: errors.New("the store is down")}
		err := <-d.refreshing
		d.refreshing = nil
		if !errors.Is(err, managed.ErrStoreUnavailable) {
			return fmt.Errorf("Refresh returned %v after a failed Load", err)
		}
	case "check":
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan mbtSealed, 1)
		d.cancel, d.sealing = cancel, done
		go func() {
			ct, err := d.e.Encrypt(ctx, email, []byte("value"))
			done <- mbtSealed{ct, err}
		}()
		select {
		case <-d.waiting:
		case got := <-done:
			d.cancel, d.sealing = nil, nil
			cancel()
			return fmt.Errorf("Encrypt returned %v where the model's writer passed its check", got.err)
		case <-timeout:
			return errors.New("Encrypt did not reach Consume")
		}
	case "seal":
		d.release <- struct{}{}
		select {
		case got := <-d.sealing:
			d.cancel()
			d.cancel, d.sealing = nil, nil
			if got.err != nil {
				return fmt.Errorf("Encrypt failed with %v where the model seals", got.err)
			}
			if generationOf(got.ciphertext) != 1 {
				return fmt.Errorf("sealed with generation %d", generationOf(got.ciphertext))
			}
		case <-d.waiting:
			return errors.New("Encrypt started over where the model seals")
		case <-timeout:
			return errors.New("Encrypt did not return")
		}
	case "abort":
		// The slot is granted. The Engine must still not seal: it fails,
		// or it starts over with a newer state and waits again, which the
		// model takes as a new check.
		d.release <- struct{}{}
		var got mbtSealed
		select {
		case got = <-d.sealing:
			d.cancel()
		case <-d.waiting:
			d.cancel()
			got = <-d.sealing
		case <-timeout:
			return errors.New("Encrypt did not return")
		}
		d.cancel, d.sealing = nil, nil
		if got.err == nil {
			return errors.New("Encrypt sealed where the model's writer gives up")
		}
	default:
		return fmt.Errorf("unknown action %q", post.action)
	}
	return d.compare(post)
}

// compare checks what the Engine holds against the state of the model.
func (d *leaseDriver) compare(m leaseModel) error {
	got := d.e.Local("pii")
	want := managed.LocalState{
		Applied: uint64(m.applied), Highest: uint64(m.highest),
		LeaseUntil: d.at(m.leaseUntil), Conflict: m.conflict,
	}
	if got.Applied != want.Applied || got.Highest != want.Highest || got.Conflict != want.Conflict || !got.LeaseUntil.Equal(want.LeaseUntil) {
		return fmt.Errorf("the Engine holds %+v, the model %+v", got, want)
	}
	if (d.refreshing != nil) != (m.refresh != "none") {
		return fmt.Errorf("refresh in flight: %v, the model: %q", d.refreshing != nil, m.refresh)
	}
	if (d.sealing != nil) != (m.writer == "waiting") {
		return fmt.Errorf("writer waiting: %v, the model: %q", d.sealing != nil, m.writer)
	}
	return nil
}

func TestEngineFollowsTheLeaseModel(t *testing.T) {
	traces := loadLeaseTraces(t)
	actions := map[string]int{}
	conflicts, otherContent, refusedFirst := 0, 0, 0
	for i, trace := range traces {
		d := newLeaseDriver(t)
		var pre leaseModel
		sawConflict := false
		for n, raw := range trace.States {
			post, err := decodeLease(raw)
			if err != nil {
				t.Fatalf("trace %d, state %d: %v", i, n, err)
			}
			if err := d.step(pre, post); err != nil {
				t.Fatalf("trace %d, step %d (%s): %v", i, n, post.action, err)
			}
			actions[post.action]++
			sawConflict = sawConflict || post.conflict
			if post.conflict && !pre.conflict && post.highest == post.applied {
				otherContent++
			}
			if post.action == "answer" && pre.applied == 0 && post.applied == 0 {
				refusedFirst++
			}
			pre = post
		}
		if sawConflict {
			conflicts++
		}
		d.stop()
	}
	t.Logf("%d traces, steps by action: %v, traces with a conflict: %d, answers with other content for the applied Revision: %d", len(traces), actions, conflicts, otherContent)
	// The traces must exercise every action and the conflict: a test that
	// replays nothing of them shows nothing.
	for _, action := range []string{"tick", "administer", "send", "read", "answer", "lose", "check", "abort", "seal"} {
		if actions[action] == 0 {
			t.Errorf("no trace takes the action %s", action)
		}
	}
	if conflicts == 0 {
		t.Error("no trace reaches a conflict")
	}
	if otherContent == 0 {
		t.Error("no trace reads the applied Revision with other content")
	}
	if refusedFirst != 0 {
		t.Errorf("%d first answers were not applied; the first state has nothing to contradict", refusedFirst)
	}
}
