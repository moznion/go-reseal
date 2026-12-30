package managed_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// Model-based test of Engines with their UsageBudgets against the joined
// model, spec/managed.qnt.
//
// Every process of the model is an Engine with a UsageBudget of its own, on
// a store and an allocator the test answers from the model. The writer of
// a process is one Encrypt, which the test holds where the model's writer
// can be interrupted: before it takes its slot, and between the slot and
// the seal. After every step the test compares the applied Revisions, the
// leases, the slots in memory, the writers and the requests with the
// model, and where the model's process may not begin to write, it checks
// that Encrypt refuses.
//
// The traces are of the sizes managedLarge (one key set) and
// managedTwoSetsLarge (two key sets that share the real keys). Real keys
// with a period, a wall clock that is set back and a record that is set
// back are properties of a key provider, a host and a database, and are
// not replayed here.

const (
	// The constants of managedLarge and managedTwoSetsLarge.
	joinedLease = 2
	joinedLimit = 3
	joinedBlock = 2
)

// itfValue turns a value of a trace into an int64, a bool, a string, or a
// map from the text of its key ("1", or "1,2" for a tuple) to such a value.
func itfValue(raw json.RawMessage) (any, error) {
	text := bytes.TrimSpace(raw)
	if len(text) == 0 {
		return nil, errors.New("empty value")
	}
	switch c := text[0]; {
	case c == 't' || c == 'f':
		var b bool
		err := json.Unmarshal(text, &b)
		return b, err
	case c == '"':
		var s string
		err := json.Unmarshal(text, &s)
		return s, err
	case c != '{':
		var n int64
		err := json.Unmarshal(text, &n)
		return n, err
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	if big, ok := obj["#bigint"]; ok {
		return itfInt(json.RawMessage(`{"#bigint":` + string(big) + `}`))
	}
	if tup, ok := obj["#tup"]; ok {
		var parts []json.RawMessage
		if err := json.Unmarshal(tup, &parts); err != nil {
			return nil, err
		}
		texts := make([]string, len(parts))
		for i, part := range parts {
			v, err := itfValue(part)
			if err != nil {
				return nil, err
			}
			texts[i] = fmt.Sprint(v)
		}
		return strings.Join(texts, ","), nil
	}
	if m, ok := obj["#map"]; ok {
		var pairs [][2]json.RawMessage
		if err := json.Unmarshal(m, &pairs); err != nil {
			return nil, err
		}
		out := make(map[string]any, len(pairs))
		for _, pair := range pairs {
			k, err := itfValue(pair[0])
			if err != nil {
				return nil, err
			}
			v, err := itfValue(pair[1])
			if err != nil {
				return nil, err
			}
			out[fmt.Sprint(k)] = v
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown value %s", raw)
}

// joinedModel is the state of the model after one step, and what the step
// chose.
type joinedModel struct {
	action string
	picks  map[string]any
	vars   map[string]any
}

// joinedVars are the variables of the model the test reads.
var joinedVars = map[string]bool{
	"now": true, "storeRevision": true, "writable": true, "keyOf": true,
	"applied": true, "leaseUntil": true, "refreshing": true,
	"writer": true, "wset": true, "checked": true, "slotKey": true,
	"remaining": true, "request": true, "requestKey": true, "grant": true, "taken": true,
}

func decodeJoined(state map[string]json.RawMessage) (joinedModel, error) {
	m := joinedModel{picks: map[string]any{}, vars: map[string]any{}}
	for name, raw := range state {
		switch name {
		case "#meta":
		case "mbt::actionTaken":
			if err := json.Unmarshal(raw, &m.action); err != nil {
				return m, err
			}
		case "mbt::nondetPicks":
			var picks map[string]struct {
				Tag   string          `json:"tag"`
				Value json.RawMessage `json:"value"`
			}
			if err := json.Unmarshal(raw, &picks); err != nil {
				return m, err
			}
			for pick, option := range picks {
				if option.Tag != "Some" {
					continue
				}
				v, err := itfValue(option.Value)
				if err != nil {
					return m, fmt.Errorf("%s: %w", pick, err)
				}
				m.picks[pick] = v
			}
		default:
			short := name[strings.LastIndex(name, ":")+1:]
			if !joinedVars[short] {
				continue
			}
			v, err := itfValue(raw)
			if err != nil {
				return m, fmt.Errorf("%s: %w", name, err)
			}
			m.vars[short] = v
		}
	}
	if len(m.vars) != len(joinedVars) {
		return m, fmt.Errorf("%d of %d variables found", len(m.vars), len(joinedVars))
	}
	return m, nil
}

// num reads an integer variable, or the entry of a map variable at the
// given key.
func (m joinedModel) num(name string, at ...int64) int64 {
	v, _ := m.at(name, at...).(int64)
	return v
}

func (m joinedModel) text(name string, at ...int64) string {
	v, _ := m.at(name, at...).(string)
	return v
}

func (m joinedModel) flag(name string, at ...int64) bool {
	v, _ := m.at(name, at...).(bool)
	return v
}

func (m joinedModel) at(name string, at ...int64) any {
	v := m.vars[name]
	if len(at) == 0 {
		return v
	}
	texts := make([]string, len(at))
	for i, n := range at {
		texts[i] = fmt.Sprint(n)
	}
	entries, _ := v.(map[string]any)
	return entries[strings.Join(texts, ",")]
}

// ids returns the keys of a map variable that is indexed by one integer.
func (m joinedModel) ids(name string) []int64 {
	entries, _ := m.vars[name].(map[string]any)
	out := make([]int64, 0, len(entries))
	for k := range entries {
		var n int64
		if _, err := fmt.Sscan(k, &n); err == nil {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (m joinedModel) pick(name string) int64 {
	v, _ := m.picks[name].(int64)
	return v
}

// usable is usable(p, s) of the model.
func (m joinedModel) usable(p, s int64) bool {
	applied := m.num("applied", p, s)
	return applied > 0 && m.flag("writable", s, applied) && m.num("now") < m.num("leaseUntil", p, s)
}

func joinedSet(s int64) string { return fmt.Sprintf("set%d", s) }
func joinedKey(k int64) string { return fmt.Sprintf("k%d", k) }
func joinedScope(s int64) reseal.Scope {
	return reseal.Scope{ID: fmt.Sprintf("record.field.v%d", s), KeyName: joinedSet(s)}
}

// joinedState builds the answer of the store for a Revision of a key set:
// generation v is the real key v, and the current one is the model's.
func joinedState(m joinedModel, s, revision int64) managed.KeySetState {
	rows := make([]reseal.KeyMetadata, 0, 2)
	for v := int64(1); v <= 2; v++ {
		row := reseal.KeyMetadata{KeyName: joinedSet(s), KeyID: joinedKey(v), Version: uint32(v), CanDecrypt: true}
		if v == m.num("keyOf", s, revision) && m.flag("writable", s, revision) {
			row.CanEncrypt, row.ExpiresAt, row.MaxEncryptions = true, farFuture, joinedLimit
		}
		rows = append(rows, row)
	}
	return managed.KeySetState{KeyName: joinedSet(s), Revision: uint64(revision), Versions: rows}
}

type joinedAsk struct {
	key         string
	limit, size uint64
}

// joinedAllocator answers a request when the test says so.
type joinedAllocator struct {
	asked chan joinedAsk
	reply chan mbtGrant
}

func (a *joinedAllocator) Allocate(ctx context.Context, keyID string, maxEncryptions, size uint64) (uint64, error) {
	select {
	case a.asked <- joinedAsk{keyID, maxEncryptions, size}:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	select {
	case g := <-a.reply:
		return g.slots, g.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// joinedProc is one process of the model: an Engine, its UsageBudget, and
// at most one writer.
type joinedProc struct {
	d     *joinedDriver
	store *mbtStore
	alloc *joinedAllocator
	e     *managed.Engine
	b     *managed.UsageBudget

	refreshing chan error // the Refresh in flight, or nil
	ask        *joinedAsk // the request in flight, or nil

	// The writer: an Encrypt, held in Consume.
	phase   string // "idle", "wantSlot" or "ready"
	set     int64
	sealing chan mbtSealed
	cancel  context.CancelFunc
	waiting chan reseal.UsageRequest // an Encrypt asks for a slot
	release chan error               // nil: take the slot from the budget; otherwise fail with it
	took    chan error               // the budget answered
	proceed chan struct{}            // the Encrypt goes on to its seal
}

// consume is the Consume of the Engine. The writer waits in it twice: for
// the model's take, and for what the model does with the slot.
func (p *joinedProc) consume(ctx context.Context, req reseal.UsageRequest) error {
	select {
	case p.waiting <- req:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-p.release:
		if err != nil {
			return err
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	err := p.b.Consume(ctx, req)
	select {
	case p.took <- err:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-p.proceed:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// joinedDriver makes the processes follow one trace.
type joinedDriver struct {
	t      *testing.T
	base   time.Time
	clock  *fakeClock // the time of the model
	budget *fakeClock // the time of the UsageBudgets: the model has no back-off
	sets   []int64
	procs  map[int64]*joinedProc
	taken  map[int64]int64
}

func newJoinedDriver(t *testing.T, first joinedModel) *joinedDriver {
	t.Helper()
	d := &joinedDriver{t: t, clock: newClock(), budget: newClock(), sets: first.ids("storeRevision"), procs: map[int64]*joinedProc{}, taken: map[int64]int64{}}
	d.base = d.clock.Now()
	for _, id := range first.ids("writer") {
		p := &joinedProc{d: d}
		d.procs[id] = p
		p.boot()
	}
	t.Cleanup(d.stop)
	return d
}

// boot begins a life of the process, with an empty memory.
func (p *joinedProc) boot() {
	t := p.d.t
	p.store = &mbtStore{entered: make(chan struct{}), reply: make(chan mbtReply)}
	p.alloc = &joinedAllocator{asked: make(chan joinedAsk), reply: make(chan mbtGrant)}
	p.waiting, p.release = make(chan reseal.UsageRequest), make(chan error)
	p.took, p.proceed = make(chan error), make(chan struct{})
	p.phase, p.set, p.refreshing, p.ask = "idle", 0, nil, nil
	b, err := managed.NewUsageBudgetWithClock(managed.UsageBudgetConfig{
		Allocator: p.alloc, BlockSize: joinedBlock, AllocateTimeout: time.Minute,
	}, p.d.budget.Now)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(p.d.sets))
	for i, s := range p.d.sets {
		names[i] = joinedSet(s)
	}
	e, err := managed.NewUnloadedEngine(managed.EngineConfig{
		NoMinRevisions: true, Unbound: reseal.AllowUnbound,
		Store: p.store, Keys: mbtKeys{}, Consume: p.consume, KeyNames: names,
		LeaseDuration: joinedLease * mbtUnit, LoadTimeout: mbtUnit,
	}, p.d.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	p.b, p.e = b, e
}

// end ends the life of the process and what it left in flight.
func (p *joinedProc) end() {
	if p.cancel != nil {
		p.cancel()
		<-p.sealing
		p.cancel, p.sealing = nil, nil
	}
	_ = p.e.Close()
	if p.refreshing != nil {
		_ = p.refreshed()
	}
	_ = p.b.Close()
}

// refreshed waits for the Refresh in flight and returns its result.
func (p *joinedProc) refreshed() error {
	err := <-p.refreshing
	p.refreshing = nil
	return err
}

func (d *joinedDriver) stop() {
	for _, p := range d.procs {
		p.end()
	}
}

func (d *joinedDriver) at(model int64) time.Time {
	if model == 0 {
		return time.Time{}
	}
	return d.base.Add(time.Duration(model) * mbtUnit)
}

// held waits for the writer's Encrypt to ask for a slot of the real key
// the model's writer wants.
func (p *joinedProc) held(m joinedModel, id int64, timeout <-chan time.Time) error {
	want := joinedKey(m.num("keyOf", p.set, m.num("checked", id)))
	select {
	case req := <-p.waiting:
		if req.KeyID != want || req.MaxEncryptions != joinedLimit {
			return fmt.Errorf("Encrypt asks for a slot of %+v, the model's writer wants %s", req, want)
		}
		p.phase = "wantSlot"
		return nil
	case got := <-p.sealing:
		p.cancel()
		p.cancel, p.sealing, p.phase = nil, nil, "idle"
		return fmt.Errorf("Encrypt returned %v where the model's writer waits for a slot", got.err)
	case <-timeout:
		return errors.New("Encrypt did not ask for a slot")
	}
}

// finish lets the writer's Encrypt return and reports its result.
func (p *joinedProc) finish(timeout <-chan time.Time) (mbtSealed, error) {
	select {
	case got := <-p.sealing:
		p.cancel()
		p.cancel, p.sealing, p.phase, p.set = nil, nil, "idle", 0
		return got, nil
	case <-p.waiting:
		return mbtSealed{}, errors.New("Encrypt started over")
	case <-timeout:
		return mbtSealed{}, errors.New("Encrypt did not return")
	}
}

// settle ends the request in flight with what the allocator says.
func (p *joinedProc) settle(g mbtGrant) error {
	if p.ask == nil {
		return errors.New("the model answers a request the UsageBudget did not make")
	}
	p.alloc.reply <- g
	p.b.WaitIdle(p.ask.key)
	p.ask = nil
	if g.err != nil {
		p.d.budget.Advance(2 * managed.BackoffLimit)
	}
	return nil
}

// step makes the processes take the step that led the model from pre to
// post.
func (d *joinedDriver) step(pre, post joinedModel) error {
	timeout := time.After(mbtWait)
	id := post.pick("p")
	p := d.procs[id]
	switch post.action {
	case "init", "administer", "record":
		// Nothing happens in a process: the store and the allocator answer
		// from the model when they are asked.
	case "tick":
		d.clock.Advance(mbtUnit)
	case "start":
		done := make(chan error, 1)
		p.refreshing = done
		go func() { done <- p.e.Refresh(context.Background()) }()
		select {
		case <-p.store.entered:
		case err := <-done:
			return fmt.Errorf("Refresh returned %v without calling the store", err)
		case <-timeout:
			return errors.New("Refresh did not call the store")
		}
	case "answer":
		read, _ := post.picks["read"].(map[string]any)
		var states []managed.KeySetState
		for _, s := range d.sets {
			if revision, _ := read[fmt.Sprint(s)].(int64); revision > 0 {
				states = append(states, joinedState(post, s, revision))
			}
		}
		p.store.reply <- mbtReply{states: states}
		// The comparison below says whether the answer was applied.
		_ = p.refreshed()
	case "fails":
		p.store.reply <- mbtReply{err: errors.New("the store is down")}
		if err := p.refreshed(); !errors.Is(err, managed.ErrStoreUnavailable) {
			return fmt.Errorf("Refresh returned %v after a failed Load", err)
		}
	case "begin":
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan mbtSealed, 1)
		p.cancel, p.sealing, p.set = cancel, done, post.num("wset", id)
		scope := joinedScope(p.set)
		go func() {
			ct, err := p.e.Encrypt(ctx, scope, []byte("value"))
			done <- mbtSealed{ct, err}
		}()
		if err := p.held(post, id, timeout); err != nil {
			return err
		}
	case "take":
		p.release <- nil
		select {
		case err := <-p.took:
			if err != nil {
				return fmt.Errorf("the UsageBudget answered %v where the model takes a slot", err)
			}
		case <-timeout:
			return errors.New("the UsageBudget did not answer")
		}
		p.phase = "ready"
		d.taken[post.num("slotKey", id)]++
	case "startOver":
		// The Engine notices that its state was replaced when Consume
		// returns: without a slot, or with the one that is then spent.
		if p.phase == "wantSlot" {
			p.release <- errors.New("no slot yet")
		} else {
			p.proceed <- struct{}{}
		}
		if err := p.held(post, id, timeout); err != nil {
			return err
		}
	case "giveUp":
		// A writer that holds its slot is refused by the Engine itself
		// where the state may not be used. Where the model's writer could
		// start over and gives up instead, the caller's context ends.
		refused := p.phase == "ready" && !pre.usable(id, p.set)
		if !refused {
			p.cancel()
		}
		if p.phase == "ready" {
			select {
			case p.proceed <- struct{}{}:
			case <-time.After(time.Millisecond):
				// The Encrypt saw the end of its context first.
			}
		}
		got, err := p.finish(timeout)
		if err != nil {
			return err
		}
		if got.err == nil {
			return errors.New("Encrypt sealed where the model's writer gives up")
		}
	case "seal":
		s, revision := p.set, pre.num("checked", id)
		p.proceed <- struct{}{}
		got, err := p.finish(timeout)
		switch {
		case err != nil:
			return err
		case got.err != nil:
			return fmt.Errorf("Encrypt failed with %v where the model seals", got.err)
		case int64(generationOf(got.ciphertext)) != pre.num("keyOf", s, revision):
			return fmt.Errorf("sealed with generation %d, the model with the real key %d", generationOf(got.ciphertext), pre.num("keyOf", s, revision))
		}
		if pt, err := p.e.Decrypt(context.Background(), joinedScope(s), got.ciphertext); err != nil || !bytes.Equal(pt, []byte("value")) {
			return fmt.Errorf("the sealed value does not open: %v", err)
		}
	case "send":
		key := joinedKey(post.num("requestKey", id))
		if err := p.b.Start(reseal.UsageRequest{KeyID: key, MaxEncryptions: joinedLimit}); err != nil {
			return fmt.Errorf("no request could start: %v", err)
		}
		select {
		case ask := <-p.alloc.asked:
			if ask.key != key || ask.limit != joinedLimit || ask.size != joinedBlock {
				return fmt.Errorf("the request asks %+v, the model's for a block of %s", ask, key)
			}
			p.ask = &ask
		case <-timeout:
			return errors.New("no request reached the allocator")
		}
	case "refuse":
		if err := p.settle(mbtGrant{err: errors.New("refused")}); err != nil {
			return err
		}
	case "lose":
		if err := p.settle(mbtGrant{err: errors.New("the answer was lost")}); err != nil {
			return err
		}
	case "deliver":
		if err := p.settle(mbtGrant{slots: uint64(pre.num("grant", id))}); err != nil {
			return err
		}
	case "crash":
		p.end()
		p.boot()
	default:
		return fmt.Errorf("the action %q is not replayed", post.action)
	}
	return d.compare(post)
}

// compare checks what the processes hold against the state of the model.
func (d *joinedDriver) compare(m joinedModel) error {
	for id, p := range d.procs {
		for _, s := range d.sets {
			got := p.e.Local(joinedSet(s))
			want := managed.LocalState{
				Applied: uint64(m.num("applied", id, s)), Highest: uint64(m.num("applied", id, s)),
				LeaseUntil: d.at(m.num("leaseUntil", id, s)),
			}
			if got.Applied != want.Applied || got.Highest != want.Highest || got.Conflict || !got.LeaseUntil.Equal(want.LeaseUntil) {
				return fmt.Errorf("process %d, key set %d: the Engine holds %+v, the model %+v", id, s, got, want)
			}
		}
		for key := int64(1); key <= 2; key++ {
			if got, want := p.b.Remaining(joinedKey(key)), m.num("remaining", id, key); got != uint64(want) {
				return fmt.Errorf("process %d: %d slots of the real key %d in memory, the model has %d", id, got, key, want)
			}
		}
		if got, want := p.phase, m.text("writer", id); got != want {
			return fmt.Errorf("process %d: the writer is %q, the model's %q", id, got, want)
		}
		if (p.refreshing != nil) != m.flag("refreshing", id) {
			return fmt.Errorf("process %d: refresh in flight: %v, the model: %v", id, p.refreshing != nil, m.flag("refreshing", id))
		}
		if (p.ask != nil) != (m.text("request", id) != "none") {
			return fmt.Errorf("process %d: request in flight: %v, the model's is %q", id, p.ask != nil, m.text("request", id))
		}
		// Where the model's process may not begin to write, Encrypt
		// refuses before it asks for a slot.
		if p.phase != "idle" {
			continue
		}
		for _, s := range d.sets {
			if m.usable(id, s) {
				continue
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				_, err := p.e.Encrypt(ctx, joinedScope(s), []byte("probe"))
				done <- err
			}()
			var err error
			select {
			case err = <-done:
			case <-p.waiting:
				cancel()
				err = <-done
			}
			cancel()
			if err == nil {
				return fmt.Errorf("process %d, key set %d: Encrypt goes on where the model's process may not write", id, s)
			}
		}
	}
	for key := int64(1); key <= 2; key++ {
		if got, want := d.taken[key], m.num("taken", key); got != want {
			return fmt.Errorf("%d slots of the real key %d taken, the model has %d", got, key, want)
		}
	}
	return nil
}

func TestEnginesFollowTheJoinedModel(t *testing.T) {
	for _, model := range []string{"joined", "joined2"} {
		traces := loadTraces(t, model)
		actions := map[string]int{}
		secondKey, secondSet, startOverWithSlot, partial := 0, 0, 0, 0
		for i, trace := range traces {
			var d *joinedDriver
			var pre joinedModel
			for n, raw := range trace.States {
				post, err := decodeJoined(raw)
				if err != nil {
					t.Fatalf("%s, trace %d, state %d: %v", model, i, n, err)
				}
				if d == nil {
					d = newJoinedDriver(t, post)
				}
				switch post.action {
				case "seal":
					id := post.pick("p")
					if pre.num("keyOf", pre.num("wset", id), pre.num("checked", id)) == 2 {
						secondKey++
					}
					if pre.num("wset", id) == 2 {
						secondSet++
					}
				case "startOver":
					if pre.text("writer", post.pick("p")) == "ready" {
						startOverWithSlot++
					}
				case "answer":
					read, _ := post.picks["read"].(map[string]any)
					for _, revision := range read {
						if revision == int64(0) && len(read) > 1 {
							partial++
						}
					}
				}
				if err := d.step(pre, post); err != nil {
					t.Fatalf("%s, trace %d, step %d (%s): %v", model, i, n, post.action, err)
				}
				actions[post.action]++
				pre = post
			}
			d.stop()
		}
		t.Logf("%s: %d traces, steps by action: %v, seals with the second real key: %d, in the second key set: %d, start-overs with a slot: %d, answers without a key set: %d",
			model, len(traces), actions, secondKey, secondSet, startOverWithSlot, partial)
		// The traces must exercise every action: a test that replays
		// nothing of them shows nothing.
		for _, action := range []string{"tick", "administer", "start", "answer", "fails", "begin", "take", "startOver", "giveUp", "seal", "send", "record", "refuse", "deliver", "lose", "crash"} {
			if actions[action] == 0 {
				t.Errorf("%s: no trace takes the action %s", model, action)
			}
		}
		if secondKey == 0 {
			t.Errorf("%s: no trace seals with the second real key", model)
		}
		if model == "joined2" && (secondSet == 0 || partial == 0) {
			t.Errorf("%s: %d seals in the second key set, %d answers without a key set", model, secondSet, partial)
		}
	}
}
