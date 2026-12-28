package managed_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// Model-based test of the UsageBudget against spec/budget.qnt.

const (
	// The constants of the module budgetMVP in spec/budget.qnt.
	mbtLimit = 5 // LIMIT, the limit the allocator has on record
	mbtOther = 3 // OTHER, the limit a second ledger declares
	mbtBlock = 2 // BLOCK
	mbtLow   = 1 // LOW
	// With BLOCK = 2, a threshold of one half starts a request when one
	// slot or none is left, as LOW = 1 does in the model.
	mbtThreshold = 0.5

	mbtKey = "k"
)

// budgetModel is the state of the model after one step.
type budgetModel struct {
	action string

	allocated, used, remaining int64
	grant, declared, bound     int64
	request                    string
	retired                    bool
}

func decodeBudget(state map[string]json.RawMessage) (budgetModel, error) {
	var m budgetModel
	ints := map[string]*int64{
		"allocated": &m.allocated, "used": &m.used, "remaining": &m.remaining,
		"grant": &m.grant, "declared": &m.declared, "bound": &m.bound,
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
		case short == "request":
			err = json.Unmarshal(raw, &m.request)
		case short == "retired":
			err = json.Unmarshal(raw, &m.retired)
		default:
			continue
		}
		if err != nil {
			return m, fmt.Errorf("%s: %w", name, err)
		}
		seen++
	}
	if seen != len(ints)+3 {
		return m, fmt.Errorf("%d of %d variables found", seen, len(ints)+3)
	}
	return m, nil
}

type mbtAsk struct{ limit, size uint64 }

type mbtGrant struct {
	slots uint64
	err   error
}

// mbtAllocator answers a request when the test says so, with what the
// model's allocator recorded.
type mbtAllocator struct {
	asked chan mbtAsk
	reply chan mbtGrant
}

func (a *mbtAllocator) Allocate(ctx context.Context, _ string, maxEncryptions, size uint64) (uint64, error) {
	select {
	case a.asked <- mbtAsk{maxEncryptions, size}:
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

// budgetDriver makes a UsageBudget follow one trace.
type budgetDriver struct {
	t      *testing.T
	clock  *fakeClock
	alloc  *mbtAllocator
	budget *managed.UsageBudget
	// ask is the request in flight that reached the allocator, or nil.
	// The UsageBudget starts a request by itself after a slot was taken;
	// the model's process may start it at any later step.
	ask  *mbtAsk
	used int64
}

func newBudgetDriver(t *testing.T) *budgetDriver {
	t.Helper()
	d := &budgetDriver{t: t, clock: newClock(), alloc: &mbtAllocator{asked: make(chan mbtAsk), reply: make(chan mbtGrant)}}
	d.start()
	t.Cleanup(func() { _ = d.budget.Close() })
	return d
}

// start begins a life of the process: a UsageBudget with an empty memory.
func (d *budgetDriver) start() {
	b, err := managed.NewUsageBudgetWithClock(managed.UsageBudgetConfig{
		Allocator: d.alloc, BlockSize: mbtBlock, PrefetchThreshold: mbtThreshold, AllocateTimeout: time.Minute,
	}, d.clock.Now)
	if err != nil {
		d.t.Fatal(err)
	}
	d.budget, d.ask = b, nil
}

func request(limit int64) reseal.UsageRequest {
	return reseal.UsageRequest{KeyID: mbtKey, MaxEncryptions: uint64(limit)}
}

// sync learns of a request the UsageBudget started, and reports whether it
// found a new one.
func (d *budgetDriver) sync() (bool, error) {
	if d.ask != nil || !d.budget.InFlight(mbtKey) {
		return false, nil
	}
	select {
	case ask := <-d.alloc.asked:
		d.ask = &ask
		return true, nil
	case <-time.After(mbtWait):
		return false, errors.New("a request in flight did not reach the allocator")
	}
}

// answer ends the request in flight with what the allocator says.
func (d *budgetDriver) answer(g mbtGrant) error {
	if d.ask == nil {
		return errors.New("the model answers a request the UsageBudget did not make")
	}
	d.alloc.reply <- g
	d.budget.WaitIdle(mbtKey)
	d.ask = nil
	if g.err != nil {
		// The model has no back-off: let it pass.
		d.clock.Advance(2 * managed.BackoffLimit)
	}
	return nil
}

// step makes the UsageBudget take the step that led the model from pre to
// post.
func (d *budgetDriver) step(pre, post budgetModel) error {
	switch post.action {
	case "init", "redeclare":
		// The next caller declares post.declared.
	case "record":
		// The allocator records; its answer is still under way.
		if d.ask == nil || d.ask.limit != mbtLimit {
			return fmt.Errorf("the model's allocator records for a request the UsageBudget did not make: %+v", d.ask)
		}
	case "consume":
		ctx, cancel := context.WithTimeout(context.Background(), mbtWait)
		err := d.budget.Consume(ctx, request(pre.declared))
		cancel()
		if err != nil {
			return fmt.Errorf("Consume failed with %v where the model takes a slot", err)
		}
		d.used++
	case "send":
		if !d.budget.InFlight(mbtKey) {
			if err := d.budget.Prefetch(request(pre.declared)); err != nil {
				return fmt.Errorf("no request could start: %v", err)
			}
			if !d.budget.InFlight(mbtKey) {
				return errors.New("no request started where the model sends one")
			}
		}
		if _, err := d.sync(); err != nil {
			return err
		}
		if d.ask.limit != uint64(pre.declared) || d.ask.size > mbtBlock {
			return fmt.Errorf("the request asks %+v, the model's caller declares %d", *d.ask, pre.declared)
		}
	case "refuse":
		if err := d.answer(mbtGrant{err: errors.New("refused")}); err != nil {
			return err
		}
	case "lose":
		if err := d.answer(mbtGrant{err: errors.New("the answer was lost")}); err != nil {
			return err
		}
	case "deliver":
		if err := d.answer(mbtGrant{slots: uint64(pre.grant)}); err != nil {
			return err
		}
	case "retire":
		if err := d.budget.Retire(mbtKey); err != nil {
			return err
		}
	case "restart":
		_ = d.budget.Close()
		d.start()
	default:
		return fmt.Errorf("unknown action %q", post.action)
	}
	return d.compare(post)
}

// compare checks what the UsageBudget holds against the state of the model.
func (d *budgetDriver) compare(m budgetModel) error {
	started, err := d.sync()
	if err != nil {
		return err
	}
	// A request the UsageBudget started by itself is one the model's
	// process may send in this state: the slots are low, the key is in
	// use, and the request declares the bound limit.
	if started && m.request == "none" && (m.remaining > mbtLow || m.retired || d.ask.limit != uint64(m.bound)) {
		return fmt.Errorf("a request %+v started where the model's process sends none: %+v", *d.ask, m)
	}
	if got := d.budget.Remaining(mbtKey); got != uint64(m.remaining) {
		return fmt.Errorf("%d slots in memory, the model has %d", got, m.remaining)
	}
	if got := d.budget.Bound(mbtKey); got != uint64(m.bound) {
		return fmt.Errorf("bound to the limit %d, the model to %d", got, m.bound)
	}
	if d.used != m.used {
		return fmt.Errorf("%d slots used, the model has %d", d.used, m.used)
	}
	if m.request != "none" && d.ask == nil {
		return fmt.Errorf("no request in flight, the model's is %q", m.request)
	}
	if m.used+m.remaining > m.allocated || m.allocated > mbtLimit {
		return fmt.Errorf("the trace breaks the model's own properties: %+v", m)
	}
	// A caller that declares another limit than the bound one gets
	// nothing, whatever is in memory.
	if m.bound != 0 {
		other := int64(mbtOther)
		if m.bound == mbtOther {
			other = mbtLimit
		}
		ctx, cancel := context.WithTimeout(context.Background(), mbtWait)
		err := d.budget.Consume(ctx, request(other))
		cancel()
		if !errors.Is(err, managed.ErrUsageUnavailable) {
			return fmt.Errorf("a caller declaring %d got %v from a key bound to %d", other, err, m.bound)
		}
		if got := d.budget.Remaining(mbtKey); got != uint64(m.remaining) {
			return fmt.Errorf("a caller declaring another limit changed the slots in memory to %d", got)
		}
	}
	return nil
}

func TestUsageBudgetFollowsTheBudgetModel(t *testing.T) {
	traces := loadTraces(t, "budget")
	actions := map[string]int{}
	for i, trace := range traces {
		d := newBudgetDriver(t)
		var pre budgetModel
		for n, raw := range trace.States {
			post, err := decodeBudget(raw)
			if err != nil {
				t.Fatalf("trace %d, state %d: %v", i, n, err)
			}
			if err := d.step(pre, post); err != nil {
				t.Fatalf("trace %d, step %d (%s): %v", i, n, post.action, err)
			}
			actions[post.action]++
			pre = post
		}
		_ = d.budget.Close()
	}
	t.Logf("%d traces, steps by action: %v", len(traces), actions)
	for _, action := range []string{"redeclare", "consume", "send", "record", "refuse", "deliver", "lose", "retire", "restart"} {
		if actions[action] == 0 {
			t.Errorf("no trace takes the action %s", action)
		}
	}
}
