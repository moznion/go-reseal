// Package lincheck checks whether a history of concurrent calls is
// linearizable: whether the calls can be put into one order, each at some
// instant between its start and its return, so that a sequential model
// gives every call the result it had.
//
// It serves the tests of this repository and of the modules below it. The
// search tries every order that respects the calls that did not overlap
// (Wing and Gong), and remembers the combinations of calls and model state
// that led nowhere (Lowe). A history holds at most 64 calls.
package lincheck

import (
	"fmt"
	"sync"
	"sync/atomic"
)

// Op is one call: what it was given, what it returned, and when it started
// and returned on the clock of the Recorder.
type Op struct {
	Call, Return int64
	Input        any
	Output       any
}

// Model is a sequential description of the object under test.
type Model struct {
	// Init is the state before the first call. States must be comparable.
	Init any
	// Step returns the states the object can be in after a call with the
	// given input returned the given output in state, or none when the
	// model does not allow that. A model that leaves a choice open returns
	// several states.
	Step func(state, input, output any) []any
}

// Recorder collects the calls of one history. It is safe for concurrent
// use.
type Recorder struct {
	clock atomic.Int64
	mu    sync.Mutex
	ops   []Op
}

// Do runs call and records it. call returns its input and its output; the
// input may be read from the surroundings at the start of the call.
func (r *Recorder) Do(call func() (input, output any)) {
	start := r.clock.Add(1)
	input, output := call()
	end := r.clock.Add(1)
	r.mu.Lock()
	r.ops = append(r.ops, Op{Call: start, Return: end, Input: input, Output: output})
	r.mu.Unlock()
}

// Now returns the next instant of the Recorder's clock: for a call whose
// effect is known to lie after an event inside it, which Add then records
// with that instant as its start.
func (r *Recorder) Now() int64 { return r.clock.Add(1) }

// Add records a call with instants that Now returned.
func (r *Recorder) Add(op Op) {
	r.mu.Lock()
	r.ops = append(r.ops, op)
	r.mu.Unlock()
}

// History returns the calls recorded so far.
func (r *Recorder) History() []Op {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Op(nil), r.ops...)
}

// Overlaps counts the calls of history that ran at the same time as
// another one. A history without any shows nothing about concurrency.
func Overlaps(history []Op) int {
	n := 0
	for i, a := range history {
		for j, b := range history {
			if i != j && a.Call < b.Return && b.Call < a.Return {
				n++
				break
			}
		}
	}
	return n
}

type visited struct {
	done  uint64
	state any
}

// Check reports whether history is linearizable with respect to m.
func Check(m Model, history []Op) (bool, error) {
	if len(history) > 64 {
		return false, fmt.Errorf("lincheck: %d calls, at most 64", len(history))
	}
	c := checker{m: m, ops: history, dead: map[visited]struct{}{}}
	return c.search(0, m.Init), nil
}

type checker struct {
	m    Model
	ops  []Op
	dead map[visited]struct{}
}

// search reports whether the calls outside done can be ordered from state.
func (c *checker) search(done uint64, state any) bool {
	if done == uint64(1)<<len(c.ops)-1 {
		return true
	}
	at := visited{done, state}
	if _, ok := c.dead[at]; ok {
		return false
	}
	// A call can come next when no other open call returned before it
	// started.
	first := int64(-1)
	for i, op := range c.ops {
		if done&(1<<i) == 0 && (first < 0 || op.Return < first) {
			first = op.Return
		}
	}
	for i, op := range c.ops {
		if done&(1<<i) != 0 || op.Call > first {
			continue
		}
		for _, next := range c.m.Step(state, op.Input, op.Output) {
			if c.search(done|1<<i, next) {
				return true
			}
		}
	}
	c.dead[at] = struct{}{}
	return false
}
