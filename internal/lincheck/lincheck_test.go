package lincheck_test

import (
	"sync"
	"testing"

	"github.com/moznion/go-reseal/internal/lincheck"
)

// A register: a write sets it, a read returns it.
var register = lincheck.Model{
	Init: 0,
	Step: func(state, input, output any) []any {
		if v, write := input.(int); write {
			return []any{v}
		}
		if output == state {
			return []any{state}
		}
		return nil
	},
}

func write(call, ret int64, v int) lincheck.Op {
	return lincheck.Op{Call: call, Return: ret, Input: v}
}

func read(call, ret int64, v int) lincheck.Op {
	return lincheck.Op{Call: call, Return: ret, Input: "read", Output: v}
}

func TestCheck(t *testing.T) {
	for name, tc := range map[string]struct {
		history []lincheck.Op
		want    bool
	}{
		"empty":                          {nil, true},
		"read of the initial value":      {[]lincheck.Op{read(1, 2, 0)}, true},
		"read after a write":             {[]lincheck.Op{write(1, 2, 7), read(3, 4, 7)}, true},
		"stale read after a write":       {[]lincheck.Op{write(1, 2, 7), read(3, 4, 0)}, false},
		"read during a write, old value": {[]lincheck.Op{write(1, 4, 7), read(2, 3, 0)}, true},
		"read during a write, new value": {[]lincheck.Op{write(1, 4, 7), read(2, 3, 7)}, true},
		"a value nobody wrote":           {[]lincheck.Op{write(1, 2, 7), read(3, 4, 8)}, false},
		// Two reads that do not overlap see the new value and then the old
		// one, during one write: no single instant of the write fits both.
		"new value, then old value": {[]lincheck.Op{write(1, 6, 7), read(2, 3, 7), read(4, 5, 0)}, false},
		"old value, then new value": {[]lincheck.Op{write(1, 6, 7), read(2, 3, 0), read(4, 5, 7)}, true},
		// The order of two overlapping writes is open, but one order must
		// explain both reads.
		"two writes, reads agree":    {[]lincheck.Op{write(1, 4, 1), write(2, 3, 2), read(5, 6, 1), read(7, 8, 1)}, true},
		"two writes, reads disagree": {[]lincheck.Op{write(1, 4, 1), write(2, 3, 2), read(5, 6, 1), read(7, 8, 2)}, false},
	} {
		got, err := lincheck.Check(register, tc.history)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v, want %v", name, got, err, tc.want)
		}
	}
}

// A model that leaves a choice open: a draw returns any number above the
// last one.
func TestCheckWithAChoice(t *testing.T) {
	counter := lincheck.Model{
		Init: 0,
		Step: func(state, _, output any) []any {
			if output.(int) > state.(int) {
				return []any{output}
			}
			return nil
		},
	}
	draw := func(call, ret int64, v int) lincheck.Op { return lincheck.Op{Call: call, Return: ret, Output: v} }
	if ok, _ := lincheck.Check(counter, []lincheck.Op{draw(1, 2, 3), draw(3, 4, 5), draw(3, 4, 4)}); !ok {
		t.Error("increasing draws are refused")
	}
	if ok, _ := lincheck.Check(counter, []lincheck.Op{draw(1, 2, 3), draw(3, 4, 3)}); ok {
		t.Error("the same number twice is accepted")
	}
}

func TestCheckRefusesALongHistory(t *testing.T) {
	if _, err := lincheck.Check(register, make([]lincheck.Op, 65)); err == nil {
		t.Error("65 calls are accepted")
	}
}

// The Recorder stamps calls so that one that returned before another began
// has the lower stamps, and a mutex-guarded counter is linearizable.
func TestRecorder(t *testing.T) {
	var r lincheck.Recorder
	var mu sync.Mutex
	n := 0
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 6 {
				r.Do(func() (any, any) {
					mu.Lock()
					defer mu.Unlock()
					n++
					return nil, n
				})
			}
		}()
	}
	wg.Wait()
	history := r.History()
	if len(history) != 36 {
		t.Fatalf("%d calls recorded", len(history))
	}
	if n := lincheck.Overlaps([]lincheck.Op{write(1, 4, 1), read(2, 3, 1), read(5, 6, 1)}); n != 2 {
		t.Fatalf("%d overlapping calls, want 2", n)
	}
	next := lincheck.Model{Init: 0, Step: func(state, _, output any) []any {
		if output.(int) == state.(int)+1 {
			return []any{output}
		}
		return nil
	}}
	if ok, err := lincheck.Check(next, history); !ok || err != nil {
		t.Fatalf("a counter under a mutex is not linearizable: %v", err)
	}
	// The same history with one result changed is not.
	history[0].Output = history[0].Output.(int) + 100
	if ok, _ := lincheck.Check(next, history); ok {
		t.Fatal("a changed result is accepted")
	}
}
