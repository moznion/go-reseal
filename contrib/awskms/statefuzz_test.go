package awskms_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/moznion/go-reseal/contrib/awskms"
)

// FuzzProviderStates reads its input as a list of steps, two bytes each,
// and drives a Provider that keeps two of three real keys for a minute
// through requests, callers that give up during their request, time, Purge, Forget, sweeps, a failing KMS and wrapped
// keys that are withdrawn.
//
// It checks that the Provider answers only with the key KMS has for the
// real key ID; that an answer without a request to KMS falls into the
// period of an earlier request for that key, which no Purge or Forget
// ended; that a request whose caller gave up leaves its result like any other,
// unless a Purge or a Forget overtook it; and that the memory never holds more keys than MaxKeys, nor a key
// whose period ended once a sweep ran or the keys were counted.
func FuzzProviderStates(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 1, 11, 0, 0, 1, 1, 0, 0})             // the period ends between two requests
	f.Add([]byte{0, 0, 0, 1, 0, 2, 0, 0, 6, 0})                    // a third key takes the place of another
	f.Add([]byte{0, 0, 5, 0, 0, 0, 1, 12, 0, 0, 5, 0, 0, 0})       // a withdrawn key is used until its period ends
	f.Add([]byte{0, 0, 4, 1, 2, 0, 0, 0, 1, 1, 4, 0, 0, 0})        // Purge while KMS fails
	f.Add([]byte{0, 1, 3, 1, 0, 1, 3, 0, 0, 1, 6, 0, 1, 12, 6, 0}) // Forget, and a sweep at the end of the period
	f.Add([]byte{0, 0, 1, 6, 0, 1, 1, 6, 7, 0, 1, 6, 7, 0})        // the keys are counted as their periods end
	f.Add([]byte{0, 0x80, 0, 0, 1, 12, 0, 0x80, 0, 0})             // a caller gives up, and the next one is answered from memory
	f.Add([]byte{0, 0xa0, 0, 0, 2, 0, 0, 0xc0, 0, 0})              // Purge and Forget overtake a request whose caller gave up
	f.Add([]byte{4, 1, 0, 0x80, 4, 0, 0, 0, 1, 1, 0, 0xa0})        // a request fails after its caller gave up
	f.Fuzz(func(t *testing.T, steps []byte) {
		const period, maxKeys = time.Minute, 2
		ids := []string{"k1", "k2", "k3"}
		x := newFixture(t, func(c *awskms.Config) { c.CacheDuration, c.MaxKeys = period, maxKeys }, ids...)
		var sweeps []func()
		x.p.SetAfter(func(_ time.Duration, sweep func()) { sweeps = append(sweeps, sweep) })
		ctx := context.Background()
		rows := map[string][]byte{}
		for id, w := range x.store {
			rows[id] = w
		}

		requested := map[string]time.Time{} // when the last request to KMS for the key began
		check := func() {
			if n := x.p.ResidentKeys(); n > maxKeys {
				t.Fatalf("%d keys in memory, at most %d allowed", n, maxKeys)
			}
		}
		// count checks the memory after the Provider dropped what is over:
		// it holds no key whose period ended.
		count := func(held int) {
			now, within := x.clock.Now(), 0
			for _, at := range requested {
				if now.Before(at.Add(period)) {
					within++
				}
			}
			if n := x.p.ResidentKeys(); n != held || held > within {
				t.Fatalf("%d keys held, %d in memory, %d within their period", held, n, within)
			}
		}

		for i := 0; i+1 < len(steps) && i < 400; i += 2 {
			op, arg := steps[i]%8, steps[i+1]
			id := ids[int(arg)%len(ids)]
			switch op {
			case 0: // a key is asked for
				if arg&0x80 != 0 { // and the caller gives up when KMS is asked
					asked := x.clock.Now()
					asksKMS := x.giveUp(t, id, func() {
						switch arg >> 5 & 3 {
						case 1:
							x.p.Purge()
							clear(requested)
						case 2:
							x.p.Forget(id)
							delete(requested, id)
						}
					})
					if overtaken := arg>>5&3 == 1 || arg>>5&3 == 2; !asksKMS || overtaken {
						break
					}
					// Its result answers the next caller.
					before := x.kms.calls()
					_, err := x.p.Resolve(ctx, id)
					if failing := x.kms.fail != nil; x.kms.calls() != before || failing != (err != nil) {
						t.Fatalf("%s: after a request whose caller gave up: %v, %d requests", id, err, x.kms.calls()-before)
					}
					if err == nil {
						requested[id] = asked
					}
					break
				}
				asked, before := x.clock.Now(), x.kms.calls()
				key, err := x.p.Resolve(ctx, id)
				if err != nil {
					if !errors.Is(err, awskms.ErrUnavailable) || key != ([32]byte{}) {
						t.Fatalf("%s: %v", id, err)
					}
					break
				}
				if want := x.kms.keys[string(rows[id])].key; string(key[:]) != string(want) {
					t.Fatalf("%s: another key", id)
				}
				if x.kms.calls() > before {
					requested[id] = asked
				} else if at, ok := requested[id]; !ok || !asked.Before(at.Add(period)) {
					t.Fatalf("%s: answered at %v without a request to KMS; the last one began at %v (%v)", id, asked, at, ok)
				}
			case 1: // time passes
				x.clock.add(time.Duration(arg) * 5 * time.Second)
			case 2: // Purge
				x.p.Purge()
				clear(requested)
			case 3: // Forget
				x.p.Forget(id)
				delete(requested, id)
			case 4: // KMS fails, or works again
				x.kms.set(func() {
					x.kms.fail = nil
					if arg&1 != 0 {
						x.kms.fail = errors.New("AccessDeniedException: " + detail)
					}
				})
			case 5: // the wrapped key is withdrawn, or back
				x.mu.Lock()
				if _, ok := x.store[id]; ok {
					delete(x.store, id)
				} else {
					x.store[id] = rows[id]
				}
				x.mu.Unlock()
			case 6: // the scheduled sweeps run
				run := sweeps
				sweeps = nil
				for _, sweep := range run {
					sweep()
				}
				if len(run) > 0 {
					count(x.p.ResidentKeys())
				}
			case 7: // the keys are counted
				count(x.p.HeldKeys())
			}
			check()
		}
	})
}

// giveUp asks for a key and gives up when KMS is asked. It runs meanwhile,
// lets KMS answer and returns when the request is over. It reports false
// when the Provider answered without KMS.
func (x *fixture) giveUp(t *testing.T, id string, meanwhile func()) bool {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{})
	hold := func(entered, release chan struct{}) {
		x.kms.set(func() { x.kms.entered, x.kms.release = entered, release })
	}
	hold(entered, release)
	defer hold(nil, nil)
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	done := make(chan error, 1)
	go func() { _, err := x.p.Resolve(ctx, id); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		if err != nil && !errors.Is(err, awskms.ErrUnavailable) {
			t.Fatalf("%s: %v", id, err)
		}
		return false
	}
	leave()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("%s: a caller that gave up: %v", id, err)
	}
	meanwhile()
	over := x.p.InFlight(id)
	if over == nil {
		t.Fatalf("%s: the request ended with its caller", id)
	}
	close(release)
	<-over
	return true
}
