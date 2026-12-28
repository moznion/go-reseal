package managed

import (
	"testing"
	"time"

	"github.com/moznion/go-reseal"
)

// apply reads the clock while it holds the key set's lock, so that time
// spent waiting for the lock counts against the lease: a state whose lease
// ran out meanwhile does not confirm the key set.
func TestApplyReadsTheClockUnderTheLock(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	in := func(revision uint64) *setState {
		t.Helper()
		st, ok := validate(&KeySetState{KeyName: "pii", Revision: revision, Versions: []reseal.KeyMetadata{{
			KeyName: "pii", KeyID: "k1", Version: 1, CanEncrypt: true, CanDecrypt: true,
			ExpiresAt: start.Add(time.Hour), MaxEncryptions: 10,
		}}})
		if !ok {
			t.Fatal("invalid state")
		}
		return st
	}
	for name, tc := range map[string]struct {
		elapsed time.Duration
		want    bool
	}{
		"just in time":    {time.Minute - time.Nanosecond, true},
		"exactly the end": {time.Minute, false},
	} {
		set := &keySet{name: "pii"}
		calls := 0
		now := func() time.Time {
			calls++
			if set.mu.TryRLock() {
				set.mu.RUnlock()
				t.Errorf("%s: the clock was read without the lock", name)
			}
			return start.Add(tc.elapsed)
		}
		if got := set.apply(in(1), start, now, time.Minute); got != tc.want || calls != 1 {
			t.Errorf("%s: confirmed %v after %d clock readings", name, got, calls)
		}
		// Applied in both cases.
		if set.state == nil || set.state.revision != 1 {
			t.Errorf("%s: not applied", name)
		}
	}

	// An answer that is not applied reads no clock.
	set := &keySet{name: "pii"}
	set.apply(in(2), start, func() time.Time { return start }, time.Minute)
	if set.apply(in(1), start, func() time.Time { t.Error("clock read for an outdated answer"); return start }, time.Minute) {
		t.Error("an outdated answer confirmed the key set")
	}
}
