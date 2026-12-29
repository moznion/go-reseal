package managed

import (
	"strings"
	"testing"
	"time"
	"unsafe"
)

// shiftMonotonic returns at with its monotonic clock reading moved by d and
// its wall clock reading unchanged: what the two clocks of a machine look
// like after they ran apart. The time package has no function for that, so
// the reading is changed in place; ok is false when the result does not
// behave as expected, which would mean that time.Time is laid out
// differently.
func shiftMonotonic(at time.Time, d time.Duration) (shifted time.Time, ok bool) {
	type layout struct {
		wall uint64
		ext  int64
		loc  *time.Location
	}
	// String prints the monotonic clock reading, when there is one, as "m=".
	if unsafe.Sizeof(at) != unsafe.Sizeof(layout{}) || !strings.Contains(at.String(), " m=") {
		return at, false
	}
	shifted = at
	(*layout)(unsafe.Pointer(&shifted)).ext += int64(d)
	return shifted, shifted.Sub(at) == d && shifted.Round(0).Equal(at.Round(0))
}

// A lease runs on both clocks. The monotonic clock stands still while the
// machine is suspended, so the wall clock ends the lease then; the wall
// clock can be set back, so the monotonic clock ends it then.
func TestLeaseEndsOnBothClocks(t *testing.T) {
	const lease = 2 * time.Minute
	start := time.Now()
	if _, ok := shiftMonotonic(start, time.Second); !ok {
		t.Skip("time.Time has another layout: the clocks cannot be moved apart")
	}
	set := &keySet{leaseUntil: start.Add(lease)}
	for name, tc := range map[string]struct {
		wall, monotonic time.Duration // since the start of the lease
		fresh           bool
	}{
		"within both":              {time.Minute, time.Minute, true},
		"the last instant":         {lease - time.Nanosecond, lease - time.Nanosecond, true},
		"both went on":             {lease, lease, false},
		"the host was suspended":   {time.Hour, time.Minute, false},
		"suspended to the instant": {lease, time.Minute, false},
		"the wall clock went back": {-time.Hour, lease, false},
		"set back, still running":  {-time.Hour, time.Minute, true},
	} {
		now, ok := shiftMonotonic(start.Add(tc.wall), tc.monotonic-tc.wall)
		if !ok {
			t.Fatalf("%s: the clocks could not be moved apart", name)
		}
		if got := set.fresh(now); got != tc.fresh {
			t.Errorf("%s: fresh is %v, want %v", name, got, tc.fresh)
		}
	}
}
