package managed_test

import (
	"errors"
	"math/rand/v2"
	"testing"
	"testing/quick"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
	"github.com/moznion/go-reseal/managed"
)

const day = 24 * time.Hour

var (
	activated = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	// The example of the design document.
	policy = managed.RotationPolicy{MaxAge: 90 * day, PrepareWithin: 7 * day, TargetGenerations: 3}
)

func evaluate(t *testing.T, p managed.RotationPolicy, activatedAt, now time.Time, generations int) managed.RotationDecision {
	t.Helper()
	d, err := p.Evaluate(activatedAt, now, generations)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRotationPolicyValidation(t *testing.T) {
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(p *managed.RotationPolicy){
		"no max age":            func(p *managed.RotationPolicy) { p.MaxAge = 0 },
		"negative max age":      func(p *managed.RotationPolicy) { p.MaxAge = -1 },
		"no preparation time":   func(p *managed.RotationPolicy) { p.PrepareWithin = 0 },
		"preparation = max age": func(p *managed.RotationPolicy) { p.PrepareWithin = p.MaxAge },
		"no target":             func(p *managed.RotationPolicy) { p.TargetGenerations = 0 },
	} {
		p := policy
		change(&p)
		if err := p.Validate(); !errors.Is(err, managed.ErrInvalidConfig) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := p.Evaluate(activated, activated, 1); !errors.Is(err, managed.ErrInvalidConfig) {
			t.Errorf("%s: evaluate: %v", name, err)
		}
		if _, err := p.Generation("pii", "k1", 1, activated); !errors.Is(err, managed.ErrInvalidConfig) {
			t.Errorf("%s: generation: %v", name, err)
		}
	}
}

func TestRotationStateValidation(t *testing.T) {
	now := activated.Add(day)
	if _, err := policy.Evaluate(activated, now, 1); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		activatedAt, now time.Time
		generations      int
	}{
		"no activation":         {time.Time{}, now, 1},
		"no evaluation time":    {activated, time.Time{}, 1},
		"before the activation": {activated, activated.Add(-time.Nanosecond), 1},
		"instants swapped":      {now, activated, 1},
		"no generation":         {activated, now, 0},
	} {
		d, err := policy.Evaluate(tc.activatedAt, tc.now, tc.generations)
		if !errors.Is(err, managed.ErrInvalidState) || d != (managed.RotationDecision{}) {
			t.Errorf("%s: %+v, %v", name, d, err)
		}
	}
}

// The boundaries of each decision, one nanosecond apart.
func TestRotationBoundaries(t *testing.T) {
	expires := activated.Add(90 * day)
	for name, tc := range map[string]struct {
		now  time.Time
		want managed.RotationAction
	}{
		"fresh":                       {activated, managed.RotationContinue},
		"just before the preparation": {expires.Add(-7*day - time.Nanosecond), managed.RotationContinue},
		"preparation starts":          {expires.Add(-7 * day), managed.RotationPrepare},
		"just before the deadline":    {expires.Add(-time.Nanosecond), managed.RotationPrepare},
		"the deadline":                {expires, managed.RotationStop},
		"long after":                  {expires.Add(1000 * day), managed.RotationStop},
	} {
		if d := evaluate(t, policy, activated, tc.now, 1); d.Action != tc.want || !d.ExpiresAt.Equal(expires) {
			t.Errorf("%s: %+v, want %v", name, d, tc.want)
		}
	}
}

// More generations than the target ask for migration and change nothing
// else: a new generation is never held back.
func TestRotationTargetGenerations(t *testing.T) {
	for generations, due := range map[int]bool{1: false, 3: false, 4: true, 40: true} {
		for _, now := range []time.Time{activated, activated.Add(89 * day), activated.Add(90 * day)} {
			d := evaluate(t, policy, activated, now, generations)
			if d.MigrationDue != due || d.Action != evaluate(t, policy, activated, now, 1).Action {
				t.Errorf("%d generations at %v: %+v", generations, now, d)
			}
		}
	}
}

// The deadline is a wall-clock instant: the place and a monotonic reading
// of the given times change nothing.
func TestRotationTimesAreInstants(t *testing.T) {
	tokyo := time.FixedZone("JST", 9*3600)
	if d := evaluate(t, policy, activated.In(tokyo), activated.Add(90*day).In(tokyo), 1); d.Action != managed.RotationStop || !d.ExpiresAt.Equal(activated.Add(90*day)) {
		t.Fatalf("%+v", d)
	}
	now := time.Now() // carries a monotonic reading
	d := evaluate(t, policy, now, now, 1)
	if d.ExpiresAt != d.ExpiresAt.Round(0) {
		t.Fatal("the deadline carries a monotonic reading")
	}
}

func TestRotationGeneration(t *testing.T) {
	meta, err := policy.Generation("pii", "k7", 7, activated)
	want := reseal.KeyMetadata{KeyName: "pii", KeyID: "k7", Version: 7, Status: reseal.KeyCurrent, ExpiresAt: activated.Add(90 * day)}
	if err != nil || meta != want {
		t.Fatalf("%+v, %v", meta, err)
	}
	// The row is one the core accepts, and its deadline is the policy's.
	if _, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{meta}, Keys: engineKeys,
	}); err != nil {
		t.Fatal(err)
	}
	if d := evaluate(t, policy, activated, activated, 1); !d.ExpiresAt.Equal(meta.ExpiresAt) {
		t.Fatalf("%v and %v", d.ExpiresAt, meta.ExpiresAt)
	}
	for name, call := range map[string]func() (reseal.KeyMetadata, error){
		"no key name":   func() (reseal.KeyMetadata, error) { return policy.Generation("", "k", 1, activated) },
		"no key ID":     func() (reseal.KeyMetadata, error) { return policy.Generation("pii", "", 1, activated) },
		"generation 0":  func() (reseal.KeyMetadata, error) { return policy.Generation("pii", "k", 0, activated) },
		"no activation": func() (reseal.KeyMetadata, error) { return policy.Generation("pii", "k", 1, time.Time{}) },
	} {
		if meta, err := call(); !errors.Is(err, managed.ErrInvalidState) || meta != (reseal.KeyMetadata{}) {
			t.Errorf("%s: %+v, %v", name, meta, err)
		}
	}
}

func TestRotationNames(t *testing.T) {
	for want, got := range map[string]string{
		"continue":          managed.RotationContinue.String(),
		"prepare":           managed.RotationPrepare.String(),
		"stop":              managed.RotationStop.String(),
		"RotationAction(9)": managed.RotationAction(9).String(),
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// randomCase draws a valid policy and an instant with small numbers, so that
// the boundaries are hit often.
func randomCase(r *rand.Rand) (p managed.RotationPolicy, now time.Time, generations int) {
	p = managed.RotationPolicy{MaxAge: time.Duration(2+r.IntN(20)) * time.Second, TargetGenerations: 1 + r.IntN(3)}
	p.PrepareWithin = time.Duration(1+r.IntN(int(p.MaxAge/time.Second)-1)) * time.Second
	return p, activated.Add(time.Duration(r.IntN(30)) * time.Second), 1 + r.IntN(5)
}

// Properties of every decision, checked against the definitions written
// out independently of the implementation.
func TestRotationProperties(t *testing.T) {
	check := func(seed uint64) bool {
		p, now, generations := randomCase(rand.New(rand.NewPCG(seed, 7)))
		d, err := p.Evaluate(activated, now, generations)
		if err != nil {
			t.Logf("%+v %v: %v", p, now, err)
			return false
		}
		age := now.Sub(activated)
		want := managed.RotationContinue
		if age >= p.MaxAge-p.PrepareWithin {
			want = managed.RotationPrepare
		}
		if age >= p.MaxAge {
			want = managed.RotationStop
		}
		if d.Action != want || !d.ExpiresAt.Equal(activated.Add(p.MaxAge)) || d.MigrationDue != (generations > p.TargetGenerations) {
			t.Logf("%+v at %v, %d generations: %+v, want %v", p, age, generations, d, want)
			return false
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 20000}); err != nil {
		t.Fatal(err)
	}
}

// Time only makes a decision more urgent: a later instant never turns stop
// into prepare or prepare into continue.
func TestRotationIsMonotonic(t *testing.T) {
	check := func(seed uint64) bool {
		r := rand.New(rand.NewPCG(seed, 11))
		p, now, generations := randomCase(r)
		later := now.Add(time.Duration(r.IntN(10)) * time.Second)
		before, err := p.Evaluate(activated, now, generations)
		if err != nil {
			return false
		}
		after, err := p.Evaluate(activated, later, generations)
		if err != nil || after.Action < before.Action {
			t.Logf("%+v: %v gives %v, then %v gives %v, %v", p, now, before.Action, later, after.Action, err)
			return false
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 20000}); err != nil {
		t.Fatal(err)
	}
}

// From the deadline on, when the policy judges RotationStop, the Engine
// refuses to encrypt and still decrypts.
func TestRotationStopAndTheEngine(t *testing.T) {
	current, err := policy.Generation("pii", "k1", 1, activated)
	if err != nil {
		t.Fatal(err)
	}
	clock := newClock()
	e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
		NoMinRevisions: true,
		Store:          newStore(state("pii", 1, current)), Keys: engineKeys, KeyNames: []string{"pii"},
		LeaseDuration: lease, LoadTimeout: loadTimeout,
	}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	ct := mustEncrypt(t, e, email, "before")
	clock.Advance(activated.Add(90 * day).Sub(clock.Now()))
	refresh(t, e)
	if d := evaluate(t, policy, activated, clock.Now(), 1); d.Action != managed.RotationStop {
		t.Fatalf("%+v", d)
	}
	if _, err := unboundtest.Encrypt(ctx, e, email, []byte("after")); !errors.Is(err, reseal.ErrEncryptionExpired) {
		t.Fatalf("after the deadline: %v", err)
	}
	mustDecrypt(t, e, email, ct, "before")
}
