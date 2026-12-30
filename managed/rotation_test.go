package managed_test

import (
	"errors"
	"math"
	"math/rand/v2"
	"reflect"
	"testing"
	"testing/quick"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

const day = 24 * time.Hour

var (
	activated = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	// The example of the design document: 90 days, 10^9 encryptions.
	policy = managed.RotationPolicy{MaxAge: 90 * day, MaxEncryptions: 1_000_000_000, PrepareWithin: 7 * day, TargetGenerations: 3}
)

func evaluate(t *testing.T, p managed.RotationPolicy, s managed.RotationState) managed.RotationDecision {
	t.Helper()
	d, err := p.Evaluate(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRotationPolicyValidation(t *testing.T) {
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	limit := policy
	limit.MaxEncryptions = 1 << 32
	if err := limit.Validate(); err != nil {
		t.Fatalf("2^32: %v", err)
	}
	for name, change := range map[string]func(p *managed.RotationPolicy){
		"no max age":            func(p *managed.RotationPolicy) { p.MaxAge = 0 },
		"negative max age":      func(p *managed.RotationPolicy) { p.MaxAge = -1 },
		"no limit":              func(p *managed.RotationPolicy) { p.MaxEncryptions = 0 },
		"no limit, scheme 1":    func(p *managed.RotationPolicy) { p.Scheme, p.MaxEncryptions = reseal.SchemeAES256GCM, 0 },
		"unknown scheme":        func(p *managed.RotationPolicy) { p.Scheme = 3 },
		"scheme 2 above 2^32":   func(p *managed.RotationPolicy) { p.Scheme, p.MaxEncryptions = reseal.SchemeXAES256GCM, 1<<32+1 },
		"limit above 2^32":      func(p *managed.RotationPolicy) { p.MaxEncryptions = 1<<32 + 1 },
		"no preparation time":   func(p *managed.RotationPolicy) { p.PrepareWithin = 0 },
		"preparation = max age": func(p *managed.RotationPolicy) { p.PrepareWithin = p.MaxAge },
		"no target":             func(p *managed.RotationPolicy) { p.TargetGenerations = 0 },
	} {
		p := policy
		change(&p)
		if err := p.Validate(); !errors.Is(err, managed.ErrInvalidConfig) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := p.Evaluate(managed.RotationState{ActivatedAt: activated, Now: activated, Generations: 1}); !errors.Is(err, managed.ErrInvalidConfig) {
			t.Errorf("%s: evaluate: %v", name, err)
		}
		if _, err := p.Generation("pii", "k1", 1, activated); !errors.Is(err, managed.ErrInvalidConfig) {
			t.Errorf("%s: generation: %v", name, err)
		}
	}
}

func TestRotationStateValidation(t *testing.T) {
	good := managed.RotationState{ActivatedAt: activated, Now: activated.Add(day), Allocated: 10, PeakRate: 1, Generations: 1}
	if _, err := policy.Evaluate(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(s *managed.RotationState){
		"no activation":         func(s *managed.RotationState) { s.ActivatedAt = time.Time{} },
		"no evaluation time":    func(s *managed.RotationState) { s.Now = time.Time{} },
		"before the activation": func(s *managed.RotationState) { s.Now = activated.Add(-time.Nanosecond) },
		"over the limit":        func(s *managed.RotationState) { s.Allocated = policy.MaxEncryptions + 1 },
		"negative rate":         func(s *managed.RotationState) { s.PeakRate = -0.1 },
		"rate not a number":     func(s *managed.RotationState) { s.PeakRate = math.NaN() },
		"no generation":         func(s *managed.RotationState) { s.Generations = 0 },
	} {
		s := good
		change(&s)
		d, err := policy.Evaluate(s)
		if !errors.Is(err, managed.ErrInvalidState) || !reflect.DeepEqual(d, managed.RotationDecision{}) {
			t.Errorf("%s: %+v, %v", name, d, err)
		}
	}
}

// The boundaries of each trigger, one nanosecond and one slot apart.
func TestRotationBoundaries(t *testing.T) {
	expires := activated.Add(90 * day)
	type want struct {
		action  managed.RotationAction
		reasons []managed.RotationReason
	}
	for name, tc := range map[string]struct {
		state managed.RotationState
		want  want
	}{
		"fresh":                       {managed.RotationState{Now: activated}, want{managed.RotationContinue, nil}},
		"just before the preparation": {managed.RotationState{Now: expires.Add(-7*day - time.Nanosecond)}, want{managed.RotationContinue, nil}},
		"preparation starts":          {managed.RotationState{Now: expires.Add(-7 * day)}, want{managed.RotationPrepare, []managed.RotationReason{managed.RotationAgeNear}}},
		"just before the deadline":    {managed.RotationState{Now: expires.Add(-time.Nanosecond)}, want{managed.RotationPrepare, []managed.RotationReason{managed.RotationAgeNear}}},
		"the deadline":                {managed.RotationState{Now: expires}, want{managed.RotationStop, []managed.RotationReason{managed.RotationAgeReached}}},
		"long after":                  {managed.RotationState{Now: expires.Add(1000 * day)}, want{managed.RotationStop, []managed.RotationReason{managed.RotationAgeReached}}},

		"one slot left, no rate": {managed.RotationState{Now: activated, Allocated: 999_999_999}, want{managed.RotationContinue, nil}},
		"no slot left":           {managed.RotationState{Now: activated, Allocated: 1_000_000_000}, want{managed.RotationStop, []managed.RotationReason{managed.RotationUsageReached}}},
		// 7 days at 1000 per second are 604,800,000 slots.
		"slots last just longer": {managed.RotationState{Now: activated, Allocated: 1_000_000_000 - 604_800_001, PeakRate: 1000}, want{managed.RotationContinue, nil}},
		"slots last 7 days":      {managed.RotationState{Now: activated, Allocated: 1_000_000_000 - 604_800_000, PeakRate: 1000}, want{managed.RotationPrepare, []managed.RotationReason{managed.RotationUsageNear}}},

		"both near":    {managed.RotationState{Now: expires.Add(-day), Allocated: 999_999_000, PeakRate: 1}, want{managed.RotationPrepare, []managed.RotationReason{managed.RotationAgeNear, managed.RotationUsageNear}}},
		"both reached": {managed.RotationState{Now: expires, Allocated: 1_000_000_000, PeakRate: 1}, want{managed.RotationStop, []managed.RotationReason{managed.RotationAgeReached, managed.RotationUsageReached}}},
		// A reached limit is not also reported as near.
		"reached and near": {managed.RotationState{Now: expires.Add(-day), Allocated: 1_000_000_000, PeakRate: 1}, want{managed.RotationStop, []managed.RotationReason{managed.RotationUsageReached}}},
	} {
		s := tc.state
		s.ActivatedAt, s.Generations = activated, 1
		d := evaluate(t, policy, s)
		if d.Action != tc.want.action || !reflect.DeepEqual(d.Reasons, tc.want.reasons) {
			t.Errorf("%s: %v %v, want %v %v", name, d.Action, d.Reasons, tc.want.action, tc.want.reasons)
		}
		if !d.ExpiresAt.Equal(expires) || d.RemainingSlots != policy.MaxEncryptions-s.Allocated {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

// The design document's example: at 1000 encryptions per second a key of
// 10^9 lasts about 11.6 days, so a 90-day rhythm alone is too slow.
func TestRotationForecast(t *testing.T) {
	d := evaluate(t, policy, managed.RotationState{ActivatedAt: activated, Now: activated, PeakRate: 1000, Generations: 1})
	if d.ExhaustedIn != 1_000_000*time.Second || d.Action != managed.RotationContinue {
		t.Fatalf("%+v", d)
	}
	// After 5 days at that rate 6.57 days are left: preparation is due,
	// 85 days before the deadline.
	d = evaluate(t, policy, managed.RotationState{ActivatedAt: activated, Now: activated.Add(5 * day), Allocated: 432_000_000, PeakRate: 1000, Generations: 1})
	if d.Action != managed.RotationPrepare || !reflect.DeepEqual(d.Reasons, []managed.RotationReason{managed.RotationUsageNear}) || d.ExhaustedIn != 568_000*time.Second {
		t.Fatalf("%+v", d)
	}
	// No slot left: the time is 0 whatever the rate, also without one.
	for _, rate := range []float64{0, 1000, math.Inf(1)} {
		d = evaluate(t, policy, managed.RotationState{ActivatedAt: activated, Now: activated, Allocated: 1_000_000_000, PeakRate: rate, Generations: 1})
		if d.ExhaustedIn != 0 || d.RemainingSlots != 0 || d.Action != managed.RotationStop {
			t.Fatalf("rate %v: %+v", rate, d)
		}
	}
	// One slot left and no rate: the time is unknown.
	d = evaluate(t, policy, managed.RotationState{ActivatedAt: activated, Now: activated, Allocated: 999_999_999, Generations: 1})
	if d.ExhaustedIn != time.Duration(math.MaxInt64) || d.RemainingSlots != 1 {
		t.Fatalf("%+v", d)
	}
	// Without a rate the usage is left out of the forecast.
	d = evaluate(t, policy, managed.RotationState{ActivatedAt: activated, Now: activated, Allocated: 999_999_999, Generations: 1})
	if d.ExhaustedIn != time.Duration(math.MaxInt64) || d.Action != managed.RotationContinue {
		t.Fatalf("%+v", d)
	}
	// A tiny rate does not overflow, an infinite one means now.
	d = evaluate(t, policy, managed.RotationState{ActivatedAt: activated, Now: activated, PeakRate: 1e-300, Generations: 1})
	if d.ExhaustedIn != time.Duration(math.MaxInt64) {
		t.Fatalf("%+v", d)
	}
	d = evaluate(t, policy, managed.RotationState{ActivatedAt: activated, Now: activated, PeakRate: math.Inf(1), Generations: 1})
	if d.ExhaustedIn != 0 || d.Action != managed.RotationPrepare {
		t.Fatalf("%+v", d)
	}
}

// More generations than the target ask for migration and change nothing
// else: a new generation is never held back.
func TestRotationTargetGenerations(t *testing.T) {
	for generations, due := range map[int]bool{1: false, 3: false, 4: true, 40: true} {
		for _, now := range []time.Time{activated, activated.Add(89 * day), activated.Add(90 * day)} {
			s := managed.RotationState{ActivatedAt: activated, Now: now, Generations: generations}
			d := evaluate(t, policy, s)
			s.Generations = 1
			base := evaluate(t, policy, s)
			if d.MigrationDue != due || d.Action != base.Action || !reflect.DeepEqual(d.Reasons, base.Reasons) {
				t.Errorf("%d generations at %v: %+v", generations, now, d)
			}
		}
	}
}

// The deadline is a wall-clock instant: the place and a monotonic reading
// of the given times change nothing.
func TestRotationTimesAreInstants(t *testing.T) {
	tokyo := time.FixedZone("JST", 9*3600)
	s := managed.RotationState{ActivatedAt: activated.In(tokyo), Now: activated.Add(90 * day).In(tokyo), Generations: 1}
	if d := evaluate(t, policy, s); d.Action != managed.RotationStop || !d.ExpiresAt.Equal(activated.Add(90*day)) {
		t.Fatalf("%+v", d)
	}
	now := time.Now() // carries a monotonic reading
	d := evaluate(t, policy, managed.RotationState{ActivatedAt: now, Now: now, Generations: 1})
	if d.ExpiresAt != d.ExpiresAt.Round(0) {
		t.Fatal("the deadline carries a monotonic reading")
	}
}

func TestRotationGeneration(t *testing.T) {
	meta, err := policy.Generation("pii", "k7", 7, activated)
	want := reseal.KeyMetadata{KeyName: "pii", KeyID: "k7", Version: 7, Scheme: reseal.SchemeAES256GCM, CanEncrypt: true, CanDecrypt: true, ExpiresAt: activated.Add(90 * day), MaxEncryptions: 1_000_000_000}
	if err != nil || meta != want {
		t.Fatalf("%+v, %v", meta, err)
	}
	// The row is one the core accepts, and its deadline is the policy's.
	if _, err := reseal.NewStatic(reseal.StaticConfig{
		Unbound:  reseal.AllowUnbound,
		Metadata: []reseal.KeyMetadata{meta}, Keys: engineKeys,
		Consume: newCounter(nil).Consume,
	}); err != nil {
		t.Fatal(err)
	}
	if d := evaluate(t, policy, managed.RotationState{ActivatedAt: activated, Now: activated, Generations: 1}); !d.ExpiresAt.Equal(meta.ExpiresAt) {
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
		"age reached":       managed.RotationAgeReached.String(),
		"usage reached":     managed.RotationUsageReached.String(),
		"age near":          managed.RotationAgeNear.String(),
		"usage near":        managed.RotationUsageNear.String(),
		"RotationReason(0)": managed.RotationReason(0).String(),
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// randomCase draws a valid policy and state with small numbers, so that the
// boundaries are hit often.
func randomCase(r *rand.Rand) (managed.RotationPolicy, managed.RotationState) {
	p := managed.RotationPolicy{
		MaxAge:            time.Duration(2+r.IntN(20)) * time.Second,
		MaxEncryptions:    uint64(1 + r.IntN(30)),
		TargetGenerations: 1 + r.IntN(3),
	}
	p.PrepareWithin = time.Duration(1+r.IntN(int(p.MaxAge/time.Second)-1)) * time.Second
	s := managed.RotationState{
		ActivatedAt: activated,
		Now:         activated.Add(time.Duration(r.IntN(30)) * time.Second),
		Allocated:   uint64(r.IntN(int(p.MaxEncryptions) + 1)),
		PeakRate:    []float64{0, 0.5, 1, 3}[r.IntN(4)],
		Generations: 1 + r.IntN(5),
	}
	return p, s
}

// Properties of every decision, checked against the definitions written
// out independently of the implementation.
func TestRotationProperties(t *testing.T) {
	check := func(seed uint64) bool {
		r := rand.New(rand.NewPCG(seed, 7))
		p, s := randomCase(r)
		d, err := p.Evaluate(s)
		if err != nil {
			t.Logf("%+v %+v: %v", p, s, err)
			return false
		}
		age := s.Now.Sub(s.ActivatedAt)
		remaining := p.MaxEncryptions - s.Allocated
		expired, exhausted := age >= p.MaxAge, remaining == 0
		ageNear := p.MaxAge-age <= p.PrepareWithin
		// remaining / rate <= PrepareWithin, without a division.
		usageNear := s.PeakRate > 0 && float64(remaining) <= s.PeakRate*p.PrepareWithin.Seconds()

		want := managed.RotationContinue
		var reasons []managed.RotationReason
		switch {
		case expired || exhausted:
			want = managed.RotationStop
			if expired {
				reasons = append(reasons, managed.RotationAgeReached)
			}
			if exhausted {
				reasons = append(reasons, managed.RotationUsageReached)
			}
		case ageNear || usageNear:
			want = managed.RotationPrepare
			if ageNear {
				reasons = append(reasons, managed.RotationAgeNear)
			}
			if usageNear {
				reasons = append(reasons, managed.RotationUsageNear)
			}
		}
		ok := d.Action == want && reflect.DeepEqual(d.Reasons, reasons) &&
			d.RemainingSlots == remaining && d.ExpiresAt.Equal(s.ActivatedAt.Add(p.MaxAge)) &&
			d.MigrationDue == (s.Generations > p.TargetGenerations)
		if !ok {
			t.Logf("%+v %+v: %+v, want %v %v", p, s, d, want, reasons)
		}
		return ok
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 20000}); err != nil {
		t.Fatal(err)
	}
}

// Time and usage only make a decision more urgent: a later instant or more
// slots handed out never turn stop into prepare or prepare into continue.
// And the decision never comes too late: whenever the key can still be
// written with at an instant, preparation was due PrepareWithin before the
// deadline at the latest.
func TestRotationIsMonotonic(t *testing.T) {
	check := func(seed uint64) bool {
		r := rand.New(rand.NewPCG(seed, 11))
		p, s := randomCase(r)
		before, err := p.Evaluate(s)
		if err != nil {
			return false
		}
		later := s
		later.Now = s.Now.Add(time.Duration(r.IntN(10)) * time.Second)
		later.Allocated = s.Allocated + uint64(r.IntN(int(p.MaxEncryptions-s.Allocated)+1))
		after, err := p.Evaluate(later)
		if err != nil {
			return false
		}
		if after.Action < before.Action {
			t.Logf("%+v: %+v gives %v, then %+v gives %v", p, s, before.Action, later, after.Action)
			return false
		}
		if before.Action == managed.RotationContinue && before.ExpiresAt.Sub(s.Now) <= p.PrepareWithin {
			t.Logf("%+v %+v: continue within the preparation time", p, s)
			return false
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 20000}); err != nil {
		t.Fatal(err)
	}
}

// RotationStop means two different things for a writer. Once every slot was
// handed out the allocator grants no more, but the writer spends the block
// it holds. From the deadline on the Engine refuses although slots are left.
func TestRotationStopAndTheEngine(t *testing.T) {
	build := func(limit uint64) (*managed.Engine, *fakeAllocator, *fakeClock, managed.RotationPolicy) {
		p := managed.RotationPolicy{MaxAge: 90 * day, MaxEncryptions: limit, PrepareWithin: 7 * day, TargetGenerations: 3}
		current, err := p.Generation("pii", "k1", 1, activated)
		if err != nil {
			t.Fatal(err)
		}
		a := newAllocator(map[string]uint64{"k1": limit})
		b, clock := newBudget(t, a, 10, 0)
		e, err := managed.NewEngineWithClock(ctx, managed.EngineConfig{
			NoMinRevisions: true, Unbound: reseal.AllowUnbound,
			Store: newStore(state("pii", 1, current)), Keys: engineKeys, Consume: b.Consume, KeyNames: []string{"pii"},
			LeaseDuration: lease, LoadTimeout: loadTimeout,
		}, clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		return e, a, clock, p
	}

	// Limit 10, block 10: the first encryption hands out every slot.
	e, a, clock, p := build(10)
	mustEncrypt(t, e, email, "1")
	d := evaluate(t, p, managed.RotationState{ActivatedAt: activated, Now: clock.Now(), Allocated: a.Allocated("k1"), Generations: 1})
	if d.Action != managed.RotationStop || !reflect.DeepEqual(d.Reasons, []managed.RotationReason{managed.RotationUsageReached}) || d.RemainingSlots != 0 || d.ExhaustedIn != 0 {
		t.Fatalf("%+v", d)
	}
	for i := 2; i <= 10; i++ {
		mustEncrypt(t, e, email, "reserved")
	}
	if _, err := e.Encrypt(ctx, email, []byte("11")); !errors.Is(err, reseal.ErrUsageDenied) {
		t.Fatalf("encryption 11: %v", err)
	}
	if a.Allocated("k1") != 10 {
		t.Fatalf("allocated %d", a.Allocated("k1"))
	}

	// Limit 100: at the deadline nine reserved slots are left and unusable.
	e, a, clock, p = build(100)
	ct := mustEncrypt(t, e, email, "before")
	clock.Advance(activated.Add(90 * day).Sub(clock.Now()))
	refresh(t, e)
	d = evaluate(t, p, managed.RotationState{ActivatedAt: activated, Now: clock.Now(), Allocated: a.Allocated("k1"), Generations: 1})
	if d.Action != managed.RotationStop || !reflect.DeepEqual(d.Reasons, []managed.RotationReason{managed.RotationAgeReached}) || d.RemainingSlots != 90 {
		t.Fatalf("%+v", d)
	}
	if _, err := e.Encrypt(ctx, email, []byte("after")); !errors.Is(err, reseal.ErrEncryptionExpired) {
		t.Fatalf("after the deadline: %v", err)
	}
	mustDecrypt(t, e, email, ct, "before")
	if a.Allocated("k1") != 10 {
		t.Fatalf("allocated %d", a.Allocated("k1"))
	}
}

// A policy of scheme 0x02 may declare no limit. Then only the deadline is
// judged, whatever the records of the usage say, and its generation is a
// row that needs no Consume.
func TestRotationWithoutALimit(t *testing.T) {
	p := managed.RotationPolicy{Scheme: reseal.SchemeXAES256GCM, MaxAge: 90 * day, PrepareWithin: 7 * day, TargetGenerations: 3}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	expires := activated.Add(90 * day)
	for name, tc := range map[string]struct {
		s       managed.RotationState
		action  managed.RotationAction
		reasons []managed.RotationReason
	}{
		"new":                {managed.RotationState{Now: activated}, managed.RotationContinue, nil},
		"any usage":          {managed.RotationState{Now: activated.Add(day), Allocated: math.MaxUint64, PeakRate: math.Inf(1)}, managed.RotationContinue, nil},
		"a rate not read":    {managed.RotationState{Now: activated.Add(day), PeakRate: math.NaN()}, managed.RotationContinue, nil},
		"just before near":   {managed.RotationState{Now: expires.Add(-7*day - 1), Allocated: 1 << 40, PeakRate: 1e9}, managed.RotationContinue, nil},
		"deadline near":      {managed.RotationState{Now: expires.Add(-7 * day), Allocated: 1 << 40, PeakRate: 1e9}, managed.RotationPrepare, []managed.RotationReason{managed.RotationAgeNear}},
		"just before":        {managed.RotationState{Now: expires.Add(-1)}, managed.RotationPrepare, []managed.RotationReason{managed.RotationAgeNear}},
		"deadline reached":   {managed.RotationState{Now: expires, Allocated: 1 << 40}, managed.RotationStop, []managed.RotationReason{managed.RotationAgeReached}},
		"after the deadline": {managed.RotationState{Now: expires.Add(day)}, managed.RotationStop, []managed.RotationReason{managed.RotationAgeReached}},
	} {
		s := tc.s
		s.ActivatedAt, s.Generations = activated, 1
		d := evaluate(t, p, s)
		if d.Action != tc.action || !reflect.DeepEqual(d.Reasons, tc.reasons) {
			t.Errorf("%s: %v %v, want %v %v", name, d.Action, d.Reasons, tc.action, tc.reasons)
		}
		if d.RemainingSlots != math.MaxUint64 || d.ExhaustedIn != time.Duration(math.MaxInt64) || !d.ExpiresAt.Equal(expires) {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// The other rules of a state still hold.
	if _, err := p.Evaluate(managed.RotationState{ActivatedAt: activated, Now: activated}); !errors.Is(err, managed.ErrInvalidState) {
		t.Fatalf("no generation: %v", err)
	}
	if d := evaluate(t, p, managed.RotationState{ActivatedAt: activated, Now: activated, Generations: 4}); !d.MigrationDue {
		t.Fatal("more generations than the target")
	}

	meta, err := p.Generation("pii", "x7", 7, activated)
	want := reseal.KeyMetadata{KeyName: "pii", KeyID: "x7", Version: 7, Scheme: reseal.SchemeXAES256GCM, CanEncrypt: true, CanDecrypt: true, ExpiresAt: expires}
	if err != nil || meta != want {
		t.Fatalf("%+v, %v", meta, err)
	}
	if _, err := reseal.NewStatic(reseal.StaticConfig{Unbound: reseal.AllowUnbound, Metadata: []reseal.KeyMetadata{meta}, Keys: engineKeys}); err != nil {
		t.Fatal(err)
	}

	// With a limit, a policy of scheme 0x02 judges the usage like any other.
	p.MaxEncryptions = 100
	d := evaluate(t, p, managed.RotationState{ActivatedAt: activated, Now: activated, Allocated: 100, Generations: 1})
	if d.Action != managed.RotationStop || !reflect.DeepEqual(d.Reasons, []managed.RotationReason{managed.RotationUsageReached}) || d.RemainingSlots != 0 {
		t.Fatalf("%+v", d)
	}
	if _, err := p.Evaluate(managed.RotationState{ActivatedAt: activated, Now: activated, Allocated: 101, Generations: 1}); !errors.Is(err, managed.ErrInvalidState) {
		t.Fatalf("over the limit: %v", err)
	}
	if meta, err := p.Generation("pii", "x7", 7, activated); err != nil || meta.MaxEncryptions != 100 || meta.Scheme != reseal.SchemeXAES256GCM {
		t.Fatalf("%+v, %v", meta, err)
	}
}
