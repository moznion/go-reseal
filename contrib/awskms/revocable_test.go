package awskms_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/contrib/awskms"
)

// The function of ResolveRevocable reports true while the Provider would
// answer with the key from its cache, and false for good after that.
func TestRevocableKey(t *testing.T) {
	ctx := context.Background()
	for name, end := range map[string]func(x *fixture){
		"the period ended":      func(x *fixture) { x.clock.add(time.Nanosecond) },
		"Purge":                 func(x *fixture) { x.p.Purge() },
		"Forget":                func(x *fixture) { x.p.Forget("k1") },
		"Forget of another key": func(x *fixture) { x.p.Forget("k2") },
	} {
		x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = time.Minute }, "k1", "k2")
		key, usable, err := x.p.ResolveRevocable(ctx, "k1")
		if err != nil || key != x.key("k1") {
			t.Fatalf("%s: %v", name, err)
		}
		x.clock.add(time.Minute - time.Nanosecond)
		// A key from the cache has the period of the cached one.
		_, cached, err := x.p.ResolveRevocable(ctx, "k1")
		if err != nil || x.kms.calls() != 1 {
			t.Fatalf("%s: %v, %d requests", name, err, x.kms.calls())
		}
		if !usable() || !cached() {
			t.Fatalf("%s: not usable within the period", name)
		}
		end(x)
		if usable() || cached() {
			t.Fatalf("%s: still usable", name)
		}
		// A key that is resolved again does not bring the old one back.
		if _, again, err := x.p.ResolveRevocable(ctx, "k1"); err != nil || !again() || usable() {
			t.Fatalf("%s: after another request: %v", name, err)
		}
	}
	if _, usable, err := newFixture(t, nil).p.ResolveRevocable(ctx, "unknown"); usable != nil || !errors.Is(err, awskms.ErrUnavailable) {
		t.Fatalf("an unknown key: %v", err)
	}
}

// The key of a request that a Purge overtook reaches its caller, but is not
// usable for a seal.
func TestRevocableKeyOfAPurgedRequest(t *testing.T) {
	x := newFixture(t, nil, "k1")
	x.kms.entered, x.kms.release = make(chan struct{}), make(chan struct{})
	done := make(chan func() bool, 1)
	go func() {
		_, usable, err := x.p.ResolveRevocable(context.Background(), "k1")
		if err != nil {
			t.Error(err)
		}
		done <- usable
	}()
	<-x.kms.entered
	x.p.Purge()
	close(x.kms.release)
	if usable := <-done; usable == nil || usable() {
		t.Fatal("the key of a purged request is usable")
	}
}

// Without a cache a key is usable for UseWithin after its request, and
// until Purge or Forget.
func TestRevocableKeyWithoutACache(t *testing.T) {
	x := newFixture(t, func(c *awskms.Config) { c.CacheDuration, c.UseWithin = -1, time.Minute }, "k1")
	_, usable, err := x.p.ResolveRevocable(context.Background(), "k1")
	if err != nil {
		t.Fatal(err)
	}
	x.clock.add(time.Minute - time.Millisecond)
	if !usable() {
		t.Fatal("not usable within the period")
	}
	_, purged, err := x.p.ResolveRevocable(context.Background(), "k1")
	if err != nil {
		t.Fatal(err)
	}
	x.clock.add(time.Millisecond)
	if usable() {
		t.Fatal("usable after the period")
	}
	if !purged() {
		t.Fatal("the key of a later request is not usable")
	}
	x.p.Purge()
	if purged() {
		t.Fatal("usable after Purge")
	}
	// With a cache UseWithin is not the period.
	y := newFixture(t, func(c *awskms.Config) { c.CacheDuration, c.UseWithin = time.Hour, time.Second }, "k1")
	_, cached, err := y.p.ResolveRevocable(context.Background(), "k1")
	if err != nil {
		t.Fatal(err)
	}
	y.clock.add(time.Minute)
	if !cached() {
		t.Fatal("UseWithin ended the period of a cached key")
	}
}

// Without a cache, an encryption that waits for its usage slot beyond
// UseWithin is not sealed with the key from before the wait.
func TestEngineDoesNotSealAfterUseWithin(t *testing.T) {
	scope := reseal.Scope{ID: "purpose", KeyName: "pii"}
	for name, disabled := range map[string]bool{"KMS key disabled": true, "KMS key enabled": false} {
		x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = -1 }, "k1")
		slots := 0
		e, err := reseal.NewStatic(reseal.StaticConfig{
			Unbound:  reseal.AllowUnbound,
			Metadata: []reseal.KeyMetadata{{KeyName: "pii", Version: 1, KeyID: "k1", CanEncrypt: true, CanDecrypt: true, MaxEncryptions: 20, ExpiresAt: time.Now().Add(time.Hour)}},
			Keys:     x.p,
			Consume: func(context.Context, reseal.UsageRequest) error {
				if slots++; slots == 1 {
					if disabled {
						x.kms.set(func() { x.kms.fail = errors.New("DisabledException") })
					}
					x.clock.add(awskms.DefaultUseWithin)
				}
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		out, err := e.Encrypt(context.Background(), scope, []byte("test"))
		if disabled {
			if !errors.Is(err, reseal.ErrKeyUnavailable) || out != nil || slots != 1 {
				t.Fatalf("%s: %v, %d slots", name, err, slots)
			}
			continue
		}
		if err != nil || slots != 2 || x.kms.calls() != 2 {
			t.Fatalf("%s: %v, %d slots, %d requests", name, err, slots, x.kms.calls())
		}
	}
}

// An encryption that waits for its usage slot beyond the cache period is
// not sealed with the key from before the wait: the Engine asks KMS again,
// and fails when KMS no longer allows the key.
func TestEngineDoesNotSealAfterTheCachePeriod(t *testing.T) {
	scope := reseal.Scope{ID: "purpose", KeyName: "pii"}
	for name, disabled := range map[string]bool{"KMS key disabled": true, "KMS key enabled": false} {
		x := newFixture(t, func(c *awskms.Config) { c.CacheDuration = time.Minute }, "k1")
		slots := 0
		e, err := reseal.NewStatic(reseal.StaticConfig{
			Unbound:  reseal.AllowUnbound,
			Metadata: []reseal.KeyMetadata{{KeyName: "pii", Version: 1, KeyID: "k1", CanEncrypt: true, CanDecrypt: true, MaxEncryptions: 20, ExpiresAt: time.Now().Add(time.Hour)}},
			Keys:     x.p,
			Consume: func(context.Context, reseal.UsageRequest) error {
				if slots++; slots == 1 {
					if disabled {
						x.kms.set(func() { x.kms.fail = errors.New("DisabledException") })
					}
					x.clock.add(2 * time.Minute)
				}
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		out, err := e.Encrypt(context.Background(), scope, []byte("test"))
		if disabled {
			if !errors.Is(err, reseal.ErrKeyUnavailable) || out != nil || slots != 1 {
				t.Fatalf("%s: %v, %d slots", name, err, slots)
			}
			continue
		}
		// KMS still allows the key: the second attempt seals with the
		// key of a new request.
		if err != nil || slots != 2 || x.kms.calls() != 2 {
			t.Fatalf("%s: %v, %d slots, %d requests", name, err, slots, x.kms.calls())
		}
		if pt, err := e.Decrypt(context.Background(), scope, out); err != nil || string(pt) != "test" {
			t.Fatalf("%s: %q, %v", name, pt, err)
		}
	}
}
