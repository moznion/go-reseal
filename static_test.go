package reseal_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
)

func TestNewStaticValidation(t *testing.T) {
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	consume := budgetOf(nil).Consume
	with := func(m reseal.KeyMetadata, f func(*reseal.KeyMetadata)) reseal.KeyMetadata {
		f(&m)
		return m
	}
	long := strings.Repeat("a", 65535)

	invalid := map[string]reseal.StaticConfig{
		"empty ledger":       {Keys: keys, Consume: consume},
		"nil keys":           {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1)}, Consume: consume},
		"empty key name":     {Metadata: []reseal.KeyMetadata{rw("", "k1", 1)}, Keys: keys, Consume: consume},
		"long key name":      {Metadata: []reseal.KeyMetadata{rw(long+"a", "k1", 1)}, Keys: keys, Consume: consume},
		"non UTF-8 key name": {Metadata: []reseal.KeyMetadata{rw("bad\xff", "k1", 1)}, Keys: keys, Consume: consume},
		"empty key ID":       {Metadata: []reseal.KeyMetadata{rw("pii", "", 1)}, Keys: keys, Consume: consume},
		"version 0":          {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 0)}, Keys: keys},
		"duplicate row":      {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1), ro("pii", "k1", 1)}, Keys: keys},
		"duplicate version":  {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1), ro("pii", "k2", 1)}, Keys: keys},
		"key ID reused":      {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1), ro("pii", "k1", 2)}, Keys: keys},
		"two writers":        {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1), rw("pii", "k2", 2)}, Keys: keys, Consume: consume},
		"write without read": {Metadata: []reseal.KeyMetadata{with(rw("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.CanDecrypt = false })}, Keys: keys, Consume: consume},
		"no deadline":        {Metadata: []reseal.KeyMetadata{with(rw("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.ExpiresAt = time.Time{} })}, Keys: keys, Consume: consume},
		"max above 2^32":     {Metadata: []reseal.KeyMetadata{with(rw("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.MaxEncryptions = 1<<32 + 1 })}, Keys: keys, Consume: consume},
		"max above 2^32, ro": {Metadata: []reseal.KeyMetadata{with(ro("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.MaxEncryptions = 1<<32 + 1 })}, Keys: keys},
		"max differs, alias": {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1), with(rw("pii2", "k1", 1), func(m *reseal.KeyMetadata) { m.MaxEncryptions = 5 })}, Keys: keys, Consume: consume},
		"max differs, ro":    {Metadata: []reseal.KeyMetadata{with(ro("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.MaxEncryptions = 5 }), rw("pii2", "k1", 1)}, Keys: keys, Consume: consume},
		"max on one alias":   {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1), unlimited("pii2", "k1", 1)}, Keys: keys, Consume: consume},
		"no max, then a max": {Metadata: []reseal.KeyMetadata{unlimited("pii2", "k1", 1), rw("pii", "k1", 1)}, Keys: keys, Consume: consume},
		"max on ro alias":    {Metadata: []reseal.KeyMetadata{unlimited("pii", "k1", 1), with(ro("pii2", "k1", 1), func(m *reseal.KeyMetadata) { m.MaxEncryptions = 5 })}, Keys: keys, Consume: consume},
		"no consume":         {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1)}, Keys: keys},
		"no consume, mixed":  {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1), rw("other", "k2", 1)}, Keys: keys},
	}
	for name, cfg := range invalid {
		t.Run(name, func(t *testing.T) {
			e, err := reseal.NewStatic(cfg)
			wantErr(t, err, reseal.ErrInvalidConfig)
			if e != nil {
				t.Fatal("NewStatic returned an Engine with an error")
			}
		})
	}

	valid := map[string]reseal.StaticConfig{
		"read-only without consume": {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1)}, Keys: keys},
		"deadline in the past":      {Metadata: []reseal.KeyMetadata{with(rw("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.ExpiresAt = t0.AddDate(-20, 0, 0) })}, Keys: keys, Consume: consume},
		"alias across key sets":     {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1), rw("pii2", "k1", 7)}, Keys: keys, Consume: consume},
		"two generations":           {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1), rw("pii", "k2", 2)}, Keys: keys, Consume: consume},
		"current is not the latest": {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1), ro("pii", "k2", 2)}, Keys: keys, Consume: consume},
		"row without permissions":   {Metadata: []reseal.KeyMetadata{{KeyName: "pii", KeyID: "k1", Version: 1}}, Keys: keys},
		"smallest max":              {Metadata: []reseal.KeyMetadata{with(rw("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.MaxEncryptions = 1 })}, Keys: keys, Consume: consume},
		"max kept on retired row":   {Metadata: []reseal.KeyMetadata{with(ro("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.MaxEncryptions = 1 << 32 }), rw("pii", "k2", 2)}, Keys: keys, Consume: consume},
		"alias leaves max unset":    {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1), ro("pii2", "k1", 1)}, Keys: keys, Consume: consume},
		"max unset, alias first":    {Metadata: []reseal.KeyMetadata{ro("pii2", "k1", 1), rw("pii", "k1", 1)}, Keys: keys, Consume: consume},
		"no alias has a max":        {Metadata: []reseal.KeyMetadata{unlimited("pii", "k1", 1), unlimited("pii2", "k1", 1), ro("pii3", "k1", 1)}, Keys: keys},
		"longest names":             {Metadata: []reseal.KeyMetadata{ro(long, "k1", 0xFFFFFFFF)}, Keys: keys},
	}
	for name, cfg := range valid {
		t.Run(name, func(t *testing.T) {
			_, err := reseal.NewStatic(cfg)
			noErr(t, err)
		})
	}
	if keys.TotalCalls() != 0 {
		t.Fatal("NewStatic resolved keys")
	}
}

// Changing the caller's ledger after construction changes nothing.
func TestLedgerIsCopied(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	budget := budgetOf(map[string]int{"k1": 10, "k2": 10})
	rows := []reseal.KeyMetadata{ro("pii", "k1", 1), rw("pii", "k2", 2)}
	cfg := reseal.StaticConfig{Unbound: reseal.AllowUnbound, Metadata: rows, Keys: keys, Consume: budget.Consume}
	clock := newClock()
	e, err := reseal.NewStaticWithClock(cfg, clock.Now)
	noErr(t, err)
	old := mustEngine(t, clock, keys, budget, rw("pii", "k1", 1))
	v1, err := old.Encrypt(ctx, emailScope, []byte("v1"))
	noErr(t, err)

	rows[0] = rw("pii", "k1", 1)
	rows[0].CanDecrypt = false
	rows[1] = reseal.KeyMetadata{KeyName: "other", KeyID: "k1", Version: 9}
	cfg.Metadata[0].KeyID = "k2"

	ct, err := e.Encrypt(ctx, emailScope, []byte("v2"))
	noErr(t, err)
	if generationOf(ct) != 2 {
		t.Fatalf("generation %d, want 2", generationOf(ct))
	}
	pt, err := e.Decrypt(ctx, emailScope, v1)
	noErr(t, err)
	if string(pt) != "v1" {
		t.Fatalf("got %q", pt)
	}
	if budget.Consumed("k2") != 1 || budget.Consumed("k1") != 1 {
		t.Fatalf("consumed k1=%d k2=%d", budget.Consumed("k1"), budget.Consumed("k2"))
	}
}

func TestReadOnly(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"k1": 1})
	budget := budgetOf(map[string]int{"k1": 10})
	clock := newClock()
	writer := mustEngine(t, clock, keys, budget, rw("pii", "k1", 1))
	ct, err := writer.Encrypt(ctx, emailScope, []byte("value"))
	noErr(t, err)
	before := budget.Calls()

	reader := mustEngine(t, clock, keys, nil, ro("pii", "k1", 1))
	c, err := reader.For(emailScope)
	noErr(t, err)
	pt, err := c.Decrypt(ctx, ct)
	noErr(t, err)
	if string(pt) != "value" {
		t.Fatalf("got %q", pt)
	}
	out, err := c.Encrypt(ctx, []byte("x"))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	out, err = c.Reencrypt(ctx, ct)
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}
	_, err = c.NeedsRotation(ctx, ct)
	wantErr(t, err, reseal.ErrKeyUnavailable)
	// A tampered value is still reported as such by a read-only Reencrypt.
	mod := bytes.Clone(ct)
	mod[len(mod)-1] ^= 1
	_, err = c.Reencrypt(ctx, mod)
	wantErr(t, err, reseal.ErrAuthenticationFailed)

	// A row that does not allow decryption is unavailable.
	blocked := mustEngine(t, clock, keys, nil, reseal.KeyMetadata{KeyName: "pii", KeyID: "k1", Version: 1})
	_, err = blocked.Decrypt(ctx, emailScope, ct)
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if budget.Calls() != before {
		t.Fatal("read-only operations consumed budget")
	}
}

// Old key encrypts, both read, re-encrypt to the new key, then only the new
// key is needed. Each step runs on its own Engine, as separate deployments.
func TestGenerationSwitch(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	allKeys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	budget := budgetOf(map[string]int{"k1": 10, "k2": 10})

	oldWriter := mustEngine(t, clock, keysOf(map[string]byte{"k1": 1}), budget, rw("pii", "k1", 1))
	// Readers receive the new key before the write generation changes.
	oldWriterNewReader := mustEngine(t, clock, allKeys, budget, rw("pii", "k1", 1), ro("pii", "k2", 2))
	newWriter := mustEngine(t, clock, allKeys, budget, ro("pii", "k1", 1), rw("pii", "k2", 2))
	newOnlyKeys := keysOf(map[string]byte{"k2": 2})
	newOnly := mustEngine(t, clock, newOnlyKeys, budget, rw("pii", "k2", 2))

	oldCipher, err := oldWriter.For(emailScope)
	noErr(t, err)
	v1, err := oldCipher.Encrypt(ctx, []byte("alice"))
	noErr(t, err)
	if generationOf(v1) != 1 {
		t.Fatalf("generation %d, want 1", generationOf(v1))
	}

	// Generations 1 and 2 coexist.
	v2, err := newWriter.Encrypt(ctx, emailScope, []byte("bob"))
	noErr(t, err)
	if generationOf(v2) != 2 {
		t.Fatalf("generation %d, want 2", generationOf(v2))
	}
	for _, e := range []*reseal.Engine{oldWriterNewReader, newWriter} {
		for ct, want := range map[string]string{string(v1): "alice", string(v2): "bob"} {
			pt, err := e.Decrypt(ctx, emailScope, []byte(ct))
			noErr(t, err)
			if string(pt) != want {
				t.Fatalf("got %q, want %q", pt, want)
			}
		}
	}
	// A process that has not received the new key fails closed.
	_, err = oldWriter.Decrypt(ctx, emailScope, v2)
	wantErr(t, err, reseal.ErrKeyUnavailable)

	need, err := newWriter.NeedsRotation(ctx, emailScope, v1)
	noErr(t, err)
	if !need {
		t.Fatal("generation 1 should need rotation")
	}
	need, err = newWriter.NeedsRotation(ctx, emailScope, v2)
	noErr(t, err)
	if need {
		t.Fatal("generation 2 should not need rotation")
	}
	// Before the switch the roles are reversed.
	need, err = oldWriterNewReader.NeedsRotation(ctx, emailScope, v2)
	noErr(t, err)
	if !need {
		t.Fatal("a generation other than the current one is a candidate")
	}

	// The new writer never seals with the old key.
	k1Before := budget.Consumed("k1")
	moved, err := newWriter.Reencrypt(ctx, emailScope, v1)
	noErr(t, err)
	if generationOf(moved) != 2 {
		t.Fatalf("generation %d, want 2", generationOf(moved))
	}
	if budget.Consumed("k1") != k1Before {
		t.Fatal("old key was used to encrypt after the switch")
	}

	// Re-encrypting a current value authenticates it and uses a new nonce.
	again, err := newWriter.Reencrypt(ctx, emailScope, moved)
	noErr(t, err)
	if bytes.Equal(again, moved) || generationOf(again) != 2 {
		t.Fatal("Reencrypt must seal again with a fresh nonce")
	}
	forged := bytes.Clone(moved)
	forged[len(forged)-1] ^= 0x80
	need, err = newWriter.NeedsRotation(ctx, emailScope, forged)
	noErr(t, err)
	if need {
		t.Fatal("forged value looks current to NeedsRotation by design")
	}
	consumedBefore := budget.Calls()
	out, err := newWriter.Reencrypt(ctx, emailScope, forged)
	wantErr(t, err, reseal.ErrAuthenticationFailed)
	if out != nil || budget.Calls() != consumedBefore {
		t.Fatal("forged current value must be rejected without consuming budget")
	}

	// After re-encryption the old key is no longer needed.
	for _, ct := range [][]byte{moved, again, v2} {
		_, err := newOnly.Decrypt(ctx, emailScope, ct)
		noErr(t, err)
	}
	pt, err := newOnly.Decrypt(ctx, emailScope, moved)
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("got %q", pt)
	}
	if newOnlyKeys.Calls("k1") != 0 {
		t.Fatal("old key was requested")
	}
	_, err = newOnly.Decrypt(ctx, emailScope, v1)
	wantErr(t, err, reseal.ErrKeyUnavailable)
	_, err = newOnly.NeedsRotation(ctx, emailScope, v1)
	wantErr(t, err, reseal.ErrKeyUnavailable)

	// A Cipher bound before the switch keeps using its own Engine.
	stale, err := oldCipher.Encrypt(ctx, []byte("late"))
	noErr(t, err)
	if generationOf(stale) != 1 {
		t.Fatalf("generation %d, want 1", generationOf(stale))
	}
}

// Restore drill: an Engine rebuilt from the archived ledger and the archived
// key reads an archived value and moves it to the current generation.
func TestRestoreFromArchivedLedger(t *testing.T) {
	ctx := context.Background()
	archived := unhex(t, specCiphertextHex)
	keys := keysOf(map[string]byte{"archive-zero": 0, "k2": 2})
	budget := budgetOf(map[string]int{"k2": 1})
	restore := mustEngine(t, newClock(), keys, budget, ro("pii", "archive-zero", 1), rw("pii", "k2", 2))
	moved, err := restore.Reencrypt(ctx, emailScope, archived)
	noErr(t, err)
	service := mustEngine(t, newClock(), keysOf(map[string]byte{"k2": 2}), nil, ro("pii", "k2", 2))
	pt, err := service.Decrypt(ctx, emailScope, moved)
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("got %q", pt)
	}
}
