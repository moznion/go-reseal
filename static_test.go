package reseal_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
)

func TestNewStaticValidation(t *testing.T) {
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	with := func(m reseal.KeyMetadata, f func(*reseal.KeyMetadata)) reseal.KeyMetadata {
		f(&m)
		return m
	}
	long := strings.Repeat("a", 65535)

	invalid := map[string]reseal.StaticConfig{
		"empty ledger":       {Keys: keys},
		"nil keys":           {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1)}},
		"empty key name":     {Metadata: []reseal.KeyMetadata{rw("", "k1", 1)}, Keys: keys},
		"long key name":      {Metadata: []reseal.KeyMetadata{rw(long+"a", "k1", 1)}, Keys: keys},
		"non UTF-8 key name": {Metadata: []reseal.KeyMetadata{rw("bad\xff", "k1", 1)}, Keys: keys},
		"empty key ID":       {Metadata: []reseal.KeyMetadata{rw("pii", "", 1)}, Keys: keys},
		"version 0":          {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 0)}, Keys: keys},
		"duplicate row":      {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1), ro("pii", "k1", 1)}, Keys: keys},
		"duplicate version":  {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1), ro("pii", "k2", 1)}, Keys: keys},
		"key ID reused":      {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1), ro("pii", "k1", 2)}, Keys: keys},
		"two writers":        {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1), rw("pii", "k2", 2)}, Keys: keys},
		"unknown status":     {Metadata: []reseal.KeyMetadata{with(rw("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.Status = reseal.KeyCurrent + 1 })}, Keys: keys},
		"negative status":    {Metadata: []reseal.KeyMetadata{with(rw("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.Status = -1 })}, Keys: keys},
		"no deadline":        {Metadata: []reseal.KeyMetadata{with(rw("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.ExpiresAt = time.Time{} })}, Keys: keys},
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
		"deadline in the past":      {Metadata: []reseal.KeyMetadata{with(rw("pii", "k1", 1), func(m *reseal.KeyMetadata) { m.ExpiresAt = t0.AddDate(-20, 0, 0) })}, Keys: keys},
		"alias across key sets":     {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1), rw("pii2", "k1", 7)}, Keys: keys},
		"two generations":           {Metadata: []reseal.KeyMetadata{ro("pii", "k1", 1), rw("pii", "k2", 2)}, Keys: keys},
		"current is not the latest": {Metadata: []reseal.KeyMetadata{rw("pii", "k1", 1), ro("pii", "k2", 2)}, Keys: keys},
		"disabled generation":       {Metadata: []reseal.KeyMetadata{{KeyName: "pii", KeyID: "k1", Version: 1}}, Keys: keys},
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
	rows := []reseal.KeyMetadata{ro("pii", "k1", 1), rw("pii", "k2", 2)}
	cfg := reseal.StaticConfig{Metadata: rows, Keys: keys}
	clock := newClock()
	e, err := reseal.NewStaticWithClock(cfg, clock.Now)
	noErr(t, err)
	old := mustEngine(t, clock, keys, rw("pii", "k1", 1))
	v1, err := unboundtest.Encrypt(ctx, old, emailScope, []byte("v1"))
	noErr(t, err)

	rows[0] = rw("pii", "k1", 1)
	rows[0].Status = reseal.KeyDisabled
	rows[1] = reseal.KeyMetadata{KeyName: "other", KeyID: "k1", Version: 9}
	cfg.Metadata[0].KeyID = "k2"

	ct, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("v2"))
	noErr(t, err)
	if generationOf(ct) != 2 {
		t.Fatalf("generation %d, want 2", generationOf(ct))
	}
	pt, err := unboundtest.Decrypt(ctx, e, emailScope, v1)
	noErr(t, err)
	if string(pt) != "v1" {
		t.Fatalf("got %q", pt)
	}
}

func TestReadOnly(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"k1": 1})
	clock := newClock()
	writer := mustEngine(t, clock, keys, rw("pii", "k1", 1))
	ct, err := unboundtest.Encrypt(ctx, writer, emailScope, []byte("value"))
	noErr(t, err)
	before := keys.TotalCalls()

	reader := mustEngine(t, clock, keys, ro("pii", "k1", 1))
	c, err := reader.ForUnbound(emailScope)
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
	blocked := mustEngine(t, clock, keys, reseal.KeyMetadata{KeyName: "pii", KeyID: "k1", Version: 1})
	_, err = unboundtest.Decrypt(ctx, blocked, emailScope, ct)
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if got := keys.TotalCalls() - before; got != 3 {
		t.Fatalf("%d keys resolved, want 3: one for each value that was opened", got)
	}
}

// Old key encrypts, both read, re-encrypt to the new key, then only the new
// key is needed. Each step runs on its own Engine, as separate deployments.
func TestGenerationSwitch(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	allKeys := keysOf(map[string]byte{"k1": 1, "k2": 2})

	oldWriter := mustEngine(t, clock, keysOf(map[string]byte{"k1": 1}), rw("pii", "k1", 1))
	// Readers receive the new key before the write generation changes.
	oldWriterNewReader := mustEngine(t, clock, allKeys, rw("pii", "k1", 1), ro("pii", "k2", 2))
	newWriter := mustEngine(t, clock, allKeys, ro("pii", "k1", 1), rw("pii", "k2", 2))
	newOnlyKeys := keysOf(map[string]byte{"k2": 2})
	newOnly := mustEngine(t, clock, newOnlyKeys, rw("pii", "k2", 2))

	oldCipher, err := oldWriter.ForUnbound(emailScope)
	noErr(t, err)
	v1, err := oldCipher.Encrypt(ctx, []byte("alice"))
	noErr(t, err)
	if generationOf(v1) != 1 {
		t.Fatalf("generation %d, want 1", generationOf(v1))
	}

	// Generations 1 and 2 coexist.
	v2, err := unboundtest.Encrypt(ctx, newWriter, emailScope, []byte("bob"))
	noErr(t, err)
	if generationOf(v2) != 2 {
		t.Fatalf("generation %d, want 2", generationOf(v2))
	}
	for _, e := range []*reseal.Engine{oldWriterNewReader, newWriter} {
		for ct, want := range map[string]string{string(v1): "alice", string(v2): "bob"} {
			pt, err := unboundtest.Decrypt(ctx, e, emailScope, []byte(ct))
			noErr(t, err)
			if string(pt) != want {
				t.Fatalf("got %q, want %q", pt, want)
			}
		}
	}
	// A process that has not received the new key fails closed.
	_, err = unboundtest.Decrypt(ctx, oldWriter, emailScope, v2)
	wantErr(t, err, reseal.ErrKeyUnavailable)

	need, err := unboundtest.NeedsRotation(ctx, newWriter, emailScope, v1)
	noErr(t, err)
	if !need {
		t.Fatal("generation 1 should need rotation")
	}
	need, err = unboundtest.NeedsRotation(ctx, newWriter, emailScope, v2)
	noErr(t, err)
	if need {
		t.Fatal("generation 2 should not need rotation")
	}
	// Before the switch the roles are reversed.
	need, err = unboundtest.NeedsRotation(ctx, oldWriterNewReader, emailScope, v2)
	noErr(t, err)
	if !need {
		t.Fatal("a generation other than the current one is a candidate")
	}

	// The new writer never seals with the old key: it resolves each key once.
	k1Before, k2Before := allKeys.Calls("k1"), allKeys.Calls("k2")
	moved, err := unboundtest.Reencrypt(ctx, newWriter, emailScope, v1)
	noErr(t, err)
	if generationOf(moved) != 2 {
		t.Fatalf("generation %d, want 2", generationOf(moved))
	}
	if allKeys.Calls("k1") != k1Before+1 || allKeys.Calls("k2") != k2Before+1 {
		t.Fatal("Reencrypt must open with the old key and seal with the new one")
	}

	// Re-encrypting a current value authenticates it and uses a new nonce.
	again, err := unboundtest.Reencrypt(ctx, newWriter, emailScope, moved)
	noErr(t, err)
	if bytes.Equal(again, moved) || generationOf(again) != 2 {
		t.Fatal("Reencrypt must seal again with a fresh nonce")
	}
	forged := bytes.Clone(moved)
	forged[len(forged)-1] ^= 0x80
	need, err = unboundtest.NeedsRotation(ctx, newWriter, emailScope, forged)
	noErr(t, err)
	if need {
		t.Fatal("forged value looks current to NeedsRotation by design")
	}
	before := allKeys.TotalCalls()
	out, err := unboundtest.Reencrypt(ctx, newWriter, emailScope, forged)
	wantErr(t, err, reseal.ErrAuthenticationFailed)
	if out != nil || allKeys.TotalCalls() != before+1 {
		t.Fatal("a forged current value must be rejected before the sealing key is resolved")
	}

	// After re-encryption the old key is no longer needed.
	for _, ct := range [][]byte{moved, again, v2} {
		_, err := unboundtest.Decrypt(ctx, newOnly, emailScope, ct)
		noErr(t, err)
	}
	pt, err := unboundtest.Decrypt(ctx, newOnly, emailScope, moved)
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("got %q", pt)
	}
	if newOnlyKeys.Calls("k1") != 0 {
		t.Fatal("old key was requested")
	}
	_, err = unboundtest.Decrypt(ctx, newOnly, emailScope, v1)
	wantErr(t, err, reseal.ErrKeyUnavailable)
	_, err = unboundtest.NeedsRotation(ctx, newOnly, emailScope, v1)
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
	archived := unhex(t, fixedCiphertextHex)
	keys := keysOf(map[string]byte{"k2": 2})
	keys.keys["archived"] = fixedKey()
	restore := mustEngine(t, newClock(), keys, ro("pii", "archived", 256), rw("pii", "k2", 257))
	moved, err := unboundtest.Reencrypt(ctx, restore, emailScope, archived)
	noErr(t, err)
	service := mustEngine(t, newClock(), keysOf(map[string]byte{"k2": 2}), ro("pii", "k2", 257))
	pt, err := unboundtest.Decrypt(ctx, service, emailScope, moved)
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("got %q", pt)
	}
}
