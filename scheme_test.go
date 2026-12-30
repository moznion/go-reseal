package reseal_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/moznion/go-reseal"
)

// xaes is a current generation of scheme 0x02 without a limit.
func xaes(name, keyID string, version uint32) reseal.KeyMetadata {
	return reseal.KeyMetadata{KeyName: name, KeyID: keyID, Version: version, Scheme: reseal.SchemeXAES256GCM, CanEncrypt: true, CanDecrypt: true, ExpiresAt: expiry}
}

// A generation of scheme 0x02 seals values with a 24-byte nonce that name
// the scheme in their header, and takes no usage slot when it declares no
// limit: its ledger needs no Consume at all.
func TestScheme2SealsWithoutUsageSlots(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"x1": 1})
	e, err := reseal.NewStaticWithClock(reseal.StaticConfig{Unbound: reseal.AllowUnbound, Metadata: []reseal.KeyMetadata{xaes("pii", "x1", 1)}, Keys: keys}, newClock().Now)
	noErr(t, err)
	for _, plaintext := range [][]byte{nil, []byte("alice"), bytes.Repeat([]byte{7}, 1<<20)} {
		ct, err := e.Encrypt(ctx, emailScope, plaintext)
		noErr(t, err)
		if len(ct) != len(plaintext)+46 || ct[0] != 1 || ct[1] != 2 || generationOf(ct) != 1 {
			t.Fatalf("%d bytes for %d, header %x", len(ct), len(plaintext), ct[:6])
		}
		pt, err := e.Decrypt(ctx, emailScope, ct)
		noErr(t, err)
		if !bytes.Equal(pt, plaintext) {
			t.Fatal("another plaintext")
		}
		_, err = e.Decrypt(ctx, reseal.Scope{ID: "other", KeyName: "pii"}, ct)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
	}
	_, err = e.Encrypt(ctx, emailScope, make([]byte, 1<<20+1))
	wantErr(t, err, reseal.ErrInvalidLength)
}

// With a limit, a generation of scheme 0x02 takes slots like any other.
func TestScheme2WithALimitTakesSlots(t *testing.T) {
	ctx := context.Background()
	row := xaes("pii", "x1", 1)
	row.MaxEncryptions = 2
	budget := budgetOf(map[string]int{"x1": 2})
	e := mustEngine(t, newClock(), keysOf(map[string]byte{"x1": 1}), budget, row)
	for range 2 {
		_, err := e.Encrypt(ctx, emailScope, []byte("v"))
		noErr(t, err)
	}
	_, err := e.Encrypt(ctx, emailScope, []byte("v"))
	wantErr(t, err, reseal.ErrUsageDenied)
	if budget.Calls() != 3 {
		t.Fatalf("%d Consume calls, want 3", budget.Calls())
	}
}

// Reencrypt moves a value from a generation of scheme 0x01 to the current
// one of scheme 0x02. A value is opened with the scheme of its generation
// only, and the key is not resolved for a value that names another one.
func TestSchemesOfOneKeySet(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"k1": 1, "x2": 2})
	budget := budgetOf(map[string]int{"k1": 10})
	old := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1))
	e := mustEngine(t, newClock(), keys, budget, ro("pii", "k1", 1), xaes("pii", "x2", 2))

	v1, err := old.Encrypt(ctx, emailScope, []byte("alice"))
	noErr(t, err)
	need, err := e.NeedsRotation(ctx, emailScope, v1)
	noErr(t, err)
	if !need {
		t.Fatal("a value of the old generation needs no rotation")
	}
	before := budget.Calls()
	v2, err := e.Reencrypt(ctx, emailScope, v1)
	noErr(t, err)
	if v2[1] != 2 || generationOf(v2) != 2 || budget.Calls() != before {
		t.Fatalf("header %x, %d Consume calls", v2[:6], budget.Calls()-before)
	}
	pt, err := e.Decrypt(ctx, emailScope, v2)
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("plaintext %q", pt)
	}

	// The header of each value with the scheme of the other generation.
	asScheme2 := append(bytes.Clone(v1), make([]byte, 12)...)
	asScheme2[1] = 2
	asScheme1 := bytes.Clone(v2)
	asScheme1[1] = 1
	for name, in := range map[string][]byte{"generation 1 as scheme 0x02": asScheme2, "generation 2 as scheme 0x01": asScheme1} {
		calls := keys.TotalCalls()
		out, err := e.Decrypt(ctx, emailScope, in)
		wantErr(t, err, reseal.ErrInvalidFormat)
		if out != nil || keys.TotalCalls() != calls {
			t.Fatalf("%s: partial result, or the key was resolved", name)
		}
	}
}

func TestSchemeValidation(t *testing.T) {
	consume := func(context.Context, reseal.UsageRequest) error { return nil }
	keys := keysOf(map[string]byte{"k": 1})
	limited := xaes("pii", "k", 1)
	limited.MaxEncryptions = 5
	explicit := rw("pii", "k", 1)
	explicit.Scheme = reseal.SchemeAES256GCM
	unknown := rw("pii", "k", 1)
	unknown.Scheme = 3
	noLimit := rw("pii", "k", 1)
	noLimit.MaxEncryptions = 0
	sameKeyOtherScheme := ro("audit", "k", 1)
	sameKeyOtherScheme.Scheme = reseal.SchemeXAES256GCM
	tooMany := xaes("pii", "k", 1)
	tooMany.MaxEncryptions = 1<<32 + 1
	for name, tc := range map[string]struct {
		rows    []reseal.KeyMetadata
		consume func(context.Context, reseal.UsageRequest) error
		problem string // empty: accepted
	}{
		"scheme 0x02 without a limit and without Consume": {[]reseal.KeyMetadata{xaes("pii", "k", 1)}, nil, ""},
		"scheme 0x02 with a limit":                        {[]reseal.KeyMetadata{limited}, consume, ""},
		"scheme 0x01 named":                               {[]reseal.KeyMetadata{explicit}, consume, ""},
		"one key, one scheme, two key sets":               {[]reseal.KeyMetadata{xaes("pii", "k", 1), sameKeyOtherScheme}, nil, ""},
		"scheme 0x02 with a limit, without Consume":       {[]reseal.KeyMetadata{limited}, nil, "requires consume"},
		"scheme 0x01 without a limit":                     {[]reseal.KeyMetadata{noLimit}, consume, "requires max encryptions"},
		"unknown scheme":                                  {[]reseal.KeyMetadata{unknown}, consume, "unknown scheme"},
		"one key, two schemes":                            {[]reseal.KeyMetadata{rw("pii", "k", 1), sameKeyOtherScheme}, consume, "scheme differs"},
		"one key, two schemes, the unnamed one later":     {[]reseal.KeyMetadata{sameKeyOtherScheme, rw("pii", "k", 1)}, consume, "scheme differs"},
		"scheme 0x02 above 2^32":                          {[]reseal.KeyMetadata{tooMany}, consume, "exceeds 2^32"},
	} {
		_, err := reseal.NewStatic(reseal.StaticConfig{Unbound: reseal.AllowUnbound, Metadata: tc.rows, Keys: keys, Consume: tc.consume})
		switch {
		case tc.problem == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.problem != "":
			wantErr(t, err, reseal.ErrInvalidConfig)
			if !strings.Contains(err.Error(), tc.problem) {
				t.Errorf("%s: %v, want %q", name, err, tc.problem)
			}
		}
	}
}
