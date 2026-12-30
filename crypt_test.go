package reseal_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/moznion/go-reseal"
)

func v1Engine(t testing.TB) (*reseal.Engine, *testKeys, *testBudget) {
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	budget := budgetOf(map[string]int{"k1": 1000, "k2": 1000})
	return mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1)), keys, budget
}

func TestRoundTrip(t *testing.T) {
	ctx := context.Background()
	e, _, _ := v1Engine(t)
	binary := make([]byte, 256)
	for i := range binary {
		binary[i] = byte(i)
	}
	largest := bytes.Repeat([]byte{0xA5}, reseal.MaxPlaintextSize)
	for name, pt := range map[string][]byte{"nil": nil, "empty": {}, "binary": binary, "limit": largest} {
		t.Run(name, func(t *testing.T) {
			in := bytes.Clone(pt)
			ct, err := e.Encrypt(ctx, emailScope, pt)
			noErr(t, err)
			if !bytes.Equal(in, pt) {
				t.Fatal("Encrypt modified its input")
			}
			if len(ct) != len(pt)+reseal.MinCiphertextSize {
				t.Fatalf("ciphertext length %d, want %d", len(ct), len(pt)+reseal.MinCiphertextSize)
			}
			saved := bytes.Clone(ct)
			got, err := e.Decrypt(ctx, emailScope, ct)
			noErr(t, err)
			if !bytes.Equal(saved, ct) {
				t.Fatal("Decrypt modified its input")
			}
			if got == nil || !bytes.Equal(got, pt) {
				t.Fatalf("round trip mismatch (nil=%v, len=%d)", got == nil, len(got))
			}
			// Returned buffers are owned by the caller.
			for i := range got {
				got[i] ^= 0xFF
			}
			again, err := e.Decrypt(ctx, emailScope, ct)
			noErr(t, err)
			if !bytes.Equal(again, pt) {
				t.Fatal("result shares memory with an earlier result or the input")
			}
		})
	}
}

func TestEncryptUsesFreshNonce(t *testing.T) {
	ctx := context.Background()
	e, _, _ := v1Engine(t)
	seen := map[string]bool{}
	for range 64 {
		ct, err := e.Encrypt(ctx, emailScope, []byte("same"))
		noErr(t, err)
		nonce := string(ct[6:18])
		if seen[nonce] {
			t.Fatal("nonce repeated")
		}
		seen[nonce] = true
	}
}

func TestLengthLimits(t *testing.T) {
	ctx := context.Background()
	e, keys, budget := v1Engine(t)

	out, err := e.Encrypt(ctx, emailScope, make([]byte, reseal.MaxPlaintextSize+1))
	wantErr(t, err, reseal.ErrInvalidLength)
	if out != nil {
		t.Fatal("partial result on failure")
	}
	if budget.Calls() != 0 || keys.TotalCalls() != 0 {
		t.Fatal("oversized plaintext reached the key provider or the budget")
	}

	ct, err := e.Encrypt(ctx, emailScope, make([]byte, reseal.MaxPlaintextSize))
	noErr(t, err)
	tooLong := append(bytes.Clone(ct), 0)
	for _, op := range decryptOps(e) {
		out, err := op.run(ctx, tooLong)
		wantErr(t, err, reseal.ErrInvalidLength)
		if out != nil {
			t.Fatalf("%s: partial result on failure", op.name)
		}
	}
}

type ctOp struct {
	name string
	run  func(context.Context, []byte) ([]byte, error)
}

// decryptOps returns the operations that take a ciphertext, through both the
// direct and the bound API.
func decryptOps(e *reseal.Engine) []ctOp {
	c, err := e.For(emailScope)
	if err != nil {
		panic(err)
	}
	rotation := func(f func(context.Context, []byte) (bool, error)) func(context.Context, []byte) ([]byte, error) {
		return func(ctx context.Context, ct []byte) ([]byte, error) {
			_, err := f(ctx, ct)
			return nil, err
		}
	}
	return []ctOp{
		{"Engine.Decrypt", func(ctx context.Context, ct []byte) ([]byte, error) { return e.Decrypt(ctx, emailScope, ct) }},
		{"Engine.Reencrypt", func(ctx context.Context, ct []byte) ([]byte, error) { return e.Reencrypt(ctx, emailScope, ct) }},
		{"Engine.NeedsRotation", rotation(func(ctx context.Context, ct []byte) (bool, error) { return e.NeedsRotation(ctx, emailScope, ct) })},
		{"Cipher.Decrypt", c.Decrypt},
		{"Cipher.Reencrypt", c.Reencrypt},
		{"Cipher.NeedsRotation", rotation(c.NeedsRotation)},
	}
}

func TestTruncation(t *testing.T) {
	ctx := context.Background()
	e, _, budget := v1Engine(t)
	ct, err := e.Encrypt(ctx, emailScope, []byte("truncate me"))
	noErr(t, err)
	before := budget.Calls()
	for n := range len(ct) {
		for _, op := range decryptOps(e) {
			out, err := op.run(ctx, ct[:n])
			if out != nil {
				t.Fatalf("%s: partial result for %d bytes", op.name, n)
			}
			switch {
			case n < reseal.MinCiphertextSize:
				wantErr(t, err, reseal.ErrInvalidLength)
			case strings.HasSuffix(op.name, "NeedsRotation"):
				noErr(t, err) // structure and generation are still valid
			default:
				wantErr(t, err, reseal.ErrAuthenticationFailed)
			}
		}
	}
	if budget.Calls() != before {
		t.Fatal("rejected input consumed budget")
	}
}

func TestMalformedHeader(t *testing.T) {
	ctx := context.Background()
	e, _, budget := v1Engine(t)
	ct, err := e.Encrypt(ctx, emailScope, []byte("payload"))
	noErr(t, err)
	before := budget.Calls()
	set := func(i int, b byte) []byte {
		c := bytes.Clone(ct)
		c[i] = b
		return c
	}
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"nil", nil, reseal.ErrInvalidLength},
		{"empty", []byte{}, reseal.ErrInvalidLength},
		{"format 0", set(0, 0), reseal.ErrInvalidFormat},
		{"format 2", set(0, 2), reseal.ErrInvalidFormat},
		{"scheme 0", set(1, 0), reseal.ErrInvalidFormat},
		{"scheme 3", set(1, 3), reseal.ErrInvalidFormat},
		// Scheme 0x02 is known, but it is not the scheme of the generation.
		{"scheme of another generation", append(set(1, 2), make([]byte, 12)...), reseal.ErrInvalidFormat},
		{"scheme 2, too short for it", set(1, 2), reseal.ErrInvalidLength},
		{"generation 0", set(5, 0), reseal.ErrInvalidFormat},
		{"unknown generation", set(5, 9), reseal.ErrKeyUnavailable},
		{"plaintext passed as ciphertext", []byte("this is not a ciphertext but it is long enough"), reseal.ErrInvalidFormat},
		{"short with bad format", []byte{9, 9, 9}, reseal.ErrInvalidLength},
	}
	for _, c := range cases {
		for _, op := range decryptOps(e) {
			out, err := op.run(ctx, c.in)
			wantErr(t, err, c.want)
			if out != nil {
				t.Fatalf("%s/%s: partial result", c.name, op.name)
			}
		}
	}
	if budget.Calls() != before {
		t.Fatal("rejected input consumed budget")
	}
}

// Every single-bit change anywhere in the value is rejected, and no other key
// is tried even when the changed header names another readable generation
// with the same key material.
func TestTamperDetection(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"k1": 1, "k1-copy": 1, "k3": 3})
	budget := budgetOf(map[string]int{"k1": 10})
	e := mustEngine(t, newClock(), keys, budget,
		rw("pii", "k1", 1), ro("pii", "k1-copy", 3), ro("pii", "k3", 5))
	ct, err := e.Encrypt(ctx, emailScope, []byte("secret value"))
	noErr(t, err)
	before := budget.Calls()
	for i := range ct {
		for bit := range 8 {
			mod := bytes.Clone(ct)
			mod[i] ^= 1 << bit
			pt, err := e.Decrypt(ctx, emailScope, mod)
			if err == nil || pt != nil {
				t.Fatalf("byte %d bit %d: tampering accepted", i, bit)
			}
			class := classOf(t, err)
			switch {
			case i >= 6:
				if class != reseal.ErrAuthenticationFailed {
					t.Fatalf("byte %d bit %d: %v", i, bit, err)
				}
			case class != reseal.ErrInvalidFormat && class != reseal.ErrKeyUnavailable && class != reseal.ErrAuthenticationFailed:
				t.Fatalf("byte %d bit %d: %v", i, bit, err)
			}
			out, err := e.Reencrypt(ctx, emailScope, mod)
			if err == nil || out != nil {
				t.Fatalf("byte %d bit %d: Reencrypt accepted tampering", i, bit)
			}
		}
	}
	// Header changed to generation 3 (same key material) and 5 (other key).
	for _, g := range []byte{3, 5} {
		mod := bytes.Clone(ct)
		mod[5] = g
		_, err := e.Decrypt(ctx, emailScope, mod)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
	}
	if budget.Calls() != before {
		t.Fatal("authentication failures consumed budget")
	}
}

func TestScopeSeparation(t *testing.T) {
	ctx := context.Background()
	// "pii" and "pii2" alias the same real key; "other" has the same key
	// material under a different key ID.
	keys := keysOf(map[string]byte{"k1": 1, "k1-other-id": 1})
	budget := budgetOf(map[string]int{"k1": 10, "k1-other-id": 10})
	e := mustEngine(t, newClock(), keys, budget,
		rw("pii", "k1", 1), rw("pii2", "k1", 1), rw("other", "k1-other-id", 1))
	ct, err := e.Encrypt(ctx, emailScope, []byte("alice"))
	noErr(t, err)
	for _, s := range []reseal.Scope{
		{ID: "account.email.v2", KeyName: "pii"},
		{ID: "account.email.v1", KeyName: "pii2"},
		{ID: "account.email.v1", KeyName: "other"},
		{ID: "account.email.v1\x00", KeyName: "pii"},
	} {
		pt, err := e.Decrypt(ctx, s, ct)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
		if pt != nil {
			t.Fatal("partial result")
		}
		out, err := e.Reencrypt(ctx, s, ct)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
		if out != nil {
			t.Fatal("partial result")
		}
	}
	// The ID is independent of where the value is stored: the same Scope
	// reads it back regardless of table or column names.
	pt, err := e.Decrypt(ctx, emailScope, ct)
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("got %q", pt)
	}
}

func TestScopeValidation(t *testing.T) {
	ctx := context.Background()
	long := strings.Repeat("a", 65535)
	keys := keysOf(map[string]byte{"k1": 1})
	budget := budgetOf(map[string]int{"k1": 100})
	e := mustEngine(t, newClock(), keys, budget, rw("pii", "k1", 1), rw(long, "k1", 1))

	valid := []reseal.Scope{
		{ID: long, KeyName: "pii"},
		{ID: "x", KeyName: long},
		{ID: "顧客.住所.v1", KeyName: "pii"},
		{ID: "a\x00b", KeyName: "pii"},
	}
	for _, s := range valid {
		c, err := e.For(s)
		noErr(t, err)
		ct, err := c.Encrypt(ctx, []byte("v"))
		noErr(t, err)
		pt, err := e.Decrypt(ctx, s, ct)
		noErr(t, err)
		if string(pt) != "v" {
			t.Fatalf("got %q", pt)
		}
	}

	ct, err := e.Encrypt(ctx, emailScope, []byte("v"))
	noErr(t, err)
	callsBefore, keyCallsBefore := budget.Calls(), keys.TotalCalls()
	invalid := []reseal.Scope{
		{},
		{ID: "", KeyName: "pii"},
		{ID: "x", KeyName: ""},
		{ID: long + "a", KeyName: "pii"},
		{ID: "x", KeyName: long + "a"},
		{ID: "bad\xff", KeyName: "pii"},
		{ID: "x", KeyName: "bad\xff"},
		{ID: "x", KeyName: "unknown"},
		{ID: "x", KeyName: "PII"},
	}
	for _, s := range invalid {
		c, err := e.For(s)
		wantErr(t, err, reseal.ErrInvalidScope)
		if c != nil {
			t.Fatal("For returned a Cipher with an error")
		}
		out, err := e.Encrypt(ctx, s, []byte("v"))
		wantErr(t, err, reseal.ErrInvalidScope)
		if out != nil {
			t.Fatal("partial result")
		}
		out, err = e.Decrypt(ctx, s, ct)
		wantErr(t, err, reseal.ErrInvalidScope)
		if out != nil {
			t.Fatal("partial result")
		}
		out, err = e.Reencrypt(ctx, s, ct)
		wantErr(t, err, reseal.ErrInvalidScope)
		if out != nil {
			t.Fatal("partial result")
		}
		_, err = e.NeedsRotation(ctx, s, ct)
		wantErr(t, err, reseal.ErrInvalidScope)
	}
	if budget.Calls() != callsBefore || keys.TotalCalls() != keyCallsBefore {
		t.Fatal("invalid scopes reached the key provider or the budget")
	}
}

func TestForDoesNotTouchKeysOrBudget(t *testing.T) {
	e, keys, budget := v1Engine(t)
	for range 10 {
		_, err := e.For(emailScope)
		noErr(t, err)
	}
	if keys.TotalCalls() != 0 || budget.Calls() != 0 {
		t.Fatal("For resolved a key or consumed budget")
	}
}

// A Cipher keeps its Scope by value.
func TestForKeepsScopeByValue(t *testing.T) {
	ctx := context.Background()
	e, _, _ := v1Engine(t)
	scope := emailScope
	c, err := e.For(scope)
	noErr(t, err)
	scope.ID = "changed"
	ct, err := c.Encrypt(ctx, []byte("v"))
	noErr(t, err)
	_, err = e.Decrypt(ctx, emailScope, ct)
	noErr(t, err)
}
