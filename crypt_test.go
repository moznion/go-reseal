package reseal_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
)

func v1Engine(t testing.TB) (*reseal.Engine, *testKeys) {
	keys := keysOf(map[string]byte{"k1": 1, "k2": 2})
	return mustEngine(t, newClock(), keys, rw("pii", "k1", 1)), keys
}

func TestRoundTrip(t *testing.T) {
	ctx := context.Background()
	e, _ := v1Engine(t)
	binary := make([]byte, 256)
	for i := range binary {
		binary[i] = byte(i)
	}
	largest := bytes.Repeat([]byte{0xA5}, reseal.MaxPlaintextSize)
	for name, pt := range map[string][]byte{"nil": nil, "empty": {}, "binary": binary, "limit": largest} {
		t.Run(name, func(t *testing.T) {
			in := bytes.Clone(pt)
			ct, err := unboundtest.Encrypt(ctx, e, emailScope, pt)
			noErr(t, err)
			if !bytes.Equal(in, pt) {
				t.Fatal("Encrypt modified its input")
			}
			if len(ct) != len(pt)+reseal.MinCiphertextSize {
				t.Fatalf("ciphertext length %d, want %d", len(ct), len(pt)+reseal.MinCiphertextSize)
			}
			saved := bytes.Clone(ct)
			got, err := unboundtest.Decrypt(ctx, e, emailScope, ct)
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
			again, err := unboundtest.Decrypt(ctx, e, emailScope, ct)
			noErr(t, err)
			if !bytes.Equal(again, pt) {
				t.Fatal("result shares memory with an earlier result or the input")
			}
		})
	}
}

func TestEncryptUsesFreshNonce(t *testing.T) {
	ctx := context.Background()
	e, _ := v1Engine(t)
	seen := map[string]bool{}
	for range 64 {
		ct, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("same"))
		noErr(t, err)
		nonce := string(ct[5:29])
		if seen[nonce] {
			t.Fatal("nonce repeated")
		}
		seen[nonce] = true
	}
}

func TestLengthLimits(t *testing.T) {
	ctx := context.Background()
	e, keys := v1Engine(t)

	out, err := unboundtest.Encrypt(ctx, e, emailScope, make([]byte, reseal.MaxPlaintextSize+1))
	wantErr(t, err, reseal.ErrInvalidLength)
	if out != nil {
		t.Fatal("partial result on failure")
	}
	if keys.TotalCalls() != 0 {
		t.Fatal("oversized plaintext reached the key provider")
	}

	ct, err := unboundtest.Encrypt(ctx, e, emailScope, make([]byte, reseal.MaxPlaintextSize))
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

// decryptOps returns the operations that take a ciphertext, with and without
// a record.
func decryptOps(e *reseal.Engine) []ctOp {
	unbound, err := e.ForUnbound(emailScope)
	if err != nil {
		panic(err)
	}
	c, err := e.For(emailScope, "user")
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
		{"UnboundCipher.Decrypt", unbound.Decrypt},
		{"UnboundCipher.Reencrypt", unbound.Reencrypt},
		{"UnboundCipher.NeedsRotation", rotation(unbound.NeedsRotation)},
		{"Cipher.Decrypt", func(ctx context.Context, ct []byte) ([]byte, error) {
			return c.Decrypt(ctx, ct, reseal.ID("user", "user-42"))
		}},
		{"Cipher.Reencrypt", func(ctx context.Context, ct []byte) ([]byte, error) {
			return c.Reencrypt(ctx, ct, reseal.ID("user", "user-42"))
		}},
		{"Cipher.NeedsRotation", rotation(c.NeedsRotation)},
	}
}

func TestTruncation(t *testing.T) {
	ctx := context.Background()
	e, keys := v1Engine(t)
	ct, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("truncate me"))
	noErr(t, err)
	for n := range len(ct) {
		for _, op := range decryptOps(e) {
			before := keys.TotalCalls()
			out, err := op.run(ctx, ct[:n])
			if out != nil {
				t.Fatalf("%s: partial result for %d bytes", op.name, n)
			}
			switch {
			case n < reseal.MinCiphertextSize:
				wantErr(t, err, reseal.ErrInvalidLength)
				if keys.TotalCalls() != before {
					t.Fatalf("%s: a value of %d bytes reached the key provider", op.name, n)
				}
			case strings.HasSuffix(op.name, "NeedsRotation"):
				noErr(t, err) // structure and generation are still valid
			default:
				wantErr(t, err, reseal.ErrAuthenticationFailed)
				if keys.TotalCalls() != before+1 {
					t.Fatalf("%s: a value that does not authenticate resolved more than its own key", op.name)
				}
			}
		}
	}
}

func TestMalformedHeader(t *testing.T) {
	ctx := context.Background()
	e, keys := v1Engine(t)
	ct, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("payload"))
	noErr(t, err)
	before := keys.TotalCalls()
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
		{"generation 0", set(4, 0), reseal.ErrInvalidFormat},
		{"unknown generation", set(4, 9), reseal.ErrKeyUnavailable},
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
	if keys.TotalCalls() != before {
		t.Fatal("rejected input reached the key provider")
	}
}

// Every single-bit change anywhere in the value is rejected, and no other key
// is tried even when the changed header names another readable generation
// with the same key material.
func TestTamperDetection(t *testing.T) {
	ctx := context.Background()
	keys := keysOf(map[string]byte{"k1": 1, "k1-copy": 1, "k3": 3})
	e := mustEngine(t, newClock(), keys,
		rw("pii", "k1", 1), ro("pii", "k1-copy", 3), ro("pii", "k3", 5))
	ct, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("secret value"))
	noErr(t, err)
	for i := range ct {
		for bit := range 8 {
			mod := bytes.Clone(ct)
			mod[i] ^= 1 << bit
			pt, err := unboundtest.Decrypt(ctx, e, emailScope, mod)
			if err == nil || pt != nil {
				t.Fatalf("byte %d bit %d: tampering accepted", i, bit)
			}
			class := classOf(t, err)
			switch {
			case i >= 5:
				if class != reseal.ErrAuthenticationFailed {
					t.Fatalf("byte %d bit %d: %v", i, bit, err)
				}
			case class != reseal.ErrInvalidFormat && class != reseal.ErrKeyUnavailable && class != reseal.ErrAuthenticationFailed:
				t.Fatalf("byte %d bit %d: %v", i, bit, err)
			}
			before := keys.TotalCalls()
			out, err := unboundtest.Reencrypt(ctx, e, emailScope, mod)
			if keys.TotalCalls() > before+1 {
				t.Fatalf("byte %d bit %d: Reencrypt resolved a second key for a value it refused", i, bit)
			}
			if err == nil || out != nil {
				t.Fatalf("byte %d bit %d: Reencrypt accepted tampering", i, bit)
			}
		}
	}
	// Header changed to generation 3 (same key material) and 5 (other key).
	for _, g := range []byte{3, 5} {
		mod := bytes.Clone(ct)
		mod[4] = g
		_, err := unboundtest.Decrypt(ctx, e, emailScope, mod)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
	}
}

func TestScopeSeparation(t *testing.T) {
	ctx := context.Background()
	// "pii" and "pii2" alias the same real key; "other" has the same key
	// material under a different key ID.
	keys := keysOf(map[string]byte{"k1": 1, "k1-other-id": 1})
	e := mustEngine(t, newClock(), keys,
		rw("pii", "k1", 1), rw("pii2", "k1", 1), rw("other", "k1-other-id", 1))
	ct, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("alice"))
	noErr(t, err)
	for _, s := range []reseal.Scope{
		{ID: "account.email.v2", KeyName: "pii"},
		{ID: "account.email.v1", KeyName: "pii2"},
		{ID: "account.email.v1", KeyName: "other"},
		{ID: "account.email.v1\x00", KeyName: "pii"},
	} {
		pt, err := unboundtest.Decrypt(ctx, e, s, ct)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
		if pt != nil {
			t.Fatal("partial result")
		}
		out, err := unboundtest.Reencrypt(ctx, e, s, ct)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
		if out != nil {
			t.Fatal("partial result")
		}
	}
	// The ID is independent of where the value is stored: the same Scope
	// reads it back regardless of table or column names.
	pt, err := unboundtest.Decrypt(ctx, e, emailScope, ct)
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("got %q", pt)
	}
}

func TestScopeValidation(t *testing.T) {
	ctx := context.Background()
	long := strings.Repeat("a", 65535)
	keys := keysOf(map[string]byte{"k1": 1})
	e := mustEngine(t, newClock(), keys, rw("pii", "k1", 1), rw(long, "k1", 1))

	valid := []reseal.Scope{
		{ID: long, KeyName: "pii"},
		{ID: "x", KeyName: long},
		{ID: "顧客.住所.v1", KeyName: "pii"},
		{ID: "a\x00b", KeyName: "pii"},
	}
	for _, s := range valid {
		c, err := e.ForUnbound(s)
		noErr(t, err)
		ct, err := c.Encrypt(ctx, []byte("v"))
		noErr(t, err)
		pt, err := unboundtest.Decrypt(ctx, e, s, ct)
		noErr(t, err)
		if string(pt) != "v" {
			t.Fatalf("got %q", pt)
		}
	}

	ct, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("v"))
	noErr(t, err)
	before := keys.TotalCalls()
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
		c, err := e.ForUnbound(s)
		wantErr(t, err, reseal.ErrInvalidScope)
		if c != nil {
			t.Fatal("For returned a Cipher with an error")
		}
		out, err := unboundtest.Encrypt(ctx, e, s, []byte("v"))
		wantErr(t, err, reseal.ErrInvalidScope)
		if out != nil {
			t.Fatal("partial result")
		}
		out, err = unboundtest.Decrypt(ctx, e, s, ct)
		wantErr(t, err, reseal.ErrInvalidScope)
		if out != nil {
			t.Fatal("partial result")
		}
		out, err = unboundtest.Reencrypt(ctx, e, s, ct)
		wantErr(t, err, reseal.ErrInvalidScope)
		if out != nil {
			t.Fatal("partial result")
		}
		_, err = unboundtest.NeedsRotation(ctx, e, s, ct)
		wantErr(t, err, reseal.ErrInvalidScope)
	}
	if keys.TotalCalls() != before {
		t.Fatal("invalid scopes reached the key provider")
	}
}

func TestForDoesNotTouchKeys(t *testing.T) {
	e, keys := v1Engine(t)
	for range 10 {
		_, err := e.ForUnbound(emailScope)
		noErr(t, err)
	}
	if keys.TotalCalls() != 0 {
		t.Fatal("For resolved a key")
	}
}

// A Cipher keeps its Scope by value.
func TestForKeepsScopeByValue(t *testing.T) {
	ctx := context.Background()
	e, _ := v1Engine(t)
	scope := emailScope
	c, err := e.ForUnbound(scope)
	noErr(t, err)
	scope.ID = "changed"
	ct, err := c.Encrypt(ctx, []byte("v"))
	noErr(t, err)
	_, err = unboundtest.Decrypt(ctx, e, emailScope, ct)
	noErr(t, err)
}
