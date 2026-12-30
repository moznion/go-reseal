package reseal_test

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
)

// XAES-256-GCM needs AES-GCM with a nonce of the caller, which the standard
// library refuses with GODEBUG=fips140=only. The library is not usable in
// that mode: every operation that needs a key reports it as an error and
// none panics.
func TestFIPSOnlyModeIsAnError(t *testing.T) {
	const child = "RESEAL_TEST_FIPS_ONLY"
	if os.Getenv(child) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSOnlyModeIsAnError$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1", "GODEBUG=fips140=only")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("with GODEBUG=fips140=only: %v\n%s", err, out)
		}
		return
	}
	ctx := context.Background()
	row := rw("pii", "k", 1)
	row.ExpiresAt = time.Now().Add(time.Hour)
	e, err := reseal.NewStatic(reseal.StaticConfig{
		Unbound:  reseal.AllowUnbound,
		Metadata: []reseal.KeyMetadata{row},
		Keys:     keysOf(map[string]byte{"k": 1}),
		Consume:  func(context.Context, reseal.UsageRequest) error { return nil },
	})
	noErr(t, err)
	out, err := e.Encrypt(ctx, emailScope, []byte("alice"))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if out != nil {
		t.Fatal("partial result")
	}

	// A valid value is not reported as a forged one either.
	zero := oneKey{}
	e, err = reseal.NewStatic(reseal.StaticConfig{Unbound: reseal.AllowUnbound, Metadata: []reseal.KeyMetadata{ro("pii", "zero", 1)}, Keys: zero})
	noErr(t, err)
	pt, err := e.Decrypt(ctx, emailScope, unhex(t, specCiphertextHex))
	wantErr(t, err, reseal.ErrKeyUnavailable)
	if pt != nil {
		t.Fatal("partial plaintext")
	}
}
