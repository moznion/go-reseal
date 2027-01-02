package reseal_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/unboundtest"
)

// The library works in both FIPS modes of the standard library, "on" and
// "only", and reads and writes the same format there. In the mode "only" the
// standard library refuses AES-GCM with a nonce of its caller.
//
// The mode cannot change while a process runs, so each one is tested in a
// process of its own.
func TestFIPSModes(t *testing.T) {
	if boringBuild {
		t.Skip("Go refuses GODEBUG=fips140 in a program built with GOEXPERIMENT=boringcrypto")
	}
	const child = "RESEAL_TEST_FIPS"
	if os.Getenv(child) == "" {
		for _, mode := range []string{"on", "only"} {
			t.Run(mode, func(t *testing.T) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSModes$", "-test.v")
				cmd.Env = append(os.Environ(), child+"=1", "GODEBUG=fips140="+mode)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("with GODEBUG=fips140=%s: %v\n%s", mode, err, out)
				}
			})
		}
		return
	}
	ctx := context.Background()
	row := rw("pii", "k", 1)
	row.ExpiresAt = time.Now().Add(time.Hour)
	e, err := reseal.NewStatic(reseal.StaticConfig{
		Metadata: []reseal.KeyMetadata{row},
		Keys:     keysOf(map[string]byte{"k": 1}),
	})
	noErr(t, err)
	stored, err := unboundtest.Encrypt(ctx, e, emailScope, []byte("alice"))
	noErr(t, err)
	pt, err := unboundtest.Decrypt(ctx, e, emailScope, stored)
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("round trip: %q", pt)
	}

	// A forged value is still told apart from a mode that refuses to work.
	forged := bytes.Clone(stored)
	forged[len(forged)-1] ^= 1
	pt, err = unboundtest.Decrypt(ctx, e, emailScope, forged)
	wantErr(t, err, reseal.ErrAuthenticationFailed)
	if pt != nil {
		t.Fatal("partial plaintext")
	}

	// A value written elsewhere, with a fixed nonce, is read.
	e, err = reseal.NewStatic(reseal.StaticConfig{Metadata: []reseal.KeyMetadata{ro("pii", "fixed", 256)}, Keys: fixedKey()})
	noErr(t, err)
	pt, err = unboundtest.Decrypt(ctx, e, emailScope, unhex(t, fixedCiphertextHex))
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("test vector: %q", pt)
	}
}
