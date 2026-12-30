package reseal_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/moznion/go-reseal"
)

// The expected values in this file are fixed protocol data. They come from the
// design document and from testdata/v1_vectors.json, which was produced with
// Ruby's OpenSSL binding. Never regenerate them from this implementation.

const specCiphertextHex = "010100000001d3c31af365ab8c1f8ce3cd946f6b70685b0690f887c2a9fccc8312d33f92d47c72"

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	noErr(t, err)
	return b
}

func TestHeaderAndAADFixedVectors(t *testing.T) {
	cases := []struct {
		generation uint32
		header     string
		aad        string
	}{
		{1, "010100000001", "72657365616c2f763100106163636f756e742e656d61696c2e76310003706969010100000001"},
		{256, "010100000100", "72657365616c2f763100106163636f756e742e656d61696c2e76310003706969010100000100"},
		{0x01020304, "010101020304", "72657365616c2f763100106163636f756e742e656d61696c2e76310003706969010101020304"},
		{0xFFFFFFFF, "0101ffffffff", "72657365616c2f763100106163636f756e742e656d61696c2e763100037069690101ffffffff"},
	}
	for _, c := range cases {
		header := reseal.EncodeHeader(c.generation)
		if got := hex.EncodeToString(header); got != c.header {
			t.Errorf("generation %d: header %s, want %s", c.generation, got, c.header)
		}
		if got := hex.EncodeToString(reseal.BuildAAD(emailScope, header)); got != c.aad {
			t.Errorf("generation %d: AAD %s, want %s", c.generation, got, c.aad)
		}
		// A freshly sealed value carries exactly this header.
		keys := keysOf(map[string]byte{"k": 7})
		e := mustEngine(t, newClock(), keys, budgetOf(map[string]int{"k": 1}), rw("pii", "k", c.generation))
		ct, err := e.Encrypt(context.Background(), emailScope, []byte("x"))
		noErr(t, err)
		if got := hex.EncodeToString(ct[:6]); got != c.header {
			t.Errorf("generation %d: sealed header %s, want %s", c.generation, got, c.header)
		}
	}
}

func TestDecryptDesignDocumentVector(t *testing.T) {
	keys := keysOf(map[string]byte{"zero": 0})
	e, err := reseal.NewStatic(reseal.StaticConfig{Unbound: reseal.AllowUnbound, Metadata: []reseal.KeyMetadata{ro("pii", "zero", 1)}, Keys: keys})
	noErr(t, err)
	pt, err := e.Decrypt(context.Background(), emailScope, unhex(t, specCiphertextHex))
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("plaintext %q, want alice", pt)
	}
}

type vector struct {
	ID            string `json:"id"`
	KeyName       string `json:"key_name"`
	Generation    uint32 `json:"generation"`
	KeyHex        string `json:"key_hex"`
	PlaintextHex  string `json:"plaintext_hex"`
	AADHex        string `json:"aad_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
}

type oneKey [32]byte

func (k oneKey) Resolve(context.Context, string) ([32]byte, error) { return k, nil }

func TestDecryptIndependentVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_vectors.json")
	noErr(t, err)
	var vectors []vector
	noErr(t, json.Unmarshal(raw, &vectors))
	if len(vectors) < 4 {
		t.Fatalf("got %d vectors, want at least 4", len(vectors))
	}
	seen := map[uint32]bool{}
	for _, v := range vectors {
		seen[v.Generation] = true
		var key oneKey
		copy(key[:], unhex(t, v.KeyHex))
		scope := reseal.Scope{ID: v.ID, KeyName: v.KeyName}
		ct := unhex(t, v.CiphertextHex)
		if got := hex.EncodeToString(reseal.BuildAAD(scope, ct[:6])); got != v.AADHex {
			t.Errorf("generation %d: AAD %s, want %s", v.Generation, got, v.AADHex)
		}
		if got := generationOf(ct); got != v.Generation {
			t.Errorf("header generation %d, want %d", got, v.Generation)
		}
		e, err := reseal.NewStatic(reseal.StaticConfig{
			Unbound:  reseal.AllowUnbound,
			Metadata: []reseal.KeyMetadata{ro(v.KeyName, "vector-key", v.Generation)},
			Keys:     key,
		})
		noErr(t, err)
		pt, err := e.Decrypt(context.Background(), scope, ct)
		noErr(t, err)
		if !bytes.Equal(pt, unhex(t, v.PlaintextHex)) {
			t.Errorf("generation %d: plaintext %x, want %s", v.Generation, pt, v.PlaintextHex)
		}
		if pt == nil {
			t.Errorf("generation %d: plaintext is nil", v.Generation)
		}
		_, err = e.Decrypt(context.Background(), reseal.Scope{ID: v.ID + "x", KeyName: v.KeyName}, ct)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
	}
	for _, g := range []uint32{256, 0x01020304, 0xFFFFFFFF} {
		if !seen[g] {
			t.Errorf("no vector for generation %d", g)
		}
	}
}

// Values of scheme 0x02 that another implementation of XAES-256-GCM sealed
// with fixed nonces.
func TestDecryptIndependentVectorsOfScheme2(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_scheme02_vectors.json")
	noErr(t, err)
	var vectors []vector
	noErr(t, json.Unmarshal(raw, &vectors))
	if len(vectors) < 5 {
		t.Fatalf("got %d vectors, want at least 5", len(vectors))
	}
	for _, v := range vectors {
		var key oneKey
		copy(key[:], unhex(t, v.KeyHex))
		scope := reseal.Scope{ID: v.ID, KeyName: v.KeyName}
		ct := unhex(t, v.CiphertextHex)
		if ct[0] != 1 || ct[1] != 2 || generationOf(ct) != v.Generation {
			t.Errorf("generation %d: header %x", v.Generation, ct[:6])
		}
		if got := hex.EncodeToString(reseal.BuildAAD(scope, ct[:6])); got != v.AADHex {
			t.Errorf("generation %d: AAD %s, want %s", v.Generation, got, v.AADHex)
		}
		row := ro(v.KeyName, "vector-key", v.Generation)
		row.Scheme = reseal.SchemeXAES256GCM
		e, err := reseal.NewStatic(reseal.StaticConfig{Unbound: reseal.AllowUnbound, Metadata: []reseal.KeyMetadata{row}, Keys: key})
		noErr(t, err)
		pt, err := e.Decrypt(context.Background(), scope, ct)
		noErr(t, err)
		if !bytes.Equal(pt, unhex(t, v.PlaintextHex)) {
			t.Errorf("generation %d: plaintext %x, want %s", v.Generation, pt, v.PlaintextHex)
		}
	}
}
