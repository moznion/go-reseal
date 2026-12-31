package reseal_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/moznion/go-reseal"
)

// The expected values in this file are fixed protocol data. They come from the
// design document and from testdata/v1_vectors.json, which
// testdata/gen_vectors.rb produced with Ruby's OpenSSL binding. Never
// regenerate them from this implementation.

const specCiphertextHex = "0100000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a336228f1d86866f22c2446229d9383ccb1d95"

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
		{1, "0100000001", "72657365616c2f763100106163636f756e742e656d61696c2e763100037069690100000001"},
		{256, "0100000100", "72657365616c2f763100106163636f756e742e656d61696c2e763100037069690100000100"},
		{0x01020304, "0101020304", "72657365616c2f763100106163636f756e742e656d61696c2e763100037069690101020304"},
		{0xFFFFFFFF, "01ffffffff", "72657365616c2f763100106163636f756e742e656d61696c2e7631000370696901ffffffff"},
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
		e := mustEngine(t, newClock(), keys, rw("pii", "k", c.generation))
		ct, err := encryptOn(context.Background(), e, emailScope, []byte("x"))
		noErr(t, err)
		if got := hex.EncodeToString(ct[:5]); got != c.header {
			t.Errorf("generation %d: sealed header %s, want %s", c.generation, got, c.header)
		}
	}
}

func TestDecryptDesignDocumentVector(t *testing.T) {
	keys := keysOf(map[string]byte{"zero": 0})
	e, err := reseal.NewStatic(reseal.StaticConfig{Metadata: []reseal.KeyMetadata{ro("pii", "zero", 1)}, Keys: keys})
	noErr(t, err)
	pt, err := decryptOn(context.Background(), e, emailScope, unhex(t, specCiphertextHex))
	noErr(t, err)
	if string(pt) != "alice" {
		t.Fatalf("plaintext %q, want alice", pt)
	}
}

type vector struct {
	// Purpose and Record are set when ID is the bound ID of a record.
	Purpose       string   `json:"purpose"`
	Record        []string `json:"record"`
	ID            string   `json:"id"`
	KeyName       string   `json:"key_name"`
	Generation    uint32   `json:"generation"`
	KeyHex        string   `json:"key_hex"`
	PlaintextHex  string   `json:"plaintext_hex"`
	AADHex        string   `json:"aad_hex"`
	CiphertextHex string   `json:"ciphertext_hex"`
}

// recordVectors returns the vectors of values that are bound to a record.
func recordVectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/v1_vectors.json")
	noErr(t, err)
	var all, bound []vector
	noErr(t, json.Unmarshal(raw, &all))
	for _, v := range all {
		if v.Purpose != "" {
			bound = append(bound, v)
		}
	}
	if len(bound) < 5 {
		t.Fatalf("got %d vectors with a record, want at least 5", len(bound))
	}
	return bound
}

// The Scope of a record is part of the stored format: BoundTo gives the
// fixed ID, and a Cipher decrypts the fixed value for that record alone.
func TestRecordBindingFixedVectors(t *testing.T) {
	ctx := context.Background()
	for _, v := range recordVectors(t) {
		purpose := reseal.Scope{ID: v.Purpose, KeyName: v.KeyName}
		scope, err := purpose.BoundTo(v.Record...)
		noErr(t, err)
		if want := (reseal.Scope{ID: v.ID, KeyName: v.KeyName}); scope != want {
			t.Errorf("record %q: scope %q, want %q", v.Record, scope, want)
		}
		var key oneKey
		copy(key[:], unhex(t, v.KeyHex))
		e, err := reseal.NewStatic(reseal.StaticConfig{
			Metadata: []reseal.KeyMetadata{ro(v.KeyName, "vector-key", v.Generation)},
			Keys:     key,
		})
		noErr(t, err)
		names := make([]string, len(v.Record))
		ids := make([]reseal.Identifier, len(v.Record))
		for i, value := range v.Record {
			names[i] = strconv.Itoa(i + 1)
			ids[i] = reseal.ID(names[i], value)
		}
		c, err := e.For(purpose, names...)
		noErr(t, err)
		ct := unhex(t, v.CiphertextHex)
		pt, err := c.Decrypt(ctx, ct, ids...)
		noErr(t, err)
		if !bytes.Equal(pt, unhex(t, v.PlaintextHex)) {
			t.Errorf("record %q: plaintext %x, want %s", v.Record, pt, v.PlaintextHex)
		}
		ids[0].Value += "x"
		_, err = c.Decrypt(ctx, ct, ids...)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
	}
}

type oneKey [32]byte

func (k oneKey) Resolve(context.Context, string) ([32]byte, error) { return k, nil }

func TestDecryptIndependentVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_vectors.json")
	noErr(t, err)
	var vectors []vector
	noErr(t, json.Unmarshal(raw, &vectors))
	if len(vectors) < 7 {
		t.Fatalf("got %d vectors, want at least 7", len(vectors))
	}
	seen := map[uint32]bool{}
	for _, v := range vectors {
		seen[v.Generation] = true
		var key oneKey
		copy(key[:], unhex(t, v.KeyHex))
		scope := reseal.Scope{ID: v.ID, KeyName: v.KeyName}
		ct := unhex(t, v.CiphertextHex)
		if got := hex.EncodeToString(reseal.BuildAAD(scope, ct[:5])); got != v.AADHex {
			t.Errorf("generation %d: AAD %s, want %s", v.Generation, got, v.AADHex)
		}
		if got := generationOf(ct); got != v.Generation {
			t.Errorf("header generation %d, want %d", got, v.Generation)
		}
		e, err := reseal.NewStatic(reseal.StaticConfig{
			Metadata: []reseal.KeyMetadata{ro(v.KeyName, "vector-key", v.Generation)},
			Keys:     key,
		})
		noErr(t, err)
		pt, err := decryptOn(context.Background(), e, scope, ct)
		noErr(t, err)
		if !bytes.Equal(pt, unhex(t, v.PlaintextHex)) {
			t.Errorf("generation %d: plaintext %x, want %s", v.Generation, pt, v.PlaintextHex)
		}
		if pt == nil {
			t.Errorf("generation %d: plaintext is nil", v.Generation)
		}
		_, err = decryptOn(context.Background(), e, reseal.Scope{ID: v.ID + "x", KeyName: v.KeyName}, ct)
		wantErr(t, err, reseal.ErrAuthenticationFailed)
	}
	for _, g := range []uint32{256, 0x01020304, 0xFFFFFFFF} {
		if !seen[g] {
			t.Errorf("no vector for generation %d", g)
		}
	}
}
