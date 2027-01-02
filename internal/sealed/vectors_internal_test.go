package sealed

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// Every vector of FORMAT.md decrypts. The packages above this one refuse the
// two with the key of 32 zero bytes, so this is the test that keeps those
// readable.
func TestFormatVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/v1_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		ID         string `json:"id"`
		KeyName    string `json:"key_name"`
		Generation uint32 `json:"generation"`
		Key        string `json:"key_hex"`
		Plaintext  string `json:"plaintext_hex"`
		AAD        string `json:"aad_hex"`
		Ciphertext string `json:"ciphertext_hex"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// The ciphertexts that FORMAT.md writes out.
	writtenOut := map[string]bool{
		"0100000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a336228f1d86866f22c2446229d9383ccb1d95": true,
		"0100000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a336226200cfbc49fbce9d642bffe3715166aa": true,
	}
	for i, v := range vectors {
		key, ciphertext := [KeySize]byte(unhex(v.Key)), unhex(v.Ciphertext)
		if generation, err := ParseHeader(ciphertext); err != nil || generation != v.Generation {
			t.Errorf("vector %d: generation %d, %v", i, generation, err)
		}
		if aad := BuildAAD(v.ID, v.KeyName, ciphertext[:HeaderSize]); !bytes.Equal(aad, unhex(v.AAD)) {
			t.Errorf("vector %d: AAD %x, want %s", i, aad, v.AAD)
		}
		aead, err := newUncheckedAEAD(&key)
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := Open(aead, v.ID, v.KeyName, ciphertext)
		if err != nil || !bytes.Equal(plaintext, unhex(v.Plaintext)) {
			t.Errorf("vector %d: %x, %v", i, plaintext, err)
		}
		var e *Error
		if plaintext, err := Open(aead, v.ID+"x", v.KeyName, ciphertext); plaintext != nil || !errors.As(err, &e) || e.Class != AuthenticationFailed {
			t.Errorf("vector %d: another Scope: %x, %v", i, plaintext, err)
		}
		if key == ([KeySize]byte{}) {
			if !writtenOut[v.Ciphertext] {
				t.Errorf("vector %d has the zero key and is not one that FORMAT.md writes out", i)
			}
			delete(writtenOut, v.Ciphertext)
		}
	}
	if len(writtenOut) != 0 {
		t.Errorf("not in the file: %v", writtenOut)
	}
}
