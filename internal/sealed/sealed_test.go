package sealed_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/moznion/go-reseal/internal/sealed"
)

// A test-only key. Never use it outside tests.
var testKey = func() *[sealed.KeySize]byte {
	var k [sealed.KeySize]byte
	for i := range k {
		k[i] = byte(i + 1)
	}
	return &k
}()

func newAEAD(t testing.TB, key *[sealed.KeySize]byte) *sealed.AEAD {
	t.Helper()
	aead, err := sealed.NewAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

func seal(t testing.TB, aead *sealed.AEAD, scopeID, keyName string, generation uint32, plaintext []byte) []byte {
	t.Helper()
	ct, err := sealed.Seal(aead, scopeID, keyName, generation, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

func classOf(t testing.TB, err error) sealed.Class {
	t.Helper()
	var e *sealed.Error
	if !errors.As(err, &e) {
		t.Fatalf("got %v (%T), want *sealed.Error", err, err)
	}
	return e.Class
}

// The header bytes are fixed by FORMAT.md; the expected values are written
// out here and not computed by the code under test.
func TestEncodeHeader(t *testing.T) {
	for generation, want := range map[uint32]string{
		1:          "0100000001",
		256:        "0100000100",
		0x01020304: "0101020304",
		0xFFFFFFFF: "01ffffffff",
	} {
		h := sealed.EncodeHeader(generation)
		if got := hex.EncodeToString(h[:]); got != want {
			t.Errorf("generation %d: header %s, want %s", generation, got, want)
		}
	}
}

func TestParseHeader(t *testing.T) {
	valid := append([]byte{1, 0, 0, 1, 0}, make([]byte, 40)...)
	if g, err := sealed.ParseHeader(valid); err != nil || g != 256 {
		t.Fatalf("got %d, %v", g, err)
	}
	change := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(valid)) }
	for name, tc := range map[string]struct {
		in   []byte
		want sealed.Class
	}{
		"empty":             {nil, sealed.InvalidLength},
		"4 bytes":           {valid[:4], sealed.InvalidLength},
		"format 0":          {change(func(b []byte) []byte { b[0] = 0; return b }), sealed.InvalidFormat},
		"format 2":          {change(func(b []byte) []byte { b[0] = 2; return b }), sealed.InvalidFormat},
		"generation 0":      {change(func(b []byte) []byte { b[3] = 0; return b }), sealed.InvalidFormat},
		"44 bytes":          {valid[:44], sealed.InvalidLength},
		"one byte too long": {append(bytes.Clone(valid), make([]byte, sealed.MaxPlaintextSize+1)...), sealed.InvalidLength},
		// The format is checked before the length of the payload.
		"unknown format, short": {[]byte{9, 0, 0, 0, 1}, sealed.InvalidFormat},
	} {
		if _, err := sealed.ParseHeader(tc.in); err == nil || classOf(t, err) != tc.want {
			t.Errorf("%s: got %v, want class %d", name, err, tc.want)
		}
	}
	longest := append(bytes.Clone(valid), make([]byte, sealed.MaxPlaintextSize)...)
	if _, err := sealed.ParseHeader(longest); err != nil {
		t.Fatalf("the longest ciphertext: %v", err)
	}
}

// The AAD layout is fixed by FORMAT.md.
func TestBuildAAD(t *testing.T) {
	got := sealed.BuildAAD("ab", "k", []byte{1, 0, 0, 0, 7})
	want := "reseal/v1" + "\x00\x02ab" + "\x00\x01k" + "\x01\x00\x00\x00\x07"
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// The length prefixes keep ("a", "bc") and ("ab", "c") apart.
	if bytes.Equal(sealed.BuildAAD("a", "bc", nil), sealed.BuildAAD("ab", "c", nil)) {
		t.Fatal("different names produced the same AAD")
	}
}

func TestValidName(t *testing.T) {
	for s, want := range map[string]bool{
		"":                                       false,
		"a":                                      true,
		"account.email.v1":                       true,
		"\xff":                                   false,
		string(make([]byte, sealed.MaxNameSize)): true,
		string(make([]byte, sealed.MaxNameSize+1)): false,
	} {
		if sealed.ValidName(s) != want {
			t.Errorf("ValidName(%d bytes) = %v, want %v", len(s), !want, want)
		}
	}
}

func TestSealOpen(t *testing.T) {
	aead := newAEAD(t, testKey)
	for _, plaintext := range [][]byte{nil, {}, []byte("v"), make([]byte, sealed.MaxPlaintextSize)} {
		ct := seal(t, aead, "scope", "name", 7, plaintext)
		if len(ct) != len(plaintext)+sealed.MinCiphertextSize {
			t.Fatalf("length %d for a plaintext of %d bytes", len(ct), len(plaintext))
		}
		if g, err := sealed.ParseHeader(ct); err != nil || g != 7 {
			t.Fatalf("header: %d, %v", g, err)
		}
		got, err := sealed.Open(aead, "scope", "name", ct)
		if err != nil || got == nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("round trip of %d bytes: %v", len(plaintext), err)
		}
	}
	// Two seals of one plaintext differ: the nonce is fresh.
	if bytes.Equal(seal(t, aead, "s", "n", 1, []byte("v")), seal(t, aead, "s", "n", 1, []byte("v"))) {
		t.Fatal("two seals are identical")
	}
}

// The nonce follows the header, and the AAD is laid out as FORMAT.md says:
// the value opens with AES-256-GCM under the key that the first half of the
// nonce derives, computed here with the CMAC of NIST SP 800-38B.
func TestSealMatchesIndependentXAES(t *testing.T) {
	ct := seal(t, newAEAD(t, testKey), "scope", "name", 0x01020304, []byte("plaintext"))
	outer, err := aes.NewCipher(testKey[:])
	if err != nil {
		t.Fatal(err)
	}
	var l, k1 [16]byte
	outer.Encrypt(l[:], l[:])
	n := new(big.Int).SetBytes(l[:])
	n.Lsh(n, 1)
	if n.Bit(128) == 1 {
		n.SetBit(n, 128, 0)
		n.Xor(n, big.NewInt(0x87))
	}
	n.FillBytes(k1[:])
	var derived [32]byte
	for i := range 2 {
		m := append([]byte{0, byte(i + 1), 'X', 0}, ct[5:17]...)
		subtle.XORBytes(m, m, k1[:])
		outer.Encrypt(derived[16*i:], m)
	}
	block, err := aes.NewCipher(derived[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("reseal/v1\x00\x05scope\x00\x04name\x01\x01\x02\x03\x04")
	got, err := gcm.Open(nil, ct[17:29], ct[29:], aad)
	if err != nil || string(got) != "plaintext" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// Open does not rely on its caller for the minimum length: a short input is
// an error, not a slice out of range.
func TestOpenRejectsShortInput(t *testing.T) {
	aead := newAEAD(t, testKey)
	empty := seal(t, aead, "scope", "name", 7, nil)
	if len(empty) != sealed.MinCiphertextSize {
		t.Fatalf("length %d", len(empty))
	}
	for _, n := range []int{0, sealed.HeaderSize - 1, sealed.HeaderSize, sealed.MinCiphertextSize - 1} {
		var in []byte
		if n > 0 {
			in = empty[:n]
		}
		pt, err := sealed.Open(aead, "scope", "name", in)
		if pt != nil || err == nil || classOf(t, err) != sealed.InvalidLength {
			t.Errorf("%d bytes: got %q, %v", n, pt, err)
		}
	}
	if pt, err := sealed.Open(aead, "scope", "name", empty); err != nil || pt == nil || len(pt) != 0 {
		t.Fatalf("the sealed empty plaintext: %q, %v", pt, err)
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	aead := newAEAD(t, testKey)
	ct := seal(t, aead, "scope", "name", 7, []byte("plaintext"))
	other := *testKey
	other[0] ^= 1
	for name, open := range map[string]func() ([]byte, error){
		"other scope":    func() ([]byte, error) { return sealed.Open(aead, "scopf", "name", ct) },
		"other key name": func() ([]byte, error) { return sealed.Open(aead, "scope", "nam", ct) },
		"names shifted":  func() ([]byte, error) { return sealed.Open(aead, "scopen", "ame", ct) },
		"other key":      func() ([]byte, error) { return sealed.Open(newAEAD(t, &other), "scope", "name", ct) },
	} {
		if pt, err := open(); err == nil || pt != nil || classOf(t, err) != sealed.AuthenticationFailed {
			t.Errorf("%s: got %q, %v", name, pt, err)
		}
	}
	// Every single-bit change of the stored value is rejected.
	for i := range ct {
		for bit := range 8 {
			changed := bytes.Clone(ct)
			changed[i] ^= 1 << bit
			if pt, err := sealed.Open(aead, "scope", "name", changed); err == nil || pt != nil {
				t.Fatalf("byte %d bit %d: accepted", i, bit)
			}
		}
	}
	// The error names the generation of the header and nothing of the input.
	_, err := sealed.Open(aead, "x", "name", ct)
	if err == nil || err.Error() != "generation 7" {
		t.Fatalf("got %v", err)
	}
}

// The key of 32 zero bytes is what a provider returns when it forgot the key
// or its error. Nothing new is sealed under it; the test vectors of the format, which use
// it, stay readable.
func TestSealingAEADRefusesTheZeroKey(t *testing.T) {
	var zero [sealed.KeySize]byte
	aead, err := sealed.NewSealingAEAD(&zero)
	if aead != nil || classOf(t, err) != sealed.KeyUnavailable {
		t.Fatalf("got %v, %v", aead, err)
	}
	if _, err := sealed.NewAEAD(&zero); err != nil {
		t.Fatal(err)
	}
	one := zero
	one[sealed.KeySize-1] = 1
	if _, err := sealed.NewSealingAEAD(&one); err != nil {
		t.Fatal(err)
	}
}
