package sealed_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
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

func newAEAD(t testing.TB, key *[sealed.KeySize]byte) cipher.AEAD {
	t.Helper()
	aead, err := sealed.NewAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	return aead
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
		1:          "010100000001",
		256:        "010100000100",
		0x01020304: "010101020304",
		0xFFFFFFFF: "0101ffffffff",
	} {
		h := sealed.EncodeHeader(generation)
		if got := hex.EncodeToString(h[:]); got != want {
			t.Errorf("generation %d: header %s, want %s", generation, got, want)
		}
	}
}

func TestParseHeader(t *testing.T) {
	valid := append([]byte{1, 1, 0, 0, 1, 0}, make([]byte, 28)...)
	if g, err := sealed.ParseHeader(valid); err != nil || g != 256 {
		t.Fatalf("got %d, %v", g, err)
	}
	change := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(valid)) }
	for name, tc := range map[string]struct {
		in   []byte
		want sealed.Class
	}{
		"empty":    {nil, sealed.InvalidLength},
		"5 bytes":  {valid[:5], sealed.InvalidLength},
		"format 0": {change(func(b []byte) []byte { b[0] = 0; return b }), sealed.InvalidFormat},
		"format 2": {change(func(b []byte) []byte { b[0] = 2; return b }), sealed.InvalidFormat},
		"scheme 0": {change(func(b []byte) []byte { b[1] = 0; return b }), sealed.InvalidFormat},
		"scheme 3": {change(func(b []byte) []byte { b[1] = 3; return b }), sealed.InvalidFormat},
		// Scheme 0x02 has a longer nonce: 34 bytes hold no empty value.
		"scheme 2, 34 bytes": {change(func(b []byte) []byte { b[1] = 2; return b }), sealed.InvalidLength},
		"generation 0":       {change(func(b []byte) []byte { b[4] = 0; return b }), sealed.InvalidFormat},
		"33 bytes":           {valid[:33], sealed.InvalidLength},
		"one byte too long":  {append(bytes.Clone(valid), make([]byte, sealed.MaxPlaintextSize+1)...), sealed.InvalidLength},
		// The format is checked before the length of the payload.
		"unknown format, short": {[]byte{9, 1, 0, 0, 0, 1}, sealed.InvalidFormat},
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
	got := sealed.BuildAAD("ab", "k", []byte{1, 1, 0, 0, 0, 7})
	want := "reseal/v1" + "\x00\x02ab" + "\x00\x01k" + "\x01\x01\x00\x00\x00\x07"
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
		ct := sealed.Seal(aead, "scope", "name", 7, plaintext)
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
	if bytes.Equal(sealed.Seal(aead, "s", "n", 1, []byte("v")), sealed.Seal(aead, "s", "n", 1, []byte("v"))) {
		t.Fatal("two seals are identical")
	}
}

// The stored value is what an independent AES-256-GCM implementation opens
// with the nonce, the AAD and the key laid out as FORMAT.md says.
func TestSealMatchesIndependentGCM(t *testing.T) {
	ct := sealed.Seal(newAEAD(t, testKey), "scope", "name", 0x01020304, []byte("plaintext"))
	block, err := aes.NewCipher(testKey[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("reseal/v1\x00\x05scope\x00\x04name\x01\x01\x01\x02\x03\x04")
	got, err := gcm.Open(nil, ct[6:18], ct[18:], aad)
	if err != nil || string(got) != "plaintext" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// Open does not rely on its caller for the minimum length: a short input is
// an error, not a slice out of range.
func TestOpenRejectsShortInput(t *testing.T) {
	aead := newAEAD(t, testKey)
	empty := sealed.Seal(aead, "scope", "name", 7, nil)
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
	ct := sealed.Seal(aead, "scope", "name", 7, []byte("plaintext"))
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
// or its error. Nothing is sealed or opened under it.
// Nothing new is sealed under it; the test vectors of the format, which use
// it, stay readable.
func TestSealingAEADRefusesTheZeroKey(t *testing.T) {
	var zero [sealed.KeySize]byte
	aead, err := sealed.NewSealingAEAD(sealed.SchemeAES256GCM, &zero)
	if aead != nil || classOf(t, err) != sealed.KeyUnavailable {
		t.Fatalf("got %v, %v", aead, err)
	}
	if _, err := sealed.NewAEAD(&zero); err != nil {
		t.Fatal(err)
	}
	one := zero
	one[sealed.KeySize-1] = 1
	for _, scheme := range []byte{sealed.SchemeAES256GCM, sealed.SchemeXAES256GCM} {
		if aead, err := sealed.NewSealingAEAD(scheme, &zero); aead != nil || classOf(t, err) != sealed.KeyUnavailable {
			t.Fatalf("scheme %d: got %v, %v", scheme, aead, err)
		}
		if _, err := sealed.NewSealingAEAD(scheme, &one); err != nil {
			t.Fatal(err)
		}
	}
}

// Scheme 0x02 seals with a nonce of 24 bytes, names itself in the header
// and is opened only by its own AEAD.
func TestSealOpenScheme2(t *testing.T) {
	aead, err := sealed.NewAEADOf(sealed.SchemeXAES256GCM, testKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, plaintext := range [][]byte{nil, []byte("a"), bytes.Repeat([]byte{0xAB}, 4096), make([]byte, sealed.MaxPlaintextSize)} {
		ct := sealed.Seal(aead, "scope", "name", 7, plaintext)
		if len(ct) != len(plaintext)+sealed.HeaderSize+24+16 || ct[0] != 1 || ct[1] != sealed.SchemeXAES256GCM {
			t.Fatalf("length %d for %d bytes, header %x", len(ct), len(plaintext), ct[:sealed.HeaderSize])
		}
		if g, err := sealed.ParseHeader(ct); err != nil || g != 7 || sealed.SchemeOf(ct) != sealed.SchemeXAES256GCM {
			t.Fatalf("header: %d, %v", g, err)
		}
		got, err := sealed.Open(aead, "scope", "name", ct)
		if err != nil || got == nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("opened %d bytes, %v", len(got), err)
		}
	}
	if _, err := sealed.ParseHeader(append(sealed.Seal(aead, "s", "n", 1, make([]byte, sealed.MaxPlaintextSize)), 0)); classOf(t, err) != sealed.InvalidLength {
		t.Fatalf("one byte too long: %v", err)
	}
	ct := sealed.Seal(aead, "scope", "name", 7, []byte("plaintext"))
	if bytes.Equal(ct, sealed.Seal(aead, "scope", "name", 7, []byte("plaintext"))) {
		t.Fatal("two values with the same nonce")
	}
	for i := range ct {
		changed := bytes.Clone(ct)
		changed[i] ^= 1
		if pt, err := sealed.Open(aead, "scope", "name", changed); err == nil || pt != nil {
			t.Fatalf("byte %d changed: opened", i)
		}
	}
	for name, open := range map[string]func() ([]byte, error){
		"other scope":    func() ([]byte, error) { return sealed.Open(aead, "scopf", "name", ct) },
		"other key name": func() ([]byte, error) { return sealed.Open(aead, "scope", "nam", ct) },
		"truncated":      func() ([]byte, error) { return sealed.Open(aead, "scope", "name", ct[:sealed.HeaderSize+39]) },
		// The AEAD of the other scheme under the same key.
		"scheme 1 AEAD": func() ([]byte, error) { return sealed.Open(newAEAD(t, testKey), "scope", "name", ct) },
	} {
		if pt, err := open(); err == nil || pt != nil {
			t.Errorf("%s: opened", name)
		}
	}
	// A value of scheme 0x01 is not opened by the AEAD of scheme 0x02, and
	// neither is one whose scheme byte was changed to 0x02.
	v1 := sealed.Seal(newAEAD(t, testKey), "scope", "name", 7, make([]byte, 64))
	if _, err := sealed.Open(aead, "scope", "name", v1); classOf(t, err) != sealed.InvalidFormat {
		t.Fatalf("a value of scheme 0x01: %v", err)
	}
	v1[1] = sealed.SchemeXAES256GCM
	if _, err := sealed.Open(aead, "scope", "name", v1); classOf(t, err) != sealed.AuthenticationFailed {
		t.Fatalf("a value of scheme 0x01 with the scheme byte changed: %v", err)
	}
}
