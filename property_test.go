package colseal_test

import (
	"bytes"
	"encoding/binary"
	"testing"
	"testing/quick"

	"github.com/moznion/go-colseal"
)

// decodeAAD is an independent parser of the AAD layout. If every AAD decodes
// back to the inputs it was built from, the encoding is injective: two
// different (ID, KeyName, header) triples never share an AAD.
func decodeAAD(aad []byte) (id, name string, header []byte, ok bool) {
	const prefix = "sqletch/v1"
	if !bytes.HasPrefix(aad, []byte(prefix)) {
		return "", "", nil, false
	}
	rest := aad[len(prefix):]
	field := func() (string, bool) {
		if len(rest) < 2 {
			return "", false
		}
		n := int(binary.BigEndian.Uint16(rest))
		if len(rest) < 2+n {
			return "", false
		}
		s := string(rest[2 : 2+n])
		rest = rest[2+n:]
		return s, true
	}
	if id, ok = field(); !ok {
		return "", "", nil, false
	}
	if name, ok = field(); !ok {
		return "", "", nil, false
	}
	return id, name, rest, len(rest) == 6
}

func TestAADIsInjective(t *testing.T) {
	clamp := func(s string) string {
		if s == "" {
			return "x"
		}
		if len(s) > 65535 {
			return s[:65535]
		}
		return s
	}
	roundTrip := func(id, name string, generation uint32) bool {
		id, name = clamp(id), clamp(name)
		header := colseal.EncodeHeader(generation)
		gotID, gotName, gotHeader, ok := decodeAAD(colseal.BuildAAD(colseal.Scope{ID: id, KeyName: name}, header))
		return ok && gotID == id && gotName == name && bytes.Equal(gotHeader, header)
	}
	if err := quick.Check(roundTrip, &quick.Config{MaxCount: 5000}); err != nil {
		t.Fatal(err)
	}
	// Moving bytes between the two names changes the AAD.
	header := colseal.EncodeHeader(1)
	a := colseal.BuildAAD(colseal.Scope{ID: "ab", KeyName: "c"}, header)
	b := colseal.BuildAAD(colseal.Scope{ID: "a", KeyName: "bc"}, header)
	if bytes.Equal(a, b) {
		t.Fatal("AAD is ambiguous")
	}
}

func TestHeaderRoundTrip(t *testing.T) {
	roundTrip := func(generation uint32) bool {
		ct := append(colseal.EncodeHeader(generation), make([]byte, 28)...)
		got, err := colseal.ParseHeader(ct)
		if generation == 0 {
			return err != nil
		}
		return err == nil && got == generation && len(ct) == colseal.MinCiphertextSize
	}
	if err := quick.Check(roundTrip, &quick.Config{MaxCount: 5000}); err != nil {
		t.Fatal(err)
	}
	for _, g := range []uint32{0, 1, 255, 256, 0x01020304, 0xFFFFFFFF} {
		if !roundTrip(g) {
			t.Fatalf("generation %d", g)
		}
	}
}
