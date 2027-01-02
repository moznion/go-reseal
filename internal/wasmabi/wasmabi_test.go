package wasmabi_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/moznion/go-reseal/internal/wasmabi"
)

type request struct {
	key, keyName, purpose, value []byte
	record                       []string
}

func (r request) bytes() []byte {
	var b []byte
	add := func(field []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(field)))
		b = append(b, field...)
	}
	add(r.key)
	add(r.keyName)
	add(r.purpose)
	add(r.value)
	for _, identifier := range r.record {
		add([]byte(identifier))
	}
	return b
}

func example() request {
	return request{
		key: bytes.Repeat([]byte{7}, 32), keyName: []byte("pii"), purpose: []byte("account.email.v1"),
		value: []byte("alice"), record: []string{"tenant-7", "user-42"},
	}
}

func load(t *testing.T, m *wasmabi.Module, b []byte) {
	t.Helper()
	if copy(m.NewRequest(uint32(len(b))), b) != len(b) {
		t.Fatalf("no request of %d bytes", len(b))
	}
}

func encrypt(t *testing.T, m *wasmabi.Module, r request, generation uint32, binding wasmabi.Binding) (wasmabi.Status, []byte) {
	t.Helper()
	load(t, m, r.bytes())
	return m.Encrypt(generation, binding), bytes.Clone(m.Result())
}

func decrypt(t *testing.T, m *wasmabi.Module, r request, binding wasmabi.Binding) (wasmabi.Status, []byte) {
	t.Helper()
	load(t, m, r.bytes())
	return m.Decrypt(binding), bytes.Clone(m.Result())
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The module decrypts every vector except those with the key of 32 zero bytes,
// which it refuses.
func TestFixedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/v1_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Purpose    string   `json:"purpose"`
		Record     []string `json:"record"`
		ID         string   `json:"id"`
		KeyName    string   `json:"key_name"`
		Generation uint32   `json:"generation"`
		Key        string   `json:"key_hex"`
		Plaintext  string   `json:"plaintext_hex"`
		Ciphertext string   `json:"ciphertext_hex"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	var m wasmabi.Module
	count, refused := map[wasmabi.Binding]int{}, map[wasmabi.Binding]int{}
	for i, v := range vectors {
		r := request{key: unhex(t, v.Key), keyName: []byte(v.KeyName), purpose: []byte(v.ID), value: unhex(t, v.Ciphertext)}
		binding := wasmabi.Unbound
		if v.Purpose != "" {
			binding, r.purpose, r.record = wasmabi.Bound, []byte(v.Purpose), v.Record
		}
		count[binding]++
		load(t, &m, r.value)
		if status := m.Generation(); status != wasmabi.OK || binary.BigEndian.Uint32(m.Result()) != v.Generation {
			t.Errorf("vector %d: generation: %d, %x", i, status, m.Result())
		}
		status, got := decrypt(t, &m, r, binding)
		if bytes.Equal(r.key, make([]byte, 32)) {
			refused[binding]++
			if status != wasmabi.KeyUnavailable {
				t.Errorf("vector %d: the zero key: %d, %q", i, status, got)
			}
			continue
		}
		if status != wasmabi.OK || !bytes.Equal(got, unhex(t, v.Plaintext)) {
			t.Errorf("vector %d: %d, %q", i, status, got)
		}
		r.purpose = append(r.purpose, 'x')
		if status, _ := decrypt(t, &m, r, binding); status != wasmabi.AuthenticationFailed {
			t.Errorf("vector %d: another purpose: %d", i, status)
		}
	}
	if count[wasmabi.Bound] == 0 || count[wasmabi.Unbound] == 0 {
		t.Fatalf("vectors: %v", count)
	}
	if refused[wasmabi.Bound] != 1 || refused[wasmabi.Unbound] != 1 {
		t.Fatalf("vectors with the zero key: %v", refused)
	}
}

func TestModuleZeroKeySealsNothing(t *testing.T) {
	var m wasmabi.Module
	for _, binding := range []wasmabi.Binding{wasmabi.Bound, wasmabi.Unbound} {
		r := example()
		r.key = make([]byte, 32)
		if binding == wasmabi.Unbound {
			r.record = nil
		}
		if status, out := encrypt(t, &m, r, 1, binding); status != wasmabi.KeyUnavailable {
			t.Errorf("bound %t: %d, %x", binding, status, out)
		}
	}
}

// A value that somebody made under the key of 32 zero bytes does not open when
// the host passes that key.
func TestModuleZeroKeyOpensNothing(t *testing.T) {
	var m wasmabi.Module
	// The two ciphertexts that FORMAT.md writes out.
	for binding, forged := range map[wasmabi.Binding]string{
		wasmabi.Unbound: "0100000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a336228f1d86866f22c2446229d9383ccb1d95",
		wasmabi.Bound:   "0100000001101316191c1f2225282b2e3134373a3d404346494c4f5255d458a336226200cfbc49fbce9d642bffe3715166aa",
	} {
		r := example()
		r.key, r.value = make([]byte, 32), unhex(t, forged)
		if binding == wasmabi.Unbound {
			r.record = nil
		}
		status, out := decrypt(t, &m, r, binding)
		if status != wasmabi.KeyUnavailable || bytes.Contains(out, []byte("alice")) {
			t.Errorf("bound %t: %d, %q", binding, status, out)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	var m wasmabi.Module
	for _, binding := range []wasmabi.Binding{wasmabi.Bound, wasmabi.Unbound} {
		for _, size := range []int{0, 5, 1 << 20} {
			r := example()
			if binding == wasmabi.Unbound {
				r.record = nil
			}
			plaintext := bytes.Repeat([]byte{1}, size)
			r.value = plaintext
			status, stored := encrypt(t, &m, r, 0xFFFFFFFF, binding)
			if status != wasmabi.OK || len(stored) != size+45 {
				t.Fatalf("size %d: %d, %d bytes", size, status, len(stored))
			}
			if _, again := encrypt(t, &m, r, 0xFFFFFFFF, binding); bytes.Equal(stored, again) {
				t.Fatal("two values with the same nonce")
			}
			r.value = stored
			if status, got := decrypt(t, &m, r, binding); status != wasmabi.OK || !bytes.Equal(got, plaintext) {
				t.Fatalf("size %d: %d", size, status)
			}
		}
	}
}

func TestErrors(t *testing.T) {
	var m wasmabi.Module
	_, stored := encrypt(t, &m, example(), 1, wasmabi.Bound)
	unbound := func(r *request) { r.record = nil }
	for name, c := range map[string]struct {
		change     func(*request)
		generation uint32
		binding    wasmabi.Binding
		encrypt    wasmabi.Status
		decrypt    wasmabi.Status
	}{
		"short key":             {func(r *request) { r.key = r.key[1:] }, 1, wasmabi.Bound, wasmabi.InvalidRequest, wasmabi.InvalidRequest},
		"long key":              {func(r *request) { r.key = append(r.key, 1) }, 1, wasmabi.Bound, wasmabi.InvalidRequest, wasmabi.InvalidRequest},
		"zero key":              {func(r *request) { r.key = make([]byte, 32) }, 1, wasmabi.Bound, wasmabi.KeyUnavailable, wasmabi.KeyUnavailable},
		"another key":           {func(r *request) { r.key[0]++ }, 1, wasmabi.Bound, wasmabi.OK, wasmabi.AuthenticationFailed},
		"generation 0":          {func(*request) {}, 0, wasmabi.Bound, wasmabi.InvalidRequest, wasmabi.OK},
		"no key name":           {func(r *request) { r.keyName = nil }, 1, wasmabi.Bound, wasmabi.InvalidScope, wasmabi.InvalidScope},
		"no purpose":            {func(r *request) { r.purpose = nil }, 1, wasmabi.Bound, wasmabi.InvalidScope, wasmabi.InvalidScope},
		"no purpose, unbound":   {func(r *request) { r.purpose, r.record = nil, nil }, 1, wasmabi.Unbound, wasmabi.InvalidScope, wasmabi.InvalidScope},
		"no record":             {unbound, 1, wasmabi.Bound, wasmabi.InvalidScope, wasmabi.InvalidScope},
		"empty identifiers":     {func(r *request) { r.record = []string{"", ""} }, 1, wasmabi.Bound, wasmabi.InvalidScope, wasmabi.InvalidScope},
		"identifier, not UTF-8": {func(r *request) { r.record[0] = "\xff" }, 1, wasmabi.Bound, wasmabi.InvalidScope, wasmabi.InvalidScope},
		"unbound with a record": {func(*request) {}, 1, wasmabi.Unbound, wasmabi.InvalidScope, wasmabi.InvalidScope},
		"unbound":               {unbound, 1, wasmabi.Unbound, wasmabi.OK, wasmabi.AuthenticationFailed},
		"another record":        {func(r *request) { r.record[1] = "user-43" }, 1, wasmabi.Bound, wasmabi.OK, wasmabi.AuthenticationFailed},
	} {
		r := example()
		c.change(&r)
		if status, out := encrypt(t, &m, r, c.generation, c.binding); status != c.encrypt {
			t.Errorf("%s: encrypt: %d %q, want %d", name, status, out, c.encrypt)
		}
		r.value = stored
		if status, out := decrypt(t, &m, r, c.binding); status != c.decrypt {
			t.Errorf("%s: decrypt: %d %q, want %d", name, status, out, c.decrypt)
		}
	}

	r := example()
	r.value = make([]byte, 1<<20+1)
	if status, _ := encrypt(t, &m, r, 1, wasmabi.Bound); status != wasmabi.InvalidLength {
		t.Errorf("long plaintext: %d", status)
	}
	for name, c := range map[string]struct {
		value []byte
		want  wasmabi.Status
	}{
		"short":        {stored[:44], wasmabi.InvalidLength},
		"version 2":    {append([]byte{2}, stored[1:]...), wasmabi.InvalidFormat},
		"generation 0": {append([]byte{1, 0, 0, 0, 0}, stored[5:]...), wasmabi.InvalidFormat},
	} {
		r.value = c.value
		if status, _ := decrypt(t, &m, r, wasmabi.Bound); status != c.want {
			t.Errorf("%s: decrypt: %d, want %d", name, status, c.want)
		}
		load(t, &m, c.value)
		if status := m.Generation(); status != c.want {
			t.Errorf("%s: generation: %d, want %d", name, status, c.want)
		}
	}
}

// A request that is cut off or whose lengths are wrong is refused, whatever
// it holds, and the error quotes nothing of it.
func TestMalformedRequests(t *testing.T) {
	var m wasmabi.Module
	whole := example().bytes()
	fields := request{key: example().key, keyName: []byte("pii"), purpose: []byte("account.email.v1"), value: []byte("alice")}.bytes()
	for n := 1; n < len(whole); n++ {
		load(t, &m, whole[:n])
		want := wasmabi.InvalidRequest
		switch n {
		case len(fields):
			want = wasmabi.InvalidScope // no identifier
		case len(fields) + 4 + len("tenant-7"):
			want = wasmabi.OK // one identifier
		}
		if status := m.Encrypt(1, wasmabi.Bound); status != want {
			t.Errorf("%d of %d bytes: %d, want %d", n, len(whole), status, want)
		}
	}
	huge := bytes.Clone(whole)
	copy(huge, "\xff\xff\xff\xff")
	load(t, &m, huge)
	if status := m.Decrypt(wasmabi.Bound); status != wasmabi.InvalidRequest {
		t.Errorf("a length beyond the request: %d", status)
	}
	r := example()
	r.record = []string{"secret-identifier\xff"}
	if _, text := encrypt(t, &m, r, 1, wasmabi.Bound); len(text) == 0 || strings.Contains(string(text), "secret") {
		t.Errorf("error %q", text)
	}
}

func TestOperationsNeedARequest(t *testing.T) {
	var m wasmabi.Module
	for name, operation := range map[string]func() wasmabi.Status{
		"encrypt":          func() wasmabi.Status { return m.Encrypt(1, wasmabi.Bound) },
		"encrypt, unbound": func() wasmabi.Status { return m.Encrypt(1, wasmabi.Unbound) },
		"decrypt":          func() wasmabi.Status { return m.Decrypt(wasmabi.Bound) },
		"decrypt, unbound": func() wasmabi.Status { return m.Decrypt(wasmabi.Unbound) },
		"generation":       m.Generation,
	} {
		if status := operation(); status != wasmabi.InvalidRequest || len(m.Result()) == 0 {
			t.Errorf("%s: %d, %q", name, status, m.Result())
		}
	}
	// A request that fails is overwritten too.
	in := example()
	in.record = nil
	buffer := m.NewRequest(uint32(len(in.bytes())))
	copy(buffer, in.bytes())
	if status := m.Encrypt(1, wasmabi.Bound); status != wasmabi.InvalidScope {
		t.Fatal(status)
	}
	if len(bytes.Trim(buffer, "\x00")) != 0 {
		t.Error("the request that failed is still in memory")
	}
}

func TestRequestsAreUsedOnceAndOverwritten(t *testing.T) {
	var m wasmabi.Module
	for _, size := range []uint32{0, wasmabi.MaxRequestSize + 1, 0xFFFFFFFF} {
		if m.NewRequest(size) != nil {
			t.Errorf("a request of %d bytes", size)
		}
	}
	zero := func(b []byte) bool { return len(bytes.Trim(b, "\x00")) == 0 }

	in := example().bytes()
	buffer := m.NewRequest(uint32(len(in)))
	copy(buffer, in)
	if status := m.Encrypt(1, wasmabi.Bound); status != wasmabi.OK {
		t.Fatal(status)
	}
	if !zero(buffer) {
		t.Error("the request with the key is still in memory")
	}
	result := m.Result()
	if status := m.Encrypt(1, wasmabi.Bound); status != wasmabi.InvalidRequest {
		t.Errorf("a request served twice: %d", status)
	}
	if !zero(result) {
		t.Error("the result is still in memory after the next operation")
	}

	load(t, &m, in)
	m.Encrypt(1, wasmabi.Bound)
	result = m.Result()
	m.Clear()
	if !zero(result) || m.Result() != nil {
		t.Error("the result is still in memory after Clear")
	}
	buffer = m.NewRequest(uint32(len(in)))
	copy(buffer, in)
	m.NewRequest(1)
	if !zero(buffer) {
		t.Error("a request that was replaced is still in memory")
	}
}
