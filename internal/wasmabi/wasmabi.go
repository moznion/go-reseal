// Package wasmabi is the logic behind the exports of the WebAssembly module
// in the directory wasm: it reads a request, seals or opens one value of the
// stored format, and keeps the result until the host has read it. It has no
// build constraint, so that go test covers it on every platform.
//
// The interface is specified in docs/wasm.md. Keep both in step.
package wasmabi

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/sealed"
)

// Version is the version of the interface. A change that breaks a host needs
// a new one.
const Version = 1

// MaxRequestSize is the largest request: enough for the largest value with
// the longest names, and small enough that a wrong size takes no memory.
const MaxRequestSize = 2 << 20

// lengthSize is the size of the length before each field of a request.
const lengthSize = 4

// Status is what an operation returns to the host. The numbers are part of
// the interface.
type Status int32

// The results of an operation.
const (
	OK Status = iota
	InvalidRequest
	InvalidScope
	InvalidFormat
	InvalidLength
	KeyUnavailable
	AuthenticationFailed
)

// Binding says whether a value belongs to a record. The host chooses it with
// the export it calls, so that a list of identifiers that is empty by mistake
// never gives an unbound value.
type Binding bool

// The two kinds of values.
const (
	Bound   Binding = true
	Unbound Binding = false
)

// Module is the state of one instance: at most one request and one result.
type Module struct {
	request, result []byte
}

// NewRequest discards the request and the result and returns a buffer of size
// bytes for the next request. It returns nil when size is 0 or larger than
// MaxRequestSize.
func (m *Module) NewRequest(size uint32) []byte {
	m.Clear()
	if size == 0 || size > MaxRequestSize {
		return nil
	}
	m.request = make([]byte, size)
	return m.request
}

// Result returns the output of the last operation, or the text of its error.
func (m *Module) Result() []byte { return m.result }

// Clear overwrites the request and the result with zeros and drops them.
func (m *Module) Clear() {
	clear(m.request)
	clear(m.result)
	m.request, m.result = nil, nil
}

// Encrypt seals the value of the request with generation.
func (m *Module) Encrypt(generation uint32, binding Binding) Status {
	return m.run(func(request []byte) ([]byte, error) {
		return encrypt(request, generation, binding)
	})
}

// Decrypt opens the value of the request.
func (m *Module) Decrypt(binding Binding) Status {
	return m.run(func(request []byte) ([]byte, error) {
		return decrypt(request, binding)
	})
}

// Generation reads the generation from the header of the stored value that
// is the whole request. The result is the generation as a big-endian uint32.
func (m *Module) Generation() Status {
	return m.run(func(request []byte) ([]byte, error) {
		generation, err := sealed.ParseHeader(request)
		if err != nil {
			return nil, err
		}
		return binary.BigEndian.AppendUint32(nil, generation), nil
	})
}

// run gives the request to operation and keeps its output. The request holds
// a key, so it serves one operation and is overwritten after it.
func (m *Module) run(operation func(request []byte) ([]byte, error)) Status {
	var out []byte
	err := requestError("there is no request")
	if m.request != nil {
		out, err = operation(m.request)
	}
	m.Clear()
	if err != nil {
		m.result = []byte(err.Error())
		return statusOf(err)
	}
	m.result = out
	return OK
}

func encrypt(request []byte, generation uint32, binding Binding) ([]byte, error) {
	in, err := parse(request)
	if err != nil {
		return nil, err
	}
	scope, err := in.scope(binding)
	if err != nil {
		return nil, err
	}
	if generation == 0 {
		return nil, requestError("generation 0 is reserved")
	}
	if len(in.value) > sealed.MaxPlaintextSize {
		return nil, &sealed.Error{
			Class:  sealed.InvalidLength,
			Detail: fmt.Sprintf("plaintext is longer than %d bytes", sealed.MaxPlaintextSize),
		}
	}
	aead, err := sealed.NewSealingAEAD((*[sealed.KeySize]byte)(in.key))
	if err != nil {
		return nil, err
	}
	return sealed.Seal(aead, scope.ID, scope.KeyName, generation, in.value)
}

func decrypt(request []byte, binding Binding) ([]byte, error) {
	in, err := parse(request)
	if err != nil {
		return nil, err
	}
	scope, err := in.scope(binding)
	if err != nil {
		return nil, err
	}
	if _, err := sealed.ParseHeader(in.value); err != nil {
		return nil, err
	}
	aead, err := sealed.NewAEAD((*[sealed.KeySize]byte)(in.key))
	if err != nil {
		return nil, err
	}
	return sealed.Open(aead, scope.ID, scope.KeyName, in.value)
}

// input is a parsed request. Its slices refer to the request.
type input struct {
	key, keyName, purpose, value []byte
	record                       []string
}

// parse reads the fields of a request: key, key name, purpose, value and
// then the identifiers of the record, each after its length.
func parse(request []byte) (input, error) {
	var in input
	rest := request
	for _, field := range []*[]byte{&in.key, &in.keyName, &in.purpose, &in.value} {
		var ok bool
		if *field, rest, ok = next(rest); !ok {
			return input{}, requestError("the request ends within its fields")
		}
	}
	if len(in.key) != sealed.KeySize {
		return input{}, requestError("the key is not %d bytes long", sealed.KeySize)
	}
	for len(rest) > 0 {
		var identifier []byte
		var ok bool
		if identifier, rest, ok = next(rest); !ok {
			return input{}, requestError("the request ends within an identifier")
		}
		in.record = append(in.record, string(identifier))
	}
	return in, nil
}

// next splits the first field off b.
func next(b []byte) (field, rest []byte, ok bool) {
	if len(b) < lengthSize {
		return nil, nil, false
	}
	size := binary.BigEndian.Uint32(b)
	b = b[lengthSize:]
	if uint64(size) > uint64(len(b)) {
		return nil, nil, false
	}
	return b[:size], b[size:], true
}

// scope returns the Scope under which the value is authenticated.
func (in input) scope(binding Binding) (reseal.Scope, error) {
	scope := reseal.Scope{ID: string(in.purpose), KeyName: string(in.keyName)}
	if !sealed.ValidName(scope.KeyName) {
		return reseal.Scope{}, scopeError("the key name must be 1 to %d bytes of valid UTF-8", sealed.MaxNameSize)
	}
	if binding == Bound {
		return scope.BoundTo(in.record...)
	}
	if len(in.record) > 0 {
		return reseal.Scope{}, scopeError("an unbound value takes no identifiers of a record")
	}
	if !sealed.ValidName(scope.ID) {
		return reseal.Scope{}, scopeError("the purpose must be 1 to %d bytes of valid UTF-8", sealed.MaxNameSize)
	}
	return scope, nil
}

var errInvalidRequest = errors.New("invalid request")

func requestError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errInvalidRequest}, args...)...)
}

func scopeError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{reseal.ErrInvalidScope}, args...)...)
}

// statusOf returns the Status of an error of this package, of Scope.BoundTo
// or of the package sealed.
func statusOf(err error) Status {
	if errors.Is(err, reseal.ErrInvalidScope) {
		return InvalidScope
	}
	var e *sealed.Error
	if !errors.As(err, &e) {
		return InvalidRequest
	}
	switch e.Class {
	case sealed.InvalidFormat:
		return InvalidFormat
	case sealed.InvalidLength:
		return InvalidLength
	case sealed.AuthenticationFailed:
		return AuthenticationFailed
	default:
		return KeyUnavailable
	}
}
