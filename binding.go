package reseal

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// boundPrefix begins every Scope.ID that BoundTo builds.
const boundPrefix = "reseal/bound/v1:"

// BoundTo returns a Scope that binds values to one record of the purpose
// s.ID: a value encrypted under it decrypts only under a Scope built from
// the same ID, the same KeyName and the same parts in the same order. A
// stored value that is copied to another record of the same purpose then
// fails with ErrAuthenticationFailed there.
//
// The parts identify the record, for example a tenant and a row:
//
//	scope, err := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}.BoundTo(tenantID, userID)
//
// Use identifiers that never change for the record. The parts are
// authenticated, not hidden, and not stored: the reader supplies them
// again. The ID of the result holds the purpose and every part with its
// length, so that no two different lists of parts give the same ID, and
// begins with "reseal/bound/v1:"; do not begin the ID of a purpose that
// way.
//
// A binding does not detect an older value of the same record that is put
// back. To detect that, add a part that the storage cannot set back, such
// as a counter of the record kept elsewhere.
//
// A part may be empty when another one is not, as in a composite
// identifier with an optional component. Parts that are all empty identify
// no record: an identifier that was never set, such as the zero value of a
// string, would give every such record of the purpose the same binding.
//
// It fails with ErrInvalidScope when s.ID is empty or not valid UTF-8, no
// part is given, every part is empty, a part is not valid UTF-8, or the
// resulting ID is longer than 65535 bytes.
func (s Scope) BoundTo(parts ...string) (Scope, error) {
	if !validName(s.ID) {
		return Scope{}, errorf(ErrInvalidScope, "ID must be 1 to %d bytes of valid UTF-8", maxNameSize)
	}
	if len(parts) == 0 {
		return Scope{}, errorf(ErrInvalidScope, "a binding needs a part that identifies the record")
	}
	// The size and the parts are checked before a byte is written, so that
	// a list that is refused costs no memory, however long it is.
	size, identified := len(boundPrefix), false
	for i := -1; i < len(parts); i++ {
		part := s.ID
		if i >= 0 {
			part = parts[i]
			identified = identified || part != ""
		}
		// Compared with what is left, so that no sum can overflow.
		left := maxNameSize - size
		if len(part) > left || fieldSize(len(part)) > left {
			return Scope{}, errorf(ErrInvalidScope, "the bound ID is longer than %d bytes", maxNameSize)
		}
		if !utf8.ValidString(part) {
			return Scope{}, errorf(ErrInvalidScope, "part %d of the binding is not valid UTF-8", i+1)
		}
		size += fieldSize(len(part))
	}
	if !identified {
		return Scope{}, errorf(ErrInvalidScope, "every part of the binding is empty: it identifies no record")
	}
	var id strings.Builder
	id.Grow(size)
	id.WriteString(boundPrefix)
	writeField(&id, s.ID)
	for _, part := range parts {
		writeField(&id, part)
	}
	return Scope{ID: id.String(), KeyName: s.KeyName}, nil
}

// fieldSize is the number of bytes a field of n bytes takes in a bound ID:
// its length in decimal digits, a colon, the bytes and a comma. The caller
// has checked that n is at most maxNameSize.
func fieldSize(n int) int {
	digits := 1
	for m := n; m >= 10; m /= 10 {
		digits++
	}
	return digits + 1 + n + 1
}

// writeField writes one field: the length says where it ends, whatever
// bytes it holds.
func writeField(id *strings.Builder, part string) {
	var digits [20]byte
	id.Write(strconv.AppendInt(digits[:0], int64(len(part)), 10))
	id.WriteByte(':')
	id.WriteString(part)
	id.WriteByte(',')
}

// Bound reports whether BoundTo built the ID of s: a purpose and one or
// more parts, each with its length, of which at least one is not empty.
func (s Scope) Bound() bool {
	rest, ok := strings.CutPrefix(s.ID, boundPrefix)
	if !ok {
		return false
	}
	fields, identified := 0, false
	for rest != "" {
		digits, after, ok := strings.Cut(rest, ":")
		if !ok || digits == "" || (len(digits) > 1 && digits[0] == '0') {
			return false
		}
		n, err := strconv.Atoi(digits)
		// Atoi accepts a sign; a length BoundTo wrote has none.
		if err != nil || digits[0] < '0' || digits[0] > '9' || n >= len(after) || after[n] != ',' {
			return false
		}
		rest = after[n+1:]
		identified = identified || (fields > 0 && n > 0)
		fields++
	}
	// The purpose, which is not empty, and a part that is not empty.
	return identified && !strings.HasPrefix(s.ID, boundPrefix+"0:")
}

// UnboundScopes says what an Engine does with a Scope that BoundTo did not
// build. With such a Scope every record of a purpose shares one binding:
// whoever can write the storage can copy the stored value of one record to
// another record of the same purpose, and it decrypts there.
type UnboundScopes int

const (
	// RefuseUnbound refuses every operation with a Scope that BoundTo did
	// not build, with ErrInvalidScope. It is the zero value.
	RefuseUnbound UnboundScopes = iota
	// DecryptUnbound lets Decrypt and NeedsRotation use such a Scope, and
	// refuses Encrypt and Reencrypt: for reading the values that were
	// stored without a binding while they are encrypted again under a
	// Scope of BoundTo.
	DecryptUnbound
	// AllowUnbound allows such a Scope everywhere: for values that belong
	// to no record, and for callers that bind the record in the ID
	// themselves.
	AllowUnbound
)

// Allows reports whether the policy lets an operation use scope; sealing
// says whether the operation encrypts. It serves the Engines of this
// module.
func (u UnboundScopes) Allows(scope Scope, sealing bool) bool {
	switch {
	case scope.Bound():
		return true
	case u == AllowUnbound:
		return true
	case u == DecryptUnbound:
		return !sealing
	}
	return false
}

// Valid reports whether u is one of the three policies.
func (u UnboundScopes) Valid() bool { return u >= RefuseUnbound && u <= AllowUnbound }
