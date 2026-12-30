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
// It fails with ErrInvalidScope when s.ID is empty or not valid UTF-8, no
// part is given, a part is not valid UTF-8, or the resulting ID is longer
// than 65535 bytes.
func (s Scope) BoundTo(parts ...string) (Scope, error) {
	if !validName(s.ID) {
		return Scope{}, errorf(ErrInvalidScope, "ID must be 1 to %d bytes of valid UTF-8", maxNameSize)
	}
	if len(parts) == 0 {
		return Scope{}, errorf(ErrInvalidScope, "a binding needs a part that identifies the record")
	}
	var id strings.Builder
	id.WriteString(boundPrefix)
	for i, part := range append([]string{s.ID}, parts...) {
		if !utf8.ValidString(part) {
			return Scope{}, errorf(ErrInvalidScope, "part %d of the binding is not valid UTF-8", i)
		}
		// Length, colon, bytes, comma: the length says where a part
		// ends, whatever bytes it holds.
		id.WriteString(strconv.Itoa(len(part)))
		id.WriteByte(':')
		id.WriteString(part)
		id.WriteByte(',')
		if id.Len() > maxNameSize {
			return Scope{}, errorf(ErrInvalidScope, "the bound ID is longer than %d bytes", maxNameSize)
		}
	}
	return Scope{ID: id.String(), KeyName: s.KeyName}, nil
}
