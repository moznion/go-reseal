// Package record holds the names of the identifiers that make up a record,
// for the Ciphers of this module.
package record

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Identifier is one identifier of a record and its name. It is an alias of an
// unnamed type, as reseal.Identifier is, so that both are the same type.
type Identifier = struct{ Name, Value string }

// Names are the names of the identifiers of a record, in their order.
type Names struct{ names []string }

// New copies names. It fails when there is none, when one is empty and when
// one repeats.
func New(names []string) (Names, error) {
	if len(names) == 0 {
		return Names{}, errors.New("name the identifiers of the record, or use ForUnbound for values that belong to no record")
	}
	for i, name := range names {
		if name == "" {
			return Names{}, fmt.Errorf("the name of record identifier %d is empty", i+1)
		}
		if slices.Contains(names[:i], name) {
			return Names{}, fmt.Errorf("the name of record identifier %d repeats an earlier one", i+1)
		}
	}
	return Names{slices.Clone(names)}, nil
}

// Arrange returns the values of record in the order of the names. It fails
// when record does not have exactly one identifier for each name. The error
// holds the names n was built with and nothing of record: a caller that
// exchanged a name and its value would find the value in the error.
func (n Names) Arrange(record []Identifier) ([]string, error) {
	if len(record) != len(n.names) {
		return nil, fmt.Errorf("the record has %d identifiers, want %d: %s", len(record), len(n.names), n)
	}
	values := make([]string, len(n.names))
	given := make([]bool, len(n.names))
	for i, id := range record {
		at := slices.Index(n.names, id.Name)
		if at < 0 {
			return nil, fmt.Errorf("record identifier %d has an unknown name, want: %s", i+1, n)
		}
		if given[at] {
			return nil, fmt.Errorf("record identifier %d repeats the name of an earlier one, want: %s", i+1, n)
		}
		values[at], given[at] = id.Value, true
	}
	return values, nil
}

func (n Names) String() string { return strings.Join(n.names, ", ") }
