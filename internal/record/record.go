// Package record holds the names of the identifiers that make up a record,
// for the Ciphers of this module.
package record

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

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

// Check fails when record does not have one identifier for each name. The
// error holds the names and no identifier.
func (n Names) Check(record []string) error {
	if len(record) != len(n.names) {
		return fmt.Errorf("the record has %d identifiers, want %d: %s", len(record), len(n.names), strings.Join(n.names, ", "))
	}
	return nil
}
