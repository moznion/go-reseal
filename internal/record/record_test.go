package record_test

import (
	"testing"

	"github.com/moznion/go-reseal/internal/record"
)

func TestNames(t *testing.T) {
	for _, names := range [][]string{nil, {}, {""}, {"a", ""}, {"a", "a"}, {"a", "b", "a"}} {
		if _, err := record.New(names); err == nil {
			t.Errorf("New accepted %q", names)
		}
	}
	names := []string{"tenant", "user"}
	n, err := record.New(names)
	if err != nil {
		t.Fatal(err)
	}
	names[0] = "changed"
	const want = "the record has 1 identifiers, want 2: tenant, user"
	if err := n.Check([]string{"x"}); err == nil || err.Error() != want {
		t.Errorf("%v, want %q", err, want)
	}
	if err := n.Check([]string{"x", ""}); err != nil {
		t.Error(err)
	}
	if n.Check(nil) == nil || n.Check([]string{"x", "y", "z"}) == nil {
		t.Error("Check accepted another number of identifiers")
	}
}
