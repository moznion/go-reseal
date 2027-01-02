package record_test

import (
	"slices"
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
	for _, call := range [][]record.Identifier{
		{{Name: "tenant", Value: "x"}, {Name: "user", Value: ""}},
		{{Name: "user", Value: ""}, {Name: "tenant", Value: "x"}},
	} {
		before := slices.Clone(call)
		got, err := n.Arrange(call)
		if err != nil || !slices.Equal(got, []string{"x", ""}) {
			t.Errorf("Arrange(%q): %q, %v", call, got, err)
		}
		if !slices.Equal(call, before) {
			t.Errorf("Arrange changed its argument to %q", call)
		}
	}
	for want, call := range map[string][]record.Identifier{
		"the record has 0 identifiers, want 2: tenant, user":                         nil,
		"the record has 1 identifiers, want 2: tenant, user":                         {{Name: "tenant", Value: "x"}},
		"the record has 3 identifiers, want 2: tenant, user":                         {{Name: "tenant", Value: "x"}, {Name: "user", Value: "y"}, {Name: "z", Value: "z"}},
		"record identifier 2 has an unknown name, want: tenant, user":                {{Name: "tenant", Value: "x"}, {Name: "y", Value: "user"}},
		"record identifier 1 has an unknown name, want: tenant, user":                {{Name: "", Value: "x"}, {Name: "user", Value: "y"}},
		"record identifier 2 repeats the name of an earlier one, want: tenant, user": {{Name: "user", Value: ""}, {Name: "user", Value: "y"}},
	} {
		if got, err := n.Arrange(call); err == nil || err.Error() != want || got != nil {
			t.Errorf("Arrange(%q): %q, %v, want %q", call, got, err, want)
		}
	}
}
