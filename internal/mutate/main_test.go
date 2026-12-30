package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every mutation of the list still applies: its text is in its file
// exactly once. A change of the source that moves or rewrites that text
// fails here, in the ordinary tests, and not first in the mutation run.
func TestMutationsApply(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile("mutations.json")
	if err != nil {
		t.Fatal(err)
	}
	var all []mutation
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	if len(all) == 0 {
		t.Fatal("no mutations")
	}
	names := map[string]bool{}
	for _, m := range all {
		if m.Name == "" || names[m.Name] {
			t.Errorf("the name %q is empty or used twice", m.Name)
		}
		names[m.Name] = true
		if m.Old == m.New {
			t.Errorf("%s: changes nothing", m.Name)
		}
		if _, err := os.Stat(filepath.Join(root, m.Module, "go.mod")); err != nil {
			t.Errorf("%s: %s is not a module: %v", m.Name, m.Module, err)
		}
		source, err := os.ReadFile(filepath.Join(root, m.File))
		if err != nil {
			t.Errorf("%s: %v", m.Name, err)
			continue
		}
		if n := strings.Count(string(source), m.Old); n != 1 {
			t.Errorf("%s: the text to replace occurs %d times in %s", m.Name, n, m.File)
		}
	}
}

// The command tells a killed mutation from one that survives, one that
// does not apply and one that does not compile, and restores the file.
func TestTry(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const source = "package m\n\nfunc Limit() int { return 3 }\n\nfunc Unused() int { return 7 }\n"
	write("go.mod", "module example.test/m\n\ngo 1.25\n")
	write("m.go", source)
	write("m_test.go", "package m\n\nimport \"testing\"\n\nfunc TestLimit(t *testing.T) {\n\tif Limit() != 3 {\n\t\tt.Fatal(Limit())\n\t}\n}\n")
	file := filepath.Join(dir, "m.go")
	for want, m := range map[string]mutation{
		killed:   {Old: "return 3", New: "return 4"},
		survived: {Old: "return 7", New: "return 8"},
		stale:    {Old: "return 9", New: "return 1"},
		broken:   {Old: "return 3", New: "return x"},
	} {
		m.Name, m.Module, m.File = want, dir, file
		got, _, err := try(t.Context(), m, 2*60*1e9)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v", want, got, err)
		}
		if after, err := os.ReadFile(file); err != nil || string(after) != source {
			t.Errorf("%s: the file was not restored: %v", want, err)
		}
	}
}
