package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
// does not apply, one that does not compile and one on which go test fails
// without a failing test, and restores the file.
func TestTry(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const source = "package m\n\nfunc Limit() int { return 3 }\n\nfunc Unused() int { return 7 }\n\n" +
		"func Wait() bool { return false }\n\nfunc Ready() bool { return true }\n\nfunc Fine() bool { return true }\n"
	write("go.mod", "module example.test/m\n\ngo 1.25\n")
	write("m.go", source)
	write("m_test.go", `package m

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	if !Ready() {
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestLimit(t *testing.T) {
	if Limit() != 3 {
		t.Fatal(Limit())
	}
}

func TestWait(t *testing.T) {
	if Wait() {
		select {}
	}
}

func TestFine(t *testing.T) {
	if !Fine() {
		panic("not fine")
	}
}
`)
	file := filepath.Join(dir, "m.go")
	for name, m := range map[string]mutation{
		killed:   {Old: "return 3", New: "return 4"},
		survived: {Old: "return 7", New: "return 8"},
		stale:    {Old: "return 9", New: "return 1"},
		broken:   {Old: "return 3", New: "return x"},
		// The test binary ends before it runs a test.
		unproven: {Old: "Ready() bool { return true }", New: "Ready() bool { return false }"},
		// A test that ends its binary failed, although it reports nothing.
		killed + " by a panic":        {Old: "Fine() bool { return true }", New: "Fine() bool { return false }"},
		killed + " at the time limit": {Old: "return false", New: "return true"},
		// The selector takes the test that would notice out of the run.
		survived + " with a selector": {Old: "return 3", New: "return 4", Run: "TestFine"},
		killed + " with a selector":   {Old: "return 3", New: "return 4", Run: "Limit"},
	} {
		m.Name, m.Module, m.File = name, dir, file
		want := ""
		for _, outcome := range []string{killed, survived, stale, broken, unproven} {
			if strings.HasPrefix(name, outcome) {
				want = outcome
			}
		}
		timeout := time.Minute
		if strings.HasSuffix(name, "time limit") {
			timeout = 2 * time.Second
		}
		got, detail, err := newRunner(timeout).try(t.Context(), m)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v\n%s", name, got, err, detail)
		}
		if after, err := os.ReadFile(file); err != nil || string(after) != source {
			t.Errorf("%s: the file was not restored: %v", name, err)
		}
	}

	// A selector that go test refuses, or that selects no test, makes go
	// test fail or pass whatever the source is: neither is a kill or a
	// survival, and the file is not touched.
	for name, selector := range map[string]string{"invalid": "[", "empty": "TestNoSuchTest"} {
		m := mutation{Name: name, Module: dir, File: file, Old: "return 7", New: "return 8", Run: selector}
		got, _, err := newRunner(time.Minute).try(t.Context(), m)
		if err == nil {
			t.Errorf("the %s selector: got %q, want an error", name, got)
		}
		if after, rerr := os.ReadFile(file); rerr != nil || string(after) != source {
			t.Errorf("the %s selector: the file was changed: %v", name, rerr)
		}
	}

	// A list with such a mutation fails as a whole.
	list := filepath.Join(dir, "list.json")
	raw, err := json.Marshal([]mutation{{Name: "invalid", Module: dir, File: file, Old: "return 7", New: "return 8", Run: "["}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(list, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if failed, err := run(t.Context(), list, "", time.Minute); err == nil {
		t.Errorf("a list with an invalid selector: %d not killed and no error", failed)
	}
}

// The tests of this command fail on every change of a mutated text. They
// do not count as tests that notice a mutation.
func TestOwnTestsDoNotKill(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	module, ok := strings.CutSuffix(self, "/internal/mutate")
	if !ok {
		t.Fatalf("self is %q", self)
	}
	write("go.mod", "module "+module+"\n\ngo 1.25\n")
	file := write("m.go", "package m\n\nfunc Limit() int { return 3 }\n")
	write("m_test.go", "package m\n\nimport \"testing\"\n\nfunc TestNothing(t *testing.T) {}\n")
	write("internal/mutate/main_test.go", `package main

import (
	"testing"

	m "`+module+`"
)

func TestApplies(t *testing.T) {
	if m.Limit() != 3 {
		t.Fatal("the text was replaced")
	}
}
`)
	got, detail, err := newRunner(time.Minute).try(t.Context(), mutation{
		Name: "unnoticed", Module: root, File: file, Old: "return 3", New: "return 4",
	})
	if err != nil || got != survived {
		t.Fatalf("got %q, %v, want %q\n%s", got, err, survived, detail)
	}
}
