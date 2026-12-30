// Command mutate checks that the tests notice seeded bugs.
//
// It reads a list of mutations: each replaces one piece of source text by
// another that breaks a property the library promises. For each one it
// applies the replacement, runs the tests of the module, and restores the
// file. A mutation the tests fail on is killed. The command fails when
//
//   - the tests pass with a mutation in place (it survived),
//   - the text to replace is not in the file exactly once, so that a change
//     of the source cannot silently drop a mutation from the list, or
//   - the mutated source does not compile, which says nothing about the
//     tests.
//
// Run it from the root of the repository:
//
//	go run ./internal/mutate -list internal/mutate/mutations.json -module .
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"
)

// mutation is one seeded bug.
type mutation struct {
	// Name says which property the bug breaks.
	Name string `json:"name"`
	// Module is the directory of the Go module whose tests run, relative
	// to the root of the repository.
	Module string `json:"module"`
	// File is the file to change, relative to the root of the repository.
	File string `json:"file"`
	// Old is replaced by New. Old occurs in File exactly once.
	Old string `json:"old"`
	New string `json:"new"`
	// Run, when set, is passed to go test as -run.
	Run string `json:"run,omitempty"`
}

const (
	killed   = "killed"
	survived = "SURVIVED"
	stale    = "STALE"
	broken   = "DOES NOT COMPILE"
)

func main() {
	list := flag.String("list", "internal/mutate/mutations.json", "the file with the mutations")
	module := flag.String("module", "", "run only the mutations of this module directory")
	timeout := flag.Duration("timeout", 5*time.Minute, "the time one run of the tests may take")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	failed, err := run(ctx, *list, *module, *timeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mutate:", err)
		os.Exit(2)
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "mutate: %d mutations were not killed\n", failed)
		os.Exit(1)
	}
}

func run(ctx context.Context, list, module string, timeout time.Duration) (failed int, err error) {
	raw, err := os.ReadFile(list)
	if err != nil {
		return 0, err
	}
	var all []mutation
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&all); err != nil {
		return 0, fmt.Errorf("%s: %w", list, err)
	}
	names := map[string]bool{}
	ran := 0
	for _, m := range all {
		if m.Name == "" || m.Module == "" || m.File == "" || m.Old == "" || m.Old == m.New || names[m.Name] {
			return 0, fmt.Errorf("%s: the mutation %q is incomplete or named twice", list, m.Name)
		}
		names[m.Name] = true
		if module != "" && filepath.Clean(m.Module) != filepath.Clean(module) {
			continue
		}
		ran++
		outcome, detail, err := try(ctx, m, timeout)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", m.Name, err)
		}
		if outcome != killed {
			failed++
		}
		fmt.Printf("%-16s %s\n", outcome, m.Name)
		if outcome != killed && detail != "" {
			fmt.Println(indent(detail))
		}
	}
	if ran == 0 {
		return 0, fmt.Errorf("%s: no mutation for the module %q", list, module)
	}
	fmt.Printf("%d mutations, %d not killed\n", ran, failed)
	return failed, nil
}

// try applies one mutation, runs the tests and restores the file.
func try(ctx context.Context, m mutation, timeout time.Duration) (outcome, detail string, err error) {
	source, err := os.ReadFile(m.File)
	if err != nil {
		return "", "", err
	}
	if n := strings.Count(string(source), m.Old); n != 1 {
		return stale, fmt.Sprintf("the text to replace occurs %d times in %s", n, m.File), nil
	}
	info, err := os.Stat(m.File)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(m.File, []byte(strings.Replace(string(source), m.Old, m.New, 1)), info.Mode()); err != nil {
		return "", "", err
	}
	defer func() {
		if werr := os.WriteFile(m.File, source, info.Mode()); werr != nil && err == nil {
			err = fmt.Errorf("restore %s: %w", m.File, werr)
		}
	}()

	// The mutated source must compile, with its tests: a mutation that
	// does not is no statement about them.
	if out, err := goTest(ctx, m.Module, timeout, "-run", "^$"); err != nil {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		return broken, out, nil
	}
	args := []string{"-timeout", timeout.String()}
	if m.Run != "" {
		args = append(args, "-run", m.Run)
	}
	out, err := goTest(ctx, m.Module, timeout+time.Minute, args...)
	if ctx.Err() != nil {
		return "", "", ctx.Err()
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return survived, "", nil
	case errors.As(err, &exit):
		return killed, "", nil
	default:
		return "", out, err
	}
}

func goTest(ctx context.Context, dir string, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", append(append([]string{"test", "-count=1"}, args...), "./...")...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return tail(string(out), 20), err
}

func tail(s string, lines int) string {
	all := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}

func indent(s string) string {
	return "    " + strings.ReplaceAll(s, "\n", "\n    ")
}
