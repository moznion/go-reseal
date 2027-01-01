// Command mutate checks that the tests notice seeded bugs.
//
// It reads a list of mutations: each replaces one piece of source text by
// another that breaks a property the library promises. For each one it
// applies the replacement, runs the tests of the module, and restores the
// file. A mutation is killed when a test fails on it: a test that reports
// a failure, or one that was running when its test binary ended in a panic
// or at its time limit. The tests of this command are left out: one of them
// fails on every change of a mutated text, whether or not a test of the
// library notices the bug. The command fails when
//
//   - the tests pass with a mutation in place (it survived),
//   - the text to replace is not in the file exactly once, so that a change
//     of the source cannot silently drop a mutation from the list,
//   - the mutated source does not compile, which says nothing about the
//     tests,
//   - go test fails with a mutation in place although no test failed, or
//   - the tests a mutation selects do not pass, or contain no test, on the
//     unchanged source.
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
	"slices"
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
	unproven = "NO TEST FAILED"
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
	r := newRunner(timeout)
	for _, m := range all {
		if m.Name == "" || m.Module == "" || m.File == "" || m.Old == "" || m.Old == m.New || names[m.Name] {
			return 0, fmt.Errorf("%s: the mutation %q is incomplete or named twice", list, m.Name)
		}
		names[m.Name] = true
		if module != "" && filepath.Clean(m.Module) != filepath.Clean(module) {
			continue
		}
		ran++
		outcome, detail, err := r.try(ctx, m)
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

// self is the import path of this command.
const self = "github.com/moznion/go-reseal/internal/mutate"

// runner runs the tests for the mutations of one list.
type runner struct {
	timeout time.Duration
	// packages holds, per module, the packages whose tests run.
	packages map[string][]string
	// checked holds, per module and selector, whether the tests pass
	// without a mutation.
	checked map[[2]string]error
}

func newRunner(timeout time.Duration) *runner {
	return &runner{timeout: timeout, packages: map[string][]string{}, checked: map[[2]string]error{}}
}

// tested returns the packages of a module without the one of this command,
// whose tests read the source of the others.
func (r *runner) tested(ctx context.Context, module string) ([]string, error) {
	module = filepath.Clean(module)
	if packages, ok := r.packages[module]; ok {
		return packages, nil
	}
	cmd := exec.CommandContext(ctx, "go", "list", "./...")
	cmd.Dir = module
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("list the packages of %s: %w\n%s", module, err, indent(stderr.String()))
	}
	packages := slices.DeleteFunc(strings.Fields(string(out)), func(path string) bool { return path == self })
	if len(packages) == 0 {
		// go test without a package would test the directory instead.
		return nil, fmt.Errorf("%s has no package to test", module)
	}
	r.packages[module] = packages
	return packages, nil
}

// baseline runs the tests a mutation selects on the unchanged source. They
// have to pass, and at least one test has to run: otherwise a failure with
// the mutation in place would say nothing about the mutation.
func (r *runner) baseline(ctx context.Context, m mutation, packages []string) error {
	key := [2]string{filepath.Clean(m.Module), m.Run}
	if err, ok := r.checked[key]; ok {
		return err
	}
	res := goTest(ctx, m.Module, r.timeout+time.Minute, packages, r.args(m)...)
	var err error
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case res.err != nil:
		err = fmt.Errorf("the tests of %s%s do not pass without a mutation: %w\n%s", m.Module, selector(m), res.err, indent(res.output))
	case res.passed == 0:
		err = fmt.Errorf("the tests of %s%s contain no test that passes", m.Module, selector(m))
	}
	r.checked[key] = err
	return err
}

func (r *runner) args(m mutation) []string {
	args := []string{"-json", "-timeout", r.timeout.String()}
	if m.Run != "" {
		args = append(args, "-run", m.Run)
	}
	return args
}

func selector(m mutation) string {
	if m.Run == "" {
		return ""
	}
	return fmt.Sprintf(" with -run %q", m.Run)
}

// try applies one mutation, runs the tests and restores the file.
func (r *runner) try(ctx context.Context, m mutation) (outcome, detail string, err error) {
	source, err := os.ReadFile(m.File)
	if err != nil {
		return "", "", err
	}
	if n := strings.Count(string(source), m.Old); n != 1 {
		return stale, fmt.Sprintf("the text to replace occurs %d times in %s", n, m.File), nil
	}
	packages, err := r.tested(ctx, m.Module)
	if err != nil {
		return "", "", err
	}
	if err := r.baseline(ctx, m, packages); err != nil {
		return "", "", err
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
	// does not is no statement about them. Nothing of it runs here.
	if res := goTest(ctx, m.Module, r.timeout, packages, "-c", "-o", os.DevNull); res.err != nil {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		return broken, res.output, nil
	}
	res := goTest(ctx, m.Module, r.timeout+time.Minute, packages, r.args(m)...)
	if ctx.Err() != nil {
		return "", "", ctx.Err()
	}
	var exit *exec.ExitError
	switch {
	case res.err == nil:
		return survived, "", nil
	case !errors.As(res.err, &exit):
		return "", res.output, res.err
	case len(res.failed) == 0:
		// go test failed, but no test did: the run says nothing about
		// whether a test notices the mutation.
		return unproven, res.output, nil
	default:
		return killed, "", nil
	}
}

// result is what one run of go test showed.
type result struct {
	err    error    // of the go command
	passed int      // tests that passed
	failed []string // tests that failed, or were running when their binary ended
	output string   // the end of what the tests and the go command printed
}

// event is a line of go test -json.
type event struct {
	Action  string
	Package string
	Test    string
	Output  string
}

func goTest(ctx context.Context, dir string, timeout time.Duration, packages []string, args ...string) result {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", slices.Concat([]string{"test", "-count=1"}, args, packages)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	res := read(string(out))
	res.err = err
	return res
}

// read takes the tests that passed and failed from the output of go test
// -json. Lines that are no events, such as errors of the compiler, are
// output as they are.
func read(out string) result {
	var res result
	var text strings.Builder
	running := map[string]map[string]bool{} // per package, the tests that began and did not end
	for line := range strings.Lines(out) {
		var e event
		if !strings.HasPrefix(line, "{") || json.Unmarshal([]byte(line), &e) != nil {
			text.WriteString(line)
			continue
		}
		text.WriteString(e.Output)
		if e.Test == "" {
			if e.Action == "fail" {
				// A binary that ends in a panic, at its time limit or
				// with os.Exit reports no result for the tests it was
				// running: they failed with it.
				for name := range running[e.Package] {
					res.failed = append(res.failed, e.Package+"."+name)
				}
				delete(running, e.Package)
			}
			continue
		}
		switch e.Action {
		case "run":
			if running[e.Package] == nil {
				running[e.Package] = map[string]bool{}
			}
			running[e.Package][e.Test] = true
		case "pass":
			res.passed++
			delete(running[e.Package], e.Test)
		case "fail":
			res.failed = append(res.failed, e.Package+"."+e.Test)
			delete(running[e.Package], e.Test)
		case "skip":
			delete(running[e.Package], e.Test)
		}
	}
	res.output = tail(text.String(), 20)
	return res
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
