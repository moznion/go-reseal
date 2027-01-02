package postgres_test

import (
	"os"
	osexec "os/exec"
	"strings"
	"testing"
)

// The package works with any PostgreSQL driver, so a program that imports
// it must not link pgx: only the module integration uses that driver.
func TestPackageDoesNotLinkPgx(t *testing.T) {
	out, err := osexec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 10 {
		t.Fatalf("go list returned %d packages", len(deps))
	}
	for _, dep := range deps {
		if strings.Contains(dep, "jackc/") {
			t.Errorf("the package depends on %s", dep)
		}
	}
}

// The module requires the reseal module only: a requirement would reach
// every program that uses the package, also through a test.
func TestModuleRequiresNoDriver(t *testing.T) {
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	var required []string
	for _, line := range strings.Split(string(mod), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "require" && fields[1] != "(" {
			required = append(required, fields[1])
		} else if len(fields) >= 2 && strings.Contains(fields[0], "/") && strings.HasPrefix(fields[1], "v") {
			required = append(required, fields[0])
		}
	}
	if len(required) != 1 || required[0] != "github.com/moznion/go-reseal" {
		t.Fatalf("go.mod requires %v", required)
	}
	if _, err := os.Stat("go.sum"); err == nil {
		t.Fatal("go.sum exists: the module has a dependency outside this repository")
	}
}
