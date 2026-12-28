package postgres_test

import (
	osexec "os/exec"
	"strings"
	"testing"
)

// The package works with any PostgreSQL driver, so a program that imports
// it must not link pgx: only the tests and the sub-package pgxnotifier use
// that driver.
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
		if strings.Contains(dep, "jackc/") || strings.Contains(dep, "/pgxnotifier") {
			t.Errorf("the package depends on %s", dep)
		}
	}
}
