package postgres_test

import (
	osexec "os/exec"
	"strings"
	"testing"

	"github.com/moznion/go-reseal/contrib/postgres"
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

// The trigger of NotifySchema notifies on NotifyChannel: the SQL and the
// constant a notifier listens on name the same channel.
func TestNotifySchemaUsesTheChannel(t *testing.T) {
	if postgres.NotifyChannel != "reseal_key_sets" {
		t.Fatalf("the channel is %q; stored triggers notify on reseal_key_sets", postgres.NotifyChannel)
	}
	if n := strings.Count(postgres.NotifySchema, "pg_notify('"+postgres.NotifyChannel+"', '')"); n != 1 {
		t.Fatalf("NotifySchema notifies on %s without a payload %d times, want once", postgres.NotifyChannel, n)
	}
	if n := strings.Count(postgres.NotifySchema, "pg_notify("); n != 1 {
		t.Fatalf("NotifySchema calls pg_notify %d times", n)
	}
}
