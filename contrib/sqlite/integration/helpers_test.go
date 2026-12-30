package integration_test

import (
	"context"
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"
)

var ctx = context.Background()

// open returns a pool on path. mode is rw for the running process and rwc
// for the set-up, which alone may create the file.
func open(t *testing.T, path, mode string, pragmas ...string) *sql.DB {
	t.Helper()
	dsn := "file:" + path + "?mode=" + mode + "&_pragma=busy_timeout(5000)"
	for _, p := range pragmas {
		dsn += "&_pragma=" + p
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
