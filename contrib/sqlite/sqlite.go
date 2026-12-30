// Package sqlite provides SQLite-backed pieces for reseal's managed package.
// It is a separate module so that the reseal core stays free of database
// dependencies; it uses database/sql only and works with any SQLite driver.
//
// # Files
//
// SQLite serves the processes of one host. Every process on the host must
// open the same files; when several hosts share a key set, use a store on a
// shared database instead. Keep the tables of this package in a file of
// their own, not in a database of the application, and give write access to
// the file and its directory only to the account that maintains them.
//
// The stores never create the file or a table. Create them once when the
// host is set up, and open the pool so that it cannot create a file
// (mode=rw in the DSN of most drivers). Open the file with SQLite's file
// locking, not with nolock=1.
//
// # Key set store
//
// [KeyStore] implements managed.KeyMetadataStore on the tables defined by
// [KeySetSchema]: the key administrator records there which generations a
// key set has, which one is the current one and what each may be used for,
// and a managed.Engine reads it at start and with every refresh.
//
// The KeyStore only reads, each time with a new statement that it ends
// before it returns. Give it a pool that is used for nothing else, so that
// no read runs inside a transaction somebody left open. A connection with
// PRAGMA read_uncommitted on is refused with [ErrReadUncommitted]: in
// shared-cache mode it would read a switch the administrator's connection
// in the same process has not committed.
//
// The triggers of [KeySetSchema] increase a key set's revision with every
// change and refuse to change the real key of a generation, to delete a
// generation or a key set, and to lower a revision, whatever the settings
// of the administrator's connection. A restore of the file to an older
// state lowers revisions all the same; after one, give every key set a
// revision above the highest one the writers have seen before they refresh
// again. The triggers guard against mistakes, not against a process that
// may change the schema of the file.
//
// # Errors
//
// Errors other than the classes below wrap the driver's error, which can
// contain file paths or SQL details. They are meant for the operator's logs
// of the trusted component. managed.Engine does not pass them on; a
// caller that uses a store directly must treat them as sensitive.
//
// # Wrapped keys
//
// [WrappedKeyStore] keeps the wrapped form of real keys in the table of
// [WrappedKeySchema]: what a key management service returned when it
// encrypted a real key, as contrib/awskms uses it. It is optional, and one
// place to keep wrapped keys among others: its Load has the signature such
// a provider of real keys reads wrapped keys with. The table only grows:
// a wrapped key is the only copy of its real key, so no statement changes
// or deletes one.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidArgument reports a nil database, or a name or an ID the tables
// cannot hold.
var ErrInvalidArgument = errors.New("reseal/sqlite: invalid argument")

// synchronousExtra is what PRAGMA synchronous reports for EXTRA.
const synchronousExtra = 3

// durable makes the connection write its commits through to disk, and
// fails when it cannot or when the file has no journal on disk. The caller
// runs it before its transaction: the settings belong to the connection
// and cannot change inside one.
func durable(ctx context.Context, conn *sql.Conn) error {
	// A commit must be on disk before what it records is used. EXTRA also
	// syncs the directory after a journal was deleted: with FULL, a loss of
	// power can bring the journal back and undo the commit. The setting
	// belongs to the connection and cannot change inside a transaction.
	if _, err := conn.ExecContext(ctx, "PRAGMA synchronous = EXTRA"); err != nil {
		return fmt.Errorf("reseal/sqlite: set synchronous: %w", err)
	}
	var synchronous int
	if err := conn.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
		return fmt.Errorf("reseal/sqlite: read synchronous: %w", err)
	}
	if synchronous != synchronousExtra {
		return errors.New("reseal/sqlite: the connection does not write commits through to disk: synchronous must be EXTRA")
	}
	// On macOS fsync leaves the data in the drive's cache; F_FULLFSYNC,
	// which this setting selects, does not. Elsewhere it has no effect.
	if _, err := conn.ExecContext(ctx, "PRAGMA fullfsync = ON"); err != nil {
		return fmt.Errorf("reseal/sqlite: set fullfsync: %w", err)
	}
	var fullfsync int
	if err := conn.QueryRowContext(ctx, "PRAGMA fullfsync").Scan(&fullfsync); err != nil {
		return fmt.Errorf("reseal/sqlite: read fullfsync: %w", err)
	}
	if fullfsync != 1 {
		return errors.New("reseal/sqlite: the connection does not write commits through to disk: fullfsync must be on")
	}
	// Without a journal on disk a commit is not atomic, and a crash in
	// the middle of one can leave the record corrupt.
	var journal string
	if err := conn.QueryRowContext(ctx, "PRAGMA main.journal_mode").Scan(&journal); err != nil {
		return fmt.Errorf("reseal/sqlite: read journal_mode: %w", err)
	}
	switch strings.ToLower(journal) {
	case "delete", "truncate", "persist", "wal":
	default:
		return errors.New("reseal/sqlite: the connection keeps no journal on disk: journal_mode must be DELETE, TRUNCATE, PERSIST or WAL")
	}
	return nil
}
