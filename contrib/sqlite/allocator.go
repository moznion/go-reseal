// Package sqlite provides SQLite-backed pieces for reseal's managed package.
// It is a separate module so that the reseal core stays free of database
// dependencies; it uses database/sql only and works with any SQLite driver.
//
// # Usage allocator
//
// [Allocator] implements managed.UsageAllocator on the table defined by
// [Schema]. The table is the durable record of how many usage slots of each
// real key were handed out.
//
// SQLite serves the processes of one host. Every process on the host that
// uses a real key must open the same usage file; a file per worker gives
// each worker a record of its own, and the same real key is then used
// beyond its limit. When several hosts or containers share a real key, use
// an allocator on a shared database instead.
//
// # A file of its own
//
// The usage record lives in a file that holds nothing of the application:
// only the tables of this package. The application
// must be able to keep its own database locked for writing while a refill
// commits, and a roll-back of the application's transaction must not take
// allocations with it. The Allocator therefore refuses
//
//   - an in-memory or temporary database,
//   - a file that is one of [Config.OtherFiles], also through a symbolic or
//     a hard link,
//   - a connection that has another database attached.
//
// Do not attach the usage file to a connection of the application either.
//
// # No fresh start
//
// The Allocator never creates the file, the table or a row. Create them
// once when the host is set up, and open the pool so that it cannot create
// a file (mode=rw in the DSN of most drivers). When the file is missing at
// start, or was removed or replaced while the process runs, the Allocator
// reports an error: a record that starts again from zero would hand out
// slots a second time. For the same reason the file must not be restored
// to an older state; after a loss or a restore, stop encrypting with the
// affected keys and switch to new ones. The Allocator remembers the highest
// record it saw committed for each real key, and reports
// [ErrRecordWentBack] for the key from then on when the record shows less.
// This finds only what the running process saw: a process that starts
// after the restore is not covered. Neither is a file that is written over
// in place while a process has it open, which SQLite does not support: the
// process can go on with the pages it holds in memory, and then sees
// nothing of the older record.
//
// The Allocator recognizes its file by device and inode number. A file
// system can give the number of a removed file to the next file that is
// created; when that happens while the pool holds no open connection, the
// Allocator does not notice the replacement. Keep the directory of the
// usage file writable for the administrator only.
//
// # Transactions
//
// Each allocation runs on one connection: it sets synchronous to EXTRA and
// fullfsync to ON, so that a commit is on disk before it counts, starts the
// transaction with BEGIN IMMEDIATE, so that the write lock is held before
// the record is read, and commits. FULL is not enough: with a journal that
// is deleted at the commit, a loss of power right after it can bring the
// journal back, and SQLite then rolls the commit back. fullfsync makes
// macOS flush the drive's cache; elsewhere it changes nothing. Set a busy
// timeout in the connection settings; without one a request fails at once
// while another process writes.
//
// Open the file with SQLite's file locking: with nolock=1 or a VFS that
// does not lock, two processes overwrite each other's allocations, and the
// Allocator cannot see that setting.
//
// The connection must keep its journal on disk: the Allocator grants
// nothing unless journal_mode is DELETE, TRUNCATE, PERSIST or WAL. With OFF
// a commit is not atomic, and with MEMORY a crash in the middle of a commit
// can corrupt the file.
//
// The Allocator does not repeat a failed transaction. A busy database and a
// commit whose outcome is unknown are reported as errors; managed.UsageBudget
// asks again with a new request after its back-off.
//
// # Key set store
//
// [KeyStore] implements managed.KeyMetadataStore on the tables defined by
// [KeySetSchema]: the key administrator records there which generations a
// key set has, which one is the current one and what each may be used for,
// and a managed.Engine reads it at start and with every refresh. Keep the
// tables in the usage file or in another file of their own, not in a
// database of the application.
//
// The KeyStore only reads, each time with a new statement that it ends
// before it returns. Give it a pool that is used for nothing else, so that
// no read runs inside a transaction somebody left open. A connection with
// PRAGMA read_uncommitted on is refused with [ErrReadUncommitted]: in
// shared-cache mode it would read a switch the administrator's connection
// in the same process has not committed.
//
// Like the usage record, the tables serve the processes of one host. When
// instances with files of their own use the same real key, keep the key
// sets and the usage record in a shared database instead.
//
// The triggers of [KeySetSchema] increase a key set's revision with every
// change and refuse to change the real key of a generation, to delete a
// generation or a key set, and to lower a revision, whatever the settings
// of the administrator's connection. A restore of the file to an older
// state lowers revisions all the same; after one, give every key set a
// revision above the highest one the writers have seen before they refresh
// again, and if the usage record was set back too, switch to new real keys
// as described above.
//
// # Trust boundary
//
// Every process that can write the file can change the record. Give write
// access to the file and its directory only to the account that runs the
// component trusted with the usage record.
//
// The triggers of [Schema] refuse the statements that would hand out slots
// a second time by mistake: lowering allocated, changing the key ID or the
// limit of a row, deleting a row, and inserting a row for a key that has
// one, also with OR REPLACE. They guard against mistakes, not against a process that
// may change the schema of the file.
//
// # Errors
//
// Errors other than the classes below wrap the driver's error, which can
// contain file paths or SQL details. They are meant for the operator's logs
// of the trusted component. managed.UsageBudget and managed.Engine do not
// pass them on; a caller that uses the Allocator or the KeyStore directly
// must treat them as sensitive.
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
	"database/sql/driver"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

//go:embed schema.sql
var schema string

// Schema is the DDL of the table the Allocator uses, with the triggers that
// keep its record from going back: one statement per element, to be run in
// order, once, when the usage file is set up. The Allocator never creates
// or alters the table.
var Schema = statements(schema)

// Error classes of this package, for use with [errors.Is].
var (
	// ErrInvalidArgument reports an unusable configuration, a key ID that
	// is empty, not valid UTF-8 or contains a NUL character, a declared
	// limit outside 1 to 2^32 or a size outside 1 to 2^63-1.
	ErrInvalidArgument = errors.New("reseal/sqlite: invalid argument")
	// ErrNotGranted reports that the database granted nothing: the key has
	// no row, is disabled, has reached its limit, or is recorded with a
	// limit other than the declared one.
	ErrNotGranted = errors.New("reseal/sqlite: no usage slot granted")
	// ErrRecordWentBack reports that the usage record of the key shows
	// fewer allocated slots than this process saw committed: the file
	// was restored to an older state or lost commits. Slots that were
	// handed out would be handed out again, so the Allocator grants nothing
	// for the key until the process ends. Stop encrypting with the key and
	// switch to a new one.
	ErrRecordWentBack = errors.New("reseal/sqlite: the usage record went back")
	// ErrUnusableFile reports that the usage file is not the dedicated,
	// existing file the Allocator was configured with: it is missing, was
	// replaced, is in memory, is shared with the application, has no usage
	// table, or the connection has another database attached.
	ErrUnusableFile = errors.New("reseal/sqlite: unusable usage file")
)

// maxLimit is the highest limit a real key can have: 2^32 encryptions.
const maxLimit = 1 << 32

// synchronousExtra is what PRAGMA synchronous reports for EXTRA.
const synchronousExtra = 3

// rollbackTimeout bounds the ROLLBACK after a failure; the request's own
// context may have ended by then.
const rollbackTimeout = 5 * time.Second

// The statements name the table in main: a temporary table of the same name
// on the connection would otherwise stand in for the usage record.
const (
	readRow = `
SELECT allocated, max_encryptions, enabled
FROM main.encryption_key_usage
WHERE key_id = ?`

	// record repeats what was read under the write lock, so that a
	// statement that would break the record changes no row.
	record = `
UPDATE main.encryption_key_usage
SET allocated = allocated + ?
WHERE key_id = ? AND enabled = 1
  AND max_encryptions = ?
  AND max_encryptions - allocated >= ?`
)

// Config configures an Allocator.
type Config struct {
	// DB is a pool of connections to the usage file, used for nothing
	// else. Required.
	DB *sql.DB
	// Path is the usage file the connections of DB open. Required. The
	// file must exist.
	Path string
	// OtherFiles are the database files of the application on this host.
	// The usage file must be none of them.
	OtherFiles []string
}

// Allocator records usage slots in SQLite. It is safe for concurrent use.
type Allocator struct {
	db   *sql.DB
	file os.FileInfo
	mark watermark
}

// NewAllocator checks the usage file and returns an Allocator that uses it.
// It reports ErrInvalidArgument for an incomplete configuration and
// ErrUnusableFile when the file is missing, is one of cfg.OtherFiles, is
// not the file the connections open, or has no usage table. It creates
// nothing.
func NewAllocator(ctx context.Context, cfg Config) (*Allocator, error) {
	if cfg.DB == nil || cfg.Path == "" {
		return nil, fmt.Errorf("%w: db and path are required", ErrInvalidArgument)
	}
	// Before the first connection: a driver that may create files must not
	// get the chance to make a missing file look present.
	file, err := os.Stat(cfg.Path)
	if err != nil || !file.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: the file does not exist or is not a regular file", ErrUnusableFile)
	}
	for _, other := range cfg.OtherFiles {
		info, err := os.Stat(other)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// The application has not created its database yet.
		case err != nil:
			// A file that cannot be examined may be the usage file.
			return nil, fmt.Errorf("%w: a database of the application cannot be examined", ErrUnusableFile)
		case os.SameFile(file, info):
			return nil, fmt.Errorf("%w: the file is also a database of the application", ErrUnusableFile)
		}
	}
	a := &Allocator{db: cfg.DB, file: file}

	conn, err := a.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("reseal/sqlite: connect: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := a.checkConn(ctx, conn); err != nil {
		return nil, err
	}
	var tables int
	if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM main.sqlite_schema WHERE type = 'table' AND name = 'encryption_key_usage'").Scan(&tables); err != nil {
		return nil, fmt.Errorf("reseal/sqlite: look up the usage table: %w", err)
	}
	if tables != 1 {
		return nil, fmt.Errorf("%w: the file has no usage table", ErrUnusableFile)
	}
	return a, nil
}

// checkConn verifies that conn has the usage file open as its only database
// and that the file on disk is still the one found at start.
func (a *Allocator) checkConn(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, "PRAGMA database_list")
	if err != nil {
		return fmt.Errorf("reseal/sqlite: list databases: %w", err)
	}
	defer func() { _ = rows.Close() }()
	seen := false
	for rows.Next() {
		var seq int
		var name string
		var file sql.NullString
		if err := rows.Scan(&seq, &name, &file); err != nil {
			return fmt.Errorf("reseal/sqlite: list databases: %w", err)
		}
		switch name {
		case "main":
			if file.String == "" {
				return fmt.Errorf("%w: the connection uses an in-memory or temporary database", ErrUnusableFile)
			}
			// The name the connection opened must still lead to the file
			// found at start: not to none, and not to a replacement.
			opened, err := os.Stat(file.String)
			if err != nil || !os.SameFile(a.file, opened) {
				return fmt.Errorf("%w: the file was removed or replaced, or the connection opened another file", ErrUnusableFile)
			}
			seen = true
		case "temp":
			// SQLite's own schema for temporary objects.
		default:
			return fmt.Errorf("%w: the connection has another database attached", ErrUnusableFile)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reseal/sqlite: list databases: %w", err)
	}
	if !seen {
		return fmt.Errorf("%w: the connection has no main database", ErrUnusableFile)
	}
	return nil
}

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

// Allocate records up to size more slots for keyID and returns the number
// recorded, which is at least 1 and at most size. It grants only when
// maxEncryptions, the limit the caller's ledger declares, equals the limit
// recorded for the key.
//
// It runs one short transaction of its own on one connection and returns a
// number only after the commit succeeded. On any error — including a commit
// whose outcome is unknown — the caller must not use slots from this call;
// the file may have recorded them, and they are then lost.
//
// It returns ErrNotGranted when the key is unknown, disabled or exhausted, or
// when the limits differ, ErrUnusableFile when the file is no longer
// the one found at start, and [ErrRecordWentBack] when the record of the
// key shows fewer slots than this Allocator saw committed, from then on for
// every call. Other errors wrap the driver's error and can
// contain file paths or SQL details.
func (a *Allocator) Allocate(ctx context.Context, keyID string, maxEncryptions, size uint64) (granted uint64, err error) {
	if keyID == "" || !utf8.ValidString(keyID) || strings.ContainsRune(keyID, 0) {
		return 0, fmt.Errorf("%w: key ID must be non-empty UTF-8 without NUL", ErrInvalidArgument)
	}
	if maxEncryptions < 1 || maxEncryptions > maxLimit {
		return 0, fmt.Errorf("%w: declared limit must be 1 to 2^32", ErrInvalidArgument)
	}
	if size < 1 || size > math.MaxInt64 {
		return 0, fmt.Errorf("%w: size must be 1 to 2^63-1", ErrInvalidArgument)
	}
	if a.mark.wentBack(keyID) {
		return 0, ErrRecordWentBack
	}
	conn, err := a.db.Conn(ctx)
	if err != nil {
		return 0, fmt.Errorf("reseal/sqlite: connect: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := a.checkConn(ctx, conn); err != nil {
		return 0, err
	}
	if err := durable(ctx, conn); err != nil {
		return 0, err
	}

	// The transaction is the connection's, so BEGIN, the statements and
	// COMMIT all run on this one connection. IMMEDIATE takes the write lock
	// before the record is read.
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		a.abandonBegin(ctx, conn)
		return 0, fmt.Errorf("reseal/sqlite: begin: %w", err)
	}
	defer func() {
		if err != nil {
			a.rollback(conn)
		}
	}()

	var allocated, limit, enabled int64
	switch err := conn.QueryRowContext(ctx, readRow, keyID).Scan(&allocated, &limit, &enabled); {
	case errors.Is(err, sql.ErrNoRows):
		return 0, fmt.Errorf("%w: key is unknown", ErrNotGranted)
	case err != nil:
		return 0, fmt.Errorf("reseal/sqlite: read: %w", err)
	}
	if a.mark.check(keyID, allocated) {
		return 0, ErrRecordWentBack
	}
	if limit < 1 || limit > maxLimit || allocated < 0 || allocated > limit || (enabled != 0 && enabled != 1) {
		return 0, errors.New("reseal/sqlite: the usage record of the key is out of range")
	}
	if enabled != 1 || uint64(limit) != maxEncryptions || allocated == limit {
		return 0, fmt.Errorf("%w: key is disabled or exhausted, or its limit differs", ErrNotGranted)
	}
	n := min(size, uint64(limit-allocated))

	res, err := conn.ExecContext(ctx, record, int64(n), keyID, limit, int64(n))
	if err != nil {
		return 0, fmt.Errorf("reseal/sqlite: record: %w", err)
	}
	switch changed, err := res.RowsAffected(); {
	case err != nil:
		return 0, fmt.Errorf("reseal/sqlite: record: %w", err)
	case changed != 1:
		return 0, fmt.Errorf("reseal/sqlite: recording changed %d rows, want 1", changed)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return 0, fmt.Errorf("reseal/sqlite: commit: %w", err)
	}
	a.mark.raise(keyID, allocated+int64(n))
	return n, nil
}

// abandonBegin cleans up after a BEGIN that reported an error. A driver
// that stops waiting when the context ends can report an error for a BEGIN
// that SQLite carried out; the connection would then go back to the pool
// with the write lock held, and every process of the host would find the
// file busy. A ROLLBACK ends such a transaction. When it fails, there was
// none — unless the context ended, in which case nothing is known about
// the connection and it is not used again.
func (a *Allocator) abandonBegin(ctx context.Context, conn *sql.Conn) {
	bg, cancel := context.WithTimeout(context.Background(), rollbackTimeout)
	defer cancel()
	if _, err := conn.ExecContext(bg, "ROLLBACK"); err != nil && ctx.Err() != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
}

// rollback ends the transaction of a failed request. A connection whose
// transaction cannot be ended is not returned to the pool: the next request
// on it would run inside the old transaction.
func (a *Allocator) rollback(conn *sql.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), rollbackTimeout)
	defer cancel()
	if _, err := conn.ExecContext(ctx, "ROLLBACK"); err != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
}
