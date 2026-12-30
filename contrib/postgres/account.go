package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrExcessPrivileges reports that the role of the connection can
	// remove the guards of the usage record.
	ErrExcessPrivileges = errors.New("reseal/postgres: the role can remove the guards of the usage record")
	// ErrUnguarded reports that the triggers of [Schema] are missing or
	// disabled on the usage record, or do not fire on the connection.
	ErrUnguarded = errors.New("reseal/postgres: the usage record is not guarded")
)

// account reads what the role of the connection may do to the guards of
// the usage record, and whether the guards are in place. The owner of a
// table disables and drops its triggers; the owner of a trigger's function
// replaces its body; the TRIGGER privilege adds a trigger that changes a
// row after the guard has checked it. A trigger that is enabled fires in
// the session unless session_replication_role is replica.
const account = `
SELECT pg_catalog.current_setting('is_superuser') = 'on',
       pg_catalog.pg_has_role(c.relowner, 'MEMBER'),
       pg_catalog.has_table_privilege(c.oid, 'TRIGGER'),
       COALESCE((SELECT pg_catalog.bool_or(pg_catalog.pg_has_role(p.proowner, 'MEMBER'))
                 FROM pg_catalog.pg_trigger AS t JOIN pg_catalog.pg_proc AS p ON p.oid = t.tgfoid
                 WHERE t.tgrelid = c.oid AND NOT t.tgisinternal), false),
       (SELECT pg_catalog.count(*) FROM pg_catalog.pg_trigger AS t
        WHERE t.tgrelid = c.oid AND NOT t.tgisinternal AND t.tgenabled IN ('O', 'A')
          AND t.tgname IN ('encryption_key_usage_guard', 'encryption_key_usage_no_truncate')),
       pg_catalog.current_setting('session_replication_role')
FROM pg_catalog.pg_class AS c
WHERE c.oid = 'encryption_key_usage'::pg_catalog.regclass`

// CheckAccount reports whether the usage record is guarded and whether the
// role the Allocator connects with can remove the guards. It fails with
//
//   - [ErrUnguarded] when a trigger of [Schema] is missing or disabled on
//     the table, or when session_replication_role keeps triggers from
//     firing on the connection;
//   - [ErrExcessPrivileges] when the role is a superuser, owns the table
//     or a function of its triggers, or holds the TRIGGER privilege on the
//     table, and names what it found.
//
// The Allocator needs SELECT and UPDATE on the table and USAGE on its
// schema, and nothing else. Call CheckAccount when the component starts,
// and refuse to start when it fails. It describes the connection it ran
// on: every connection of the pool must connect with the same role and the
// same settings.
func (a *Allocator) CheckAccount(ctx context.Context) error {
	var (
		superuser, owner, trigger, function bool
		guards                              int
		replication                         string
	)
	err := a.db.QueryRowContext(ctx, a.account).Scan(&superuser, &owner, &trigger, &function, &guards, &replication)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: the table is not found", ErrUnguarded)
	}
	if err != nil {
		return fmt.Errorf("reseal/postgres: check the account: %w", err)
	}
	if guards != 2 {
		return fmt.Errorf("%w: %d of the 2 triggers are in place and enabled", ErrUnguarded, guards)
	}
	if replication == "replica" {
		return fmt.Errorf("%w: session_replication_role is replica", ErrUnguarded)
	}
	var found []string
	for _, c := range []struct {
		what string
		has  bool
	}{
		{"is a superuser", superuser},
		{"owns the table", owner},
		{"owns a function of the triggers", function},
		{"holds the TRIGGER privilege on the table", trigger},
	} {
		if c.has {
			found = append(found, c.what)
		}
	}
	if len(found) != 0 {
		return fmt.Errorf("%w: it %s", ErrExcessPrivileges, strings.Join(found, ", "))
	}
	return nil
}
