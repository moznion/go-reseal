package mysql

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrExcessPrivileges reports that the account of the connection holds a
// privilege that removes the guards of the usage record, or that its
// privileges cannot be read in full.
var ErrExcessPrivileges = errors.New("reseal/mysql: the account can remove the guards of the usage record")

// guardRemoving are the privileges that remove what [Schema] guards the
// record with: DROP empties the table with TRUNCATE or drops it, ALTER
// changes its constraints and its engine, and TRIGGER drops the triggers.
const guardRemoving = "'DROP', 'ALTER', 'TRIGGER'"

// accountPrivileges lists the guard-removing privileges of an account, at
// the three levels a privilege on the table can be granted at. A grant for
// databases names them by a pattern. An account without access to the
// grant tables of the server reads its own rows, which is all this needs.
var accountPrivileges = `
SELECT PRIVILEGE_TYPE, 'on every database' FROM information_schema.USER_PRIVILEGES
WHERE GRANTEE = ? AND PRIVILEGE_TYPE IN (` + guardRemoving + `)
UNION ALL
SELECT PRIVILEGE_TYPE, 'on the database' FROM information_schema.SCHEMA_PRIVILEGES
WHERE GRANTEE = ? AND ? LIKE TABLE_SCHEMA AND PRIVILEGE_TYPE IN (` + guardRemoving + `)
UNION ALL
SELECT PRIVILEGE_TYPE, 'on the table' FROM information_schema.TABLE_PRIVILEGES
WHERE GRANTEE = ? AND TABLE_SCHEMA = ? AND TABLE_NAME = 'encryption_key_usage' AND PRIVILEGE_TYPE IN (` + guardRemoving + `)`

// CheckAccount reports whether the account the Allocator connects with can
// remove the guards of the usage record. It fails with
// [ErrExcessPrivileges] when the account holds DROP, ALTER or TRIGGER on
// the table, on its database or on every database, and names what it
// found. The Allocator needs SELECT and UPDATE on the table and nothing
// else.
//
// Call it when the component starts, and refuse to start when it fails. It
// reads the privileges granted to the account itself. It fails as well
// when a role is active on the connection, because the privileges of roles
// are not read; give the account of the Allocator no role.
func (a *Allocator) CheckAccount(ctx context.Context) error {
	conn, err := a.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("reseal/mysql: check the account: %w", err)
	}
	defer func() { _ = conn.Close() }()

	var account, roles, database []byte
	if err := conn.QueryRowContext(ctx, "SELECT CURRENT_USER(), CURRENT_ROLE(), IFNULL(DATABASE(), '')").Scan(&account, &roles, &database); err != nil {
		return fmt.Errorf("reseal/mysql: check the account: %w", err)
	}
	if string(roles) != "NONE" {
		return fmt.Errorf("%w: a role is active, and the privileges of roles are not read", ErrExcessPrivileges)
	}
	if a.opts.database != "" {
		database = []byte(a.opts.database)
	}
	if len(database) == 0 {
		return fmt.Errorf("%w: the connection has no default database and InDatabase names none", ErrInvalidArgument)
	}
	// The host of an account holds no @; the user may.
	at := strings.LastIndexByte(string(account), '@')
	if at < 0 {
		return fmt.Errorf("reseal/mysql: check the account: the server names the account %q", account)
	}
	grantee := "'" + string(account[:at]) + "'@'" + string(account[at+1:]) + "'"

	rows, err := conn.QueryContext(ctx, accountPrivileges, grantee, grantee, string(database), grantee, string(database))
	if err != nil {
		return fmt.Errorf("reseal/mysql: check the account: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var found []string
	for rows.Next() {
		var privilege, level string
		if err := rows.Scan(&privilege, &level); err != nil {
			return fmt.Errorf("reseal/mysql: check the account: %w", err)
		}
		found = append(found, privilege+" "+level)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reseal/mysql: check the account: %w", err)
	}
	if len(found) != 0 {
		return fmt.Errorf("%w: it holds %s", ErrExcessPrivileges, strings.Join(found, ", "))
	}
	return nil
}
