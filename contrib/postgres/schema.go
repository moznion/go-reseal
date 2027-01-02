package postgres

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Option configures a KeyStore or a WrappedKeyStore.
type Option func(*options)

type options struct {
	schema string
	err    error
}

// InSchema names the schema of the tables. Both stores require it: their
// statements name every table in this schema, so that the search_path of the
// connection does not choose it. Otherwise another role that may create
// objects in an earlier schema of the path could put a view of the same name
// there, and the functions the view calls would run with the privileges of
// the store.
//
// Only the administrator may own the schema or create objects in it.
//
// The name is used as it is written, also in upper case, as a quoted
// identifier. It must be non-empty UTF-8 without NUL, single quote or
// backslash characters; the constructor fails with [ErrInvalidArgument] otherwise.
// Create the tables in the same schema: run the DDL with that schema as
// the only one of the search_path.
func InSchema(name string) Option {
	return func(o *options) {
		if name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\x00'\\") {
			o.err = fmt.Errorf("%w: a schema name must be non-empty UTF-8 without NUL, single quote or backslash", ErrInvalidArgument)
			return
		}
		o.schema = name
	}
}

func apply(opts []Option) (options, error) {
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.err == nil && o.schema == "" {
		o.err = fmt.Errorf("%w: the option InSchema is missing", ErrInvalidArgument)
	}
	return o, o.err
}

// tables matches the names of the tables in the statements of this package.
var tables = regexp.MustCompile(`\bencryption_(?:key_sets|key_versions|wrapped_keys)\b`)

// in returns the statement with every table named in the schema of o. The
// quoted identifier is valid inside the string literals of the statements as
// well: a schema name holds no quote and no backslash.
func (o options) in(statement string) string {
	schema := `"` + strings.ReplaceAll(o.schema, `"`, `""`) + `".`
	return tables.ReplaceAllStringFunc(statement, func(table string) string { return schema + table })
}
