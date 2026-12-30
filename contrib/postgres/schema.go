package postgres

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Option configures an Allocator, a KeyStore or a WrappedKeyStore.
type Option func(*options)

type options struct {
	schema string
	err    error
}

// InSchema makes the statements name their tables in the given schema
// instead of leaving the choice to the search_path of the connection. A
// name with a schema does not depend on the settings of the role, the
// database or the session, and a temporary table, which comes before every
// schema of the search_path, cannot stand in for it.
//
// The name is used as it is written, also in upper case, as a quoted
// identifier. It must be non-empty UTF-8 without NUL, quote or backslash
// characters; the constructor fails with [ErrInvalidArgument] otherwise.
// Create the tables in the same schema: run the DDL with that schema as
// the only one of the search_path.
func InSchema(name string) Option {
	return func(o *options) {
		if name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\x00'\\") {
			o.err = fmt.Errorf("%w: a schema name must be non-empty UTF-8 without NUL, quote or backslash", ErrInvalidArgument)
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
	return o, o.err
}

// tables matches the names of the tables in the statements of this package.
var tables = regexp.MustCompile(`\bencryption_(?:key_usage|key_sets|key_versions|key_identities|wrapped_keys)\b`)

// in returns the statement with every table named in the schema of o, or
// unchanged when o names none. The quoted identifier is valid inside the
// string literals of the statements as well: a schema name holds no quote
// and no backslash.
func (o options) in(statement string) string {
	if o.schema == "" {
		return statement
	}
	schema := `"` + strings.ReplaceAll(o.schema, `"`, `""`) + `".`
	return tables.ReplaceAllStringFunc(statement, func(table string) string { return schema + table })
}
