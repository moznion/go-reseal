// Module integration checks contrib/mysql together with the reseal module of
// this repository. It is not meant to be imported: the replace directives
// below point at the working tree, so that the check needs no released
// version of either module.
module github.com/moznion/go-reseal/contrib/mysql/integration

go 1.26.0

require (
	github.com/go-sql-driver/mysql v1.11.0
	github.com/moznion/go-reseal v0.0.0
	github.com/moznion/go-reseal/contrib/mysql v0.0.0
)

require filippo.io/edwards25519 v1.2.0 // indirect

replace (
	github.com/moznion/go-reseal => ../../..
	github.com/moznion/go-reseal/contrib/mysql => ..
)
