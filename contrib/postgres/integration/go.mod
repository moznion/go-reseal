// Module integration checks contrib/postgres together with the reseal module
// of this repository. It is not meant to be imported: the replace directives
// below point at the working tree, so that the check needs no released
// version of either module.
module github.com/moznion/go-reseal/contrib/postgres/integration

go 1.25.0

require (
	github.com/jackc/pgx/v5 v5.14.1
	github.com/moznion/go-reseal v0.0.0
	github.com/moznion/go-reseal/contrib/postgres v0.0.0
	github.com/moznion/go-reseal/contrib/postgres/pgxnotifier v0.0.0
)

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace (
	github.com/moznion/go-reseal => ../../..
	github.com/moznion/go-reseal/contrib/postgres => ..
	github.com/moznion/go-reseal/contrib/postgres/pgxnotifier => ../pgxnotifier
)
