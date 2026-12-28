module github.com/moznion/go-reseal/contrib/mysql

go 1.25.0

require (
	github.com/go-sql-driver/mysql v1.11.0
	github.com/moznion/go-reseal v0.0.0
)

require filippo.io/edwards25519 v1.2.0 // indirect

// The reseal module of this repository. Until both modules are released
// together, the working tree stands in for a version.
replace github.com/moznion/go-reseal => ../..
