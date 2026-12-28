// Module integration checks contrib/sqlite against a real SQLite, and
// together with the reseal module of this repository. It is not meant to be
// imported: the replace directives below point at the working tree, and the
// SQLite driver stays out of the requirements of contrib/sqlite itself.
module github.com/moznion/go-reseal/contrib/sqlite/integration

go 1.26.0

require (
	github.com/moznion/go-reseal v0.0.0
	github.com/moznion/go-reseal/contrib/sqlite v0.0.0
	modernc.org/sqlite v1.64.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/sys v0.49.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

replace (
	github.com/moznion/go-reseal => ../../..
	github.com/moznion/go-reseal/contrib/sqlite => ..
)
