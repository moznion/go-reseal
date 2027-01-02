module github.com/moznion/go-reseal/contrib/postgres

go 1.25

require github.com/moznion/go-reseal v0.0.1

// In this repository the working tree stands in for that version. The go
// command ignores this directive in a module that requires this one.
replace github.com/moznion/go-reseal => ../..
