module github.com/moznion/go-reseal/contrib/awskms

go 1.25

require (
	github.com/aws/aws-sdk-go-v2 v1.51.4
	github.com/aws/aws-sdk-go-v2/service/kms v1.66.2
	github.com/moznion/go-reseal v0.0.1
)

require (
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.22 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.22 // indirect
	github.com/aws/smithy-go v1.33.1 // indirect
)

// In this repository the working tree stands in for that version. The go
// command ignores this directive in a module that requires this one.
replace github.com/moznion/go-reseal => ../..
