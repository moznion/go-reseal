module github.com/moznion/go-reseal/contrib/awskms

go 1.25

require (
	github.com/aws/aws-sdk-go-v2 v1.51.2
	github.com/aws/aws-sdk-go-v2/service/kms v1.66.0
	github.com/moznion/go-reseal v0.0.0
)

require (
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.20 // indirect
	github.com/aws/smithy-go v1.32.0 // indirect
)

// The reseal module of this repository. Until both modules are released
// together, the working tree stands in for a version.
replace github.com/moznion/go-reseal => ../..
