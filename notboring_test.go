//go:build !(boringcrypto && linux && (amd64 || arm64) && !android && !msan && cgo)

package reseal_test

// boringBuild says whether the tests are built with BoringCrypto.
const boringBuild = false
