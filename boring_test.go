//go:build boringcrypto && linux && (amd64 || arm64) && !android && !msan && cgo

package reseal_test

import (
	"crypto/boring"
	"testing"
)

// boringBuild says whether the tests are built with BoringCrypto.
const boringBuild = true

// CI checks that this test ran, so that its job cannot test a normal build.
func TestBoringCryptoIsUsed(t *testing.T) {
	if !boring.Enabled() {
		t.Fatal("BoringCrypto is not used")
	}
}
