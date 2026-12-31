//go:build wasip1

// Command wasm is the WebAssembly module that seals and opens values of the
// stored format, for programs in other languages than Go. docs/wasm.md
// specifies its interface; build.sh builds it.
package main

import (
	"unsafe"

	"github.com/moznion/go-reseal/internal/wasmabi"
)

var module wasmabi.Module

// The module is a library: the host calls _initialize and then the exports.
func main() {}

// address returns where b begins in the memory of the module, and 0 for an
// empty b. The collector of Go does not move memory, and module keeps b
// alive.
func address(b []byte) uint32 {
	if len(b) == 0 {
		return 0
	}
	return uint32(uintptr(unsafe.Pointer(unsafe.SliceData(b))))
}

//go:wasmexport reseal_abi_version
func abiVersion() int32 { return wasmabi.Version }

//go:wasmexport reseal_request
func request(size uint32) uint32 { return address(module.NewRequest(size)) }

//go:wasmexport reseal_encrypt
func encrypt(generation uint32) int32 { return int32(module.Encrypt(generation, wasmabi.Bound)) }

//go:wasmexport reseal_encrypt_unbound
func encryptUnbound(generation uint32) int32 {
	return int32(module.Encrypt(generation, wasmabi.Unbound))
}

//go:wasmexport reseal_decrypt
func decrypt() int32 { return int32(module.Decrypt(wasmabi.Bound)) }

//go:wasmexport reseal_decrypt_unbound
func decryptUnbound() int32 { return int32(module.Decrypt(wasmabi.Unbound)) }

//go:wasmexport reseal_generation
func generation() int32 { return int32(module.Generation()) }

//go:wasmexport reseal_result
func result() uint32 { return address(module.Result()) }

//go:wasmexport reseal_result_size
func resultSize() uint32 { return uint32(len(module.Result())) }

//go:wasmexport reseal_clear
func clearAll() { module.Clear() }
