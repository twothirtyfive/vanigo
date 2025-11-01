//go:build darwin

package metal

/*
#cgo darwin CFLAGS:   -fobjc-arc
#cgo darwin LDFLAGS:  -framework Metal -framework Foundation
#include <stdlib.h>
#include "metal_bridge.h"
*/
import "C"

import (
	"errors"
	"runtime"
	"strings"
	"unsafe"

	noble "vanigo/internal/chain/noble"
	"vanigo/internal/contracts"
)

type backendMetal struct{}

func New() contracts.Backend            { return &backendMetal{} }
func (b *backendMetal) Available() bool { return true }
func (b *backendMetal) SelfTest() error { return nil }

// FindFirst offloads address hashing+matching to Metal for supported chains.
// pubsXY: n * 64 bytes (big-endian X || Y per key).
func (b *backendMetal) FindFirst(pubsXY []byte, n int, chain contracts.Chain, pat contracts.Matcher) (int, [20]byte, error) {
	var out [20]byte

	// Basic buffer validation
	if n <= 0 || len(pubsXY) < n*64 {
		return -1, out, errors.New("invalid pubs buffer")
	}

	// Normalize patterns for GPU semantics and prepare C strings once.
	// GPU kernels expect:
	//  - ETH: lowercase hex *without* "0x"
	//  - Noble: lowercase bech32 *data-part* (full addr minus "noble1")
	prefix := pat.Prefix()
	suffix := pat.Suffix()

	nprefix, nsuffix := prefix, suffix
	switch chain.ID() {
	case "eth":
		nprefix = strings.TrimPrefix(strings.ToLower(prefix), "0x")
		nsuffix = strings.TrimPrefix(strings.ToLower(suffix), "0x")
	case noble.ID:
		nprefix = strings.ToLower(prefix)
		if strings.HasPrefix(nprefix, "noble1") {
			nprefix = strings.TrimPrefix(nprefix, "noble1")
		}
		// Suffix is checked against data-part tail (+ checksum span), so just lowercase.
		nsuffix = strings.ToLower(suffix)
	default:
		// leave as-is for unknown chains; caller may fall back to CPU
	}

	cpfx := C.CString(nprefix)
	csfx := C.CString(nsuffix)
	defer C.free(unsafe.Pointer(cpfx))
	defer C.free(unsafe.Pointer(csfx))

	pfxn := C.int(len(nprefix))
	sfxn := C.int(len(nsuffix))

	switch chain.ID() {
	case "eth":
		// GPU ETH path (Keccak-256 of uncompressed pubkey w/o 0x04 header, take last 20 bytes; hex match)
		idx := C.metal_keccak_match(
			unsafe.Pointer(&pubsXY[0]), C.int(n),
			cpfx, pfxn,
			csfx, sfxn,
			(*C.uchar)(unsafe.Pointer(&out[0])),
		)
		// Ensure Go sees pubsXY/prefix/suffix as live across the cgo call
		runtime.KeepAlive(pubsXY)
		runtime.KeepAlive(nprefix)
		runtime.KeepAlive(nsuffix)
		return int(idx), out, nil

	case noble.ID:
		// GPU Noble path (SHA-256 -> RIPEMD-160 -> bech32 data-part; optional suffix extension into checksum)
		// Default to full 6-char bech32 checksum unless matcher overrides.
		span := 6
		if mm, ok := pat.(interface{ ChecksumSpan() int }); ok {
			if v := mm.ChecksumSpan(); v >= 0 && v <= 6 {
				span = v
			} else if v > 6 {
				span = 6
			} else {
				span = 0
			}
		}
		cs := C.int(span)

		idx := C.metal_noble_match(
			unsafe.Pointer(&pubsXY[0]), C.int(n),
			cpfx, pfxn,
			csfx, sfxn,
			cs,
			(*C.uchar)(unsafe.Pointer(&out[0])),
		)
		runtime.KeepAlive(pubsXY)
		runtime.KeepAlive(nprefix)
		runtime.KeepAlive(nsuffix)
		return int(idx), out, nil

	default:
		// Unknown chain: let caller fall back to CPU path.
		return -1, out, nil
	}
}
