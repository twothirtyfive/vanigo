//go:build cgo && !secp_purego

package walker

/*
#cgo CFLAGS: -I/opt/homebrew/include
#cgo LDFLAGS: -L/opt/homebrew/lib -lsecp256k1
#include <secp256k1.h>
*/
import "C"

import (
	"crypto/rand"
	"unsafe"
)

const backendName = "libsecp256k1(cgo)"

func BackendName() string { return backendName }

// secp256k1 order N (big-endian):
// 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
var secpN = [32]byte{
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE, 0xDC,
	0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E,
	0x8C, 0xD0, 0x36, 0x41, 0x41, 0x00, 0x00, 0x00,
}

// set the final three bytes correctly
func init() {
	secpN[29] = 0x64
	secpN[30] = 0x14
	secpN[31] = 0x01
}

var ctx *C.secp256k1_context

func init() {
	ctx = C.secp256k1_context_create(C.SECP256K1_CONTEXT_SIGN)
	var seed [32]byte
	_, _ = rand.Read(seed[:])
	C.secp256k1_context_randomize(ctx, (*C.uchar)(unsafe.Pointer(&seed[0])))
}

// Walker holds a fixed-width scalar and advances via tweak-add.
type Walker struct {
	priv   [32]byte           // current scalar (big-endian)
	stride [32]byte           // step per NextRaw
	pub    C.secp256k1_pubkey // pub = priv*G
	ready  bool
}

func New() (*Walker, error) {
	w := &Walker{}
	// stride=1
	w.stride[31] = 1

	// random priv in [1, N-1]
	for {
		_, _ = rand.Read(w.priv[:])
		if isZero(&w.priv) || ge(&w.priv, &secpN) {
			continue
		}
		if C.secp256k1_ec_pubkey_create(ctx, &w.pub, (*C.uchar)(unsafe.Pointer(&w.priv[0]))) == 1 {
			w.ready = true
			break
		}
		addSmallModN(&w.priv, 1) // extremely unlikely fallback
	}
	return w, nil
}

// SetStride partitions the space into n streams and chooses stream id.
func (w *Walker) SetStride(n uint32, id uint32) {
	if n == 0 {
		n = 1
	}
	if id >= n {
		id = 0
	}
	// stride = n
	for i := range w.stride {
		w.stride[i] = 0
	}
	w.stride[28] = byte(n >> 24)
	w.stride[29] = byte(n >> 16)
	w.stride[30] = byte(n >> 8)
	w.stride[31] = byte(n)

	// offset stream start by id: priv += id; pub += id*G
	if id != 0 {
		addSmallModN(&w.priv, uint64(id))

		var tweak [32]byte
		tweak[28] = byte(id >> 24)
		tweak[29] = byte(id >> 16)
		tweak[30] = byte(id >> 8)
		tweak[31] = byte(id)

		C.secp256k1_ec_pubkey_tweak_add(ctx, &w.pub, (*C.uchar)(unsafe.Pointer(&tweak[0])))
	}
}

// Skip advances by k steps (cold path).
func (w *Walker) Skip(k uint64) {
	if k == 0 {
		return
	}
	var step [32]byte
	mulWordModN(&step, &w.stride, k) // step = k*stride mod N

	addModN(&w.priv, &w.priv, &step)
	C.secp256k1_ec_pubkey_tweak_add(ctx, &w.pub, (*C.uchar)(unsafe.Pointer(&step[0])))
}

// NextRaw returns (priv, X, Y) and then advances by stride (hot path).
func (w *Walker) NextRaw() (priv [32]byte, x [32]byte, y [32]byte) {
	priv = w.priv

	// serialize pub as uncompressed 65 bytes: 0x04 | X(32) | Y(32)
	var out [65]byte
	outlen := C.size_t(65)
	C.secp256k1_ec_pubkey_serialize(
		ctx,
		(*C.uchar)(unsafe.Pointer(&out[0])),
		(*C.size_t)(unsafe.Pointer(&outlen)),
		&w.pub,
		C.SECP256K1_EC_UNCOMPRESSED,
	)
	copy(x[:], out[1:33])
	copy(y[:], out[33:65])

	// advance by stride: priv += stride; pub += stride*G
	addModN(&w.priv, &w.priv, &w.stride)
	C.secp256k1_ec_pubkey_tweak_add(ctx, &w.pub, (*C.uchar)(unsafe.Pointer(&w.stride[0])))
	return
}

// ---------------- helpers (big-endian 256-bit, mod N) ----------------

func isZero(a *[32]byte) bool {
	for i := 0; i < 32; i++ {
		if a[i] != 0 {
			return false
		}
	}
	return true
}

// ge returns a >= b
func ge(a, b *[32]byte) bool {
	for i := 0; i < 32; i++ {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return true
}

func subRaw(dst, a, b *[32]byte) {
	var borrow uint16
	for i := 31; i >= 0; i-- {
		ai := uint16(a[i])
		bi := uint16(b[i])
		v := int(ai) - int(bi) - int(borrow)
		if v < 0 {
			v += 256
			borrow = 1
		} else {
			borrow = 0
		}
		dst[i] = byte(v)
	}
}

func addRaw(dst, a, b *[32]byte) (carry uint16) {
	for i := 31; i >= 0; i-- {
		s := uint16(a[i]) + uint16(b[i]) + carry
		dst[i] = byte(s)
		carry = s >> 8
	}
	return
}

func addModN(dst, a, b *[32]byte) {
	var t [32]byte
	c := addRaw(&t, a, b)
	if c != 0 || ge(&t, &secpN) {
		subRaw(&t, &t, &secpN)
	}
	*dst = t
}

func addSmallModN(a *[32]byte, k uint64) {
	carry := k
	for i := 31; i >= 0 && carry != 0; i-- {
		s := uint16(a[i]) + uint16(carry&0xFF)
		a[i] = byte(s)
		carry = (carry >> 8) + uint64(s>>8)
	}
	if ge(a, &secpN) {
		subRaw(a, a, &secpN)
	}
}

// mulWordModN computes dst = (a * k) mod N via double-and-add (64 iters).
// Used only in Skip(), so perf impact is negligible.
func mulWordModN(dst, a *[32]byte, k uint64) {
	var res [32]byte
	base := *a
	for i := 0; i < 64; i++ {
		if (k & 1) == 1 {
			addModN(&res, &res, &base)
		}
		k >>= 1
		if k == 0 {
			break
		}
		addModN(&base, &base, &base)
	}
	*dst = res
}
