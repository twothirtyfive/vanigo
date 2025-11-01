//go:build !cgo || secp_purego

package walker

import (
	"crypto/rand"
	"math/big"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const backendName = "pure-go"

func BackendName() string { return backendName }

// Walker increments the private scalar and emits pubkey XY (32+32).
type Walker struct {
	cur    *big.Int
	stride *big.Int
}

var secpN = secp.S256().N

func New() (*Walker, error) {
	// random starting scalar in [1, N-1]
	b, err := rand.Int(rand.Reader, secpN)
	if err != nil {
		return nil, err
	}
	if b.Sign() == 0 {
		b = big.NewInt(1)
	}
	return &Walker{cur: b, stride: big.NewInt(1)}, nil
}

func (w *Walker) SetStride(n uint32, id uint32) {
	if n == 0 {
		n = 1
	}
	if int(id) >= int(n) {
		id = 0
	}
	w.stride = big.NewInt(int64(n))
	// offset by id
	w.cur = new(big.Int).Add(w.cur, big.NewInt(int64(id)))
	w.cur.Mod(w.cur, secpN)
}

func (w *Walker) Skip(k uint64) {
	if k == 0 {
		return
	}
	step := new(big.Int).Mul(w.stride, new(big.Int).SetUint64(k))
	w.cur = new(big.Int).Add(w.cur, step)
	w.cur.Mod(w.cur, secpN)
}

func (w *Walker) NextRaw() (priv [32]byte, x [32]byte, y [32]byte) {
	// priv = cur
	pb := w.cur.Bytes()
	// left-pad to 32
	for i := 0; i < 32-len(pb); i++ {
		priv[i] = 0
	}
	copy(priv[32-len(pb):], pb)

	// pub = priv * G
	pkx, pky := secp.S256().ScalarBaseMult(priv[:])
	xb := pkx.Bytes()
	yb := pky.Bytes()
	for i := 0; i < 32-len(xb); i++ {
		x[i] = 0
	}
	for i := 0; i < 32-len(yb); i++ {
		y[i] = 0
	}
	copy(x[32-len(xb):], xb)
	copy(y[32-len(yb):], yb)

	// advance by stride
	w.cur = new(big.Int).Add(w.cur, w.stride)
	w.cur.Mod(w.cur, secpN)
	return
}
