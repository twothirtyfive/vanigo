package noble

import (
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/btcsuite/btcutil/bech32"
	"golang.org/x/crypto/ripemd160"
)

// Chain constants
const (
	ID       = "noble"
	HRP      = "noble"
	Alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l" // allow hrp+data+separator '1' via matcher relaxation
)

var errInvalidDataByte = errors.New("bech32: invalid data byte")

// CompressXY returns 33-byte compressed secp256k1 pubkey from big-endian X,Y.
func CompressXY(x, y [32]byte) [33]byte {
	var out [33]byte
	if y[31]&1 == 1 {
		out[0] = 0x03
	} else {
		out[0] = 0x02
	}
	copy(out[1:], x[:])
	return out
}

func hash160(b []byte) [20]byte {
	sha := sha256.Sum256(b)
	r := ripemd160.New()
	_, _ = r.Write(sha[:])
	var out [20]byte
	copy(out[:], r.Sum(nil))
	return out
}

// convertBits: generic 8->5 converter needed by btcutil/bech32.Encode
func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, bool) {
	var ret []byte
	var acc uint
	var bits uint
	maxv := (1 << toBits) - 1
	maxAcc := (1 << (fromBits + toBits - 1)) - 1
	for _, v := range data {
		acc = ((acc << fromBits) | uint(v)) & uint(maxAcc)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			ret = append(ret, byte((acc>>bits)&uint(maxv)))
		}
	}
	if pad {
		if bits > 0 {
			ret = append(ret, byte((acc<<(toBits-bits))&uint(maxv)))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&uint(maxv)) != 0 {
		return nil, false
	}
	return ret, true
}

// FromXY derives the bech32 account string and its 20-byte payload hash.
func FromXY(hrp string, x, y [32]byte) (string, [20]byte, error) {
	c := CompressXY(x, y)
	h := hash160(c[:])
	// bech32.Encode expects 5-bit groups in [0,31]
	data5, ok := convertBits(h[:], 8, 5, true)
	if !ok {
		return "", h, errInvalidDataByte
	}
	s, err := bech32.Encode(strings.ToLower(hrp), data5)
	return s, h, err
}
