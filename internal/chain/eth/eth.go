package eth

import (
	"golang.org/x/crypto/sha3"
)

type ChainETH struct{}

func ID() string { return "eth" }

func (ChainETH) ID() string  { return "eth" }
func (ChainETH) HRP() string { return "" }

func (ChainETH) Alphabet() string {
	// lowercase hex (40 chars after 0x)
	return "0123456789abcdef"
}

func (ChainETH) ChecksumSpan() int { return 0 }

// Derive computes Ethereum address: Keccak256(X||Y) -> last 20 bytes.
// Display is lowercase hex with 0x prefix.
func (ChainETH) Derive(x32, y32 [32]byte) (addr20 [20]byte, display string) {
	h := sha3.NewLegacyKeccak256()

	var xy [64]byte
	copy(xy[0:32], x32[:])
	copy(xy[32:64], y32[:])

	h.Write(xy[:])
	var dig [32]byte
	h.Sum(dig[:0])
	copy(addr20[:], dig[12:32])

	// lowercase hex with 0x
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 2+40)
	out[0], out[1] = '0', 'x'
	for i, b := range addr20 {
		out[2+i*2] = hexdigits[b>>4]
		out[3+i*2] = hexdigits[b&0x0F]
	}
	display = string(out)
	return
}
