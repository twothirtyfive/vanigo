package cpu

import (
	"encoding/hex"
	"strings"

	eth "vanigo/internal/chain/eth"
	nob "vanigo/internal/chain/noble"
	"vanigo/internal/contracts"
)

type backendCPU struct{}

func New() contracts.Backend { return &backendCPU{} }

func (backendCPU) Available() bool { return true }
func (backendCPU) SelfTest() error { return nil }

func (b *backendCPU) FindFirst(pubsXY []byte, n int, chain contracts.Chain, pat contracts.Matcher) (int, [20]byte, error) {
	var out [20]byte

	// Defensive: clamp n to available XY pairs in pubsXY
	if need := n * 64; len(pubsXY) < need {
		n = len(pubsXY) / 64
	}

	for i := 0; i < n; i++ {
		switch chain.ID() {
		case eth.ID():
			off := i * 64
			var X, Y [32]byte
			copy(X[:], pubsXY[off+0:off+32])
			copy(Y[:], pubsXY[off+32:off+64])

			a20, _ := chain.Derive(X, Y)

			// Match against the exact 40-char lowercase hex (no "0x"),
			// which is what the GPU nibble matcher uses.
			h := hex.EncodeToString(a20[:])
			if pat.Match(h) {
				return i, a20, nil
			}

		case nob.ID:
			off := i * 64
			var x, y [32]byte
			copy(x[:], pubsXY[off:off+32])
			copy(y[:], pubsXY[off+32:off+64])

			addrStr, h20, err := nob.FromXY(nob.HRP, x, y)
			if err != nil {
				continue
			}
			// bech32 normalized
			s := strings.ToLower(addrStr)
			sep := len(nob.HRP) + 1 // e.g., "noble" + '1'
			if len(s) > sep {
				s = s[sep:] // data-part+checksum
			}

			if strings.HasPrefix(s, strings.ToLower(pat.Prefix())) &&
				strings.HasSuffix(s, strings.ToLower(pat.Suffix())) {
				return i, h20, nil
			}
		default:
			// unknown chain; nothing to do
		}
	}
	return -1, out, nil
}
