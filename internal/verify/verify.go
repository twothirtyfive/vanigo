// internal/verify/verify.go
package verify

import (
	"errors"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"

	"vanigo/internal/contracts"
)

// FromPriv derives the pubkey from priv and asks the chain to format the address.
// It returns the raw 20-byte address (if applicable), the display string, and an error.
// (For ETH: addr20 is the last 20 bytes of keccak256(pubXY); display is 0x...)
// (For Noble: addr20 is RIPEMD160(SHA256(pubkey)); display is bech32 with HRP.)
func FromPriv(chain contracts.Chain, priv32 [32]byte) (addr20 [20]byte, display string, err error) {
	// Derive secp256k1 pubkey from priv
	privKey := secp.PrivKeyFromBytes(priv32[:])
	if privKey == nil {
		return addr20, "", errors.New("invalid private key")
	}
	pub := privKey.PubKey()
	// Uncompressed serialization: 0x04 || X(32) || Y(32)
	unc := pub.SerializeUncompressed()
	if len(unc) != 65 || unc[0] != 0x04 {
		return addr20, "", errors.New("unexpected uncompressed pubkey")
	}
	var x32, y32 [32]byte
	copy(x32[:], unc[1:33])
	copy(y32[:], unc[33:65])

	// Let the chain compute both raw 20 bytes and printable address
	a20, disp := chain.Derive(x32, y32)
	return a20, disp, nil
}
