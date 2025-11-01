package noble

type ChainNoble struct{}

func (ChainNoble) ID() string        { return ID }
func (ChainNoble) Alphabet() string  { return Alphabet + "1" } // allow '1' separator in matching
func (ChainNoble) ChecksumSpan() int { return 6 }
func (ChainNoble) HRP() string       { return HRP } // HRP returns the bech32 human-readable part for Noble.

// Derive returns the 20-byte account hash (HASH160 of compressed pubkey)
// and the bech32-encoded address string "noble1...".
func (ChainNoble) Derive(pubX [32]byte, pubY [32]byte) (addr20 [20]byte, display string) {
	s, h, _ := FromXY(HRP, pubX, pubY)
	return h, s
}
