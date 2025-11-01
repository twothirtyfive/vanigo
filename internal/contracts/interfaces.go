package contracts

// KeyWalker generates successive private keys and pubkey XY coordinates.
type KeyWalker interface {
	NextRaw() (priv [32]byte, x [32]byte, y [32]byte)
	Skip(k uint64)
	SetStride(n uint32, id uint32)
}

// Chain encapsulates address derivation and display encoding.
type Chain interface {
	ID() string // "eth", "noble"
	Derive(pubX [32]byte, pubY [32]byte) (addr20 [20]byte, display string)
	HRP() string       // "noble" or ""
	Alphabet() string  // allowed charset for display (e.g., hex or bech32 lower)
	ChecksumSpan() int // trailing checksum chars (0 for ETH, 6 for Bech32)
}

// Matcher checks display strings against prefix/suffix constraints.
type Matcher interface {
	Match(s string) bool
	Prefix() string
	Suffix() string
	Base() int
}

// Backend offloads hashing+match for a batch.
// pubsXY is a flattened slice of length n*64 with X||Y for each key.
type Backend interface {
	Available() bool
	SelfTest() error
	FindFirst(pubsXY []byte, n int, chain Chain, pat Matcher) (idx int, addr20 [20]byte, err error)
}
