//go:build !darwin

package metal

import "vanigo/internal/contracts"

type backendMetal struct{}

func New() contracts.Backend            { return &backendMetal{} }
func (b *backendMetal) Available() bool { return false }
func (b *backendMetal) SelfTest() error { return nil }
func (b *backendMetal) FindFirst(pubsXY []byte, n int, chain contracts.Chain, pat contracts.Matcher) (int, [20]byte, error) {
	return -1, [20]byte{}, nil
}
