package matcher

import (
	"fmt"
	"strings"
	"vanigo/internal/contracts"
)

type pat struct {
	pre          string
	suf          string
	alpha        map[rune]bool
	checksumSpan int
	isBech32     bool
}

func New(prefix, suffix, alphabet string, checksumSpan int) (contracts.Matcher, error) {
	prefix = strings.ToLower(prefix)
	suffix = strings.ToLower(suffix)
	m := make(map[rune]bool, len(alphabet))
	for _, r := range alphabet {
		m[r] = true
	}
	// validate chars
	for _, r := range prefix {
		if !m[r] {
			return nil, fmt.Errorf("invalid char %q in prefix for alphabet", r)
		}
	}
	for _, r := range suffix {
		if !m[r] {
			return nil, fmt.Errorf("invalid char %q in suffix for alphabet", r)
		}
	}
	// bech32 alphabets are 32-symbol sets (separator '1' is not part of the alphabet)
	isBech32 := len(m) == 32
	return &pat{pre: prefix, suf: suffix, alpha: m, checksumSpan: checksumSpan, isBech32: isBech32}, nil
}

func (p *pat) Match(s string) bool {
	s = strings.ToLower(s)

	// Determine match window.
	// ETH (hex): strip optional 0x.
	// Bech32 (Cosmos/Noble): match only the data-part (after HRP + '1'),
	// and exclude the trailing checksum span if provided.
	start := 0
	end := len(s)

	if p.isBech32 {
		if i := strings.IndexByte(s, '1'); i >= 0 {
			start = i + 1
		}
		if p.checksumSpan > 0 && end-start >= p.checksumSpan {
			end -= p.checksumSpan
		}
	} else {
		if strings.HasPrefix(s, "0x") {
			start = 2
		}
	}
	if end < start {
		end = start
	}
	window := s[start:end]

	if p.pre != "" && !strings.HasPrefix(window, p.pre) {
		return false
	}
	if p.suf != "" && !strings.HasSuffix(window, p.suf) {
		return false
	}
	return true
}

func (p *pat) Prefix() string { return p.pre }
func (p *pat) Suffix() string { return p.suf }

// Base implements contracts.Matcher.
func (p *pat) Base() int {
	if p.isBech32 {
		return 32
	}
	return 16
}

// ChecksumSpan exposes checksum span for backends that use it (e.g., GPU noble).
func (p *pat) ChecksumSpan() int { return p.checksumSpan }

var _ contracts.Matcher = (*pat)(nil)
