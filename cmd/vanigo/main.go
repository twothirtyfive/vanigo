package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"vanigo/internal/verify"

	"github.com/btcsuite/btcutil/bech32"

	eth "vanigo/internal/chain/eth"
	noble "vanigo/internal/chain/noble"

	"vanigo/internal/backend/cpu"
	metalbe "vanigo/internal/backend/metal"
	"vanigo/internal/checkpoint"
	"vanigo/internal/contracts"
	"vanigo/internal/matcher"
	"vanigo/internal/pipeline"
)

// printPattern prints the pattern header using the matcher's base and (for Noble) checksum span.
func printPattern(chain contracts.Chain, pat contracts.Matcher, prefix, suffix string, checksumSpan int) {
	base := pat.Base()
	unit := "nibbles"
	if base == 32 {
		unit = "chars"
	}
	total := len(prefix) + len(suffix)
	if chain.ID() == noble.ID {
		fmt.Printf("Pattern: prefix=%q suffix=%q  (%s=%d  difficulty≈%d^%d  checksumSpan=%d)\n",
			prefix, suffix, unit, total, base, total, checksumSpan)
	} else {
		fmt.Printf("Pattern: prefix=%q suffix=%q  (%s=%d  difficulty≈%d^%d)\n",
			prefix, suffix, unit, total, base, total)
	}
}

// humanDuration renders a short mm:ss or hh:mm:ss style for ETAs.
func humanDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	sec := int(d.Seconds() + 0.5)
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	if h > 0 {
		return fmt.Sprintf("%d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%d:%02d", m, s)
}

// statusTicker periodically prints tested, rate, ETA and P(no hit).
// It computes difficulty as base^(len(prefix)+len(suffix)), with base from the matcher (16 for ETH, 32 for Noble).
func statusTicker(ctx context.Context, st *checkpoint.State, pat contracts.Matcher, prefix, suffix string, paused *atomic.Bool) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()

	base := pat.Base()
	L := len(prefix) + len(suffix)
	space := math.Pow(float64(base), float64(L)) // expected trials for one hit

	lastT := time.Now()
	lastN := atomic.LoadUint64(&st.Tested)

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			n := atomic.LoadUint64(&st.Tested)
			dn := float64(n - lastN)
			dt := now.Sub(lastT).Seconds()
			var rate float64
			if dt > 0 {
				rate = dn / dt
			}

			// ETA and P(no hit)
			var etaStr string
			if rate > 0 {
				remaining := space - float64(n)
				if remaining <= 0 {
					etaStr = fmt.Sprintf("0s (overdue +%s)", humanDuration(time.Duration(-remaining/rate)*time.Second))
				} else {
					eta := time.Duration(remaining/rate) * time.Second
					etaStr = humanDuration(eta)
				}
			} else {
				etaStr = "∞"
			}

			// P0 ≈ exp(-n/space) for large space. Clamp for stability.
			var pNoHit float64
			if space > 0 {
				x := -float64(n) / space
				if x < -50 {
					pNoHit = 0
				} else {
					pNoHit = math.Exp(x)
				}
			}

			// Pretty rate
			rateStr := fmt.Sprintf("%.0f", rate)
			switch {
			case rate >= 1e9:
				rateStr = fmt.Sprintf("%.2fG", rate/1e9)
			case rate >= 1e6:
				rateStr = fmt.Sprintf("%.2fM", rate/1e6)
			case rate >= 1e3:
				rateStr = fmt.Sprintf("%.2fK", rate/1e3)
			}

			// Print line
			if paused.Load() {
				fmt.Printf("[status] tested=%d  rate≈%s/s  ETA≈%s  P(no hit)≈%.3f%%  (paused)\n", n, rateStr, etaStr, pNoHit*100)
			} else {
				fmt.Printf("[status] tested=%d  rate≈%s/s  ETA≈%s  P(no hit)≈%.3f%%\n", n, rateStr, etaStr, pNoHit*100)
			}

			lastN = n
			lastT = now
		}
	}
}

// resultFilename builds the output filename for the found address.
// For ETH, use lowercase hex without the 0x; for Noble, use the bech32 address string.
func resultFilename(chain contracts.Chain, display string) string {
	name := canonicalDisplay(chain, display)
	// For ETH filenames, drop 0x prefix to keep filesystem clean.
	if chain.ID() == eth.ID() {
		name = strings.TrimPrefix(name, "0x")
	}
	return name + ".json"
}

// isHex returns true if s consists solely of hex digits.
func isHex(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, c := range s {
		if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')) {
			return false
		}
	}
	return true
}

// convertBits converts data from fromBits to toBits; pad=true for bech32 data-part generation.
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

// canonicalDisplay returns the chain-preferred printable address.
// For ETH we keep hex (with 0x if present). For Noble we ensure bech32 (noble1...).
func canonicalDisplay(chain contracts.Chain, display string) string {
	d := strings.ToLower(display)
	if chain.ID() == noble.ID {
		if strings.HasPrefix(d, noble.HRP+"1") {
			return d
		}
		// If a hex-20 address was passed here, re-encode to bech32 using Noble HRP.
		h := strings.TrimPrefix(d, "0x")
		if len(h) == 40 && isHex(h) {
			b, err := hex.DecodeString(h)
			if err == nil {
				if data5, ok := convertBits(b, 8, 5, true); ok {
					if s, err := bech32.Encode(noble.HRP, data5); err == nil {
						return strings.ToLower(s)
					}
				}
			}
		}
		// Fallback: return original if conversion failed.
		return d
	}
	// ETH: normalize to lowercase, keep 0x if present for display.
	return d
}

// matchesUserPattern verifies the derived address satisfies the user's prefix/suffix,
// using chain-appropriate comparison strings and Noble checksum-span semantics.
func matchesUserPattern(chain contracts.Chain, pat contracts.Matcher, display string, addr20 [20]byte, prefix, suffix string) bool {
	p := strings.ToLower(prefix)
	s := strings.ToLower(suffix)

	if chain.ID() == noble.ID {
		// noble bech32: hrp ('noble') + '1' + data + 6-char checksum
		d := strings.ToLower(display)
		sep := strings.IndexByte(d, '1')
		if sep < 0 || len(d) < sep+1+6 {
			return false
		}
		dataPlusCsum := d[sep+1:]
		data := dataPlusCsum[:len(dataPlusCsum)-6]
		csum := dataPlusCsum[len(dataPlusCsum)-6:]

		span := 0
		if mm, ok := pat.(interface{ ChecksumSpan() int }); ok {
			span = mm.ChecksumSpan()
			if span < 0 {
				span = 0
			}
			if span > 6 {
				span = 6
			}
		}

		window := data
		if span > 0 {
			window = data + csum[:span]
		}
		if len(p) > 0 && !strings.HasPrefix(data, p) {
			return false
		}
		if len(s) > 0 && !strings.HasSuffix(window, s) {
			return false
		}
		return true
	}

	// ETH: match against the lowercase hex of the 20-byte address (no 0x)
	h := hex.EncodeToString(addr20[:])
	return (len(p) == 0 || strings.HasPrefix(h, p)) &&
		(len(s) == 0 || strings.HasSuffix(h, s))
}

func main() {
	var (
		prefix        = flag.String("prefix", "", "prefix (chain-specific alphabet)")
		suffix        = flag.String("suffix", "", "suffix (chain-specific alphabet)")
		workers       = flag.Int("workers", 0, "number of ECC producers (default: NumCPU)")
		chunk         = flag.Int("chunk", 32768, "pubkeys per producer chunk")
		batch         = flag.Int("batch", 262144, "max candidates per backend dispatch")
		gpu           = flag.Bool("gpu", false, "use GPU backend if available")
		chainName     = flag.String("chain", "eth", "chain to target: eth | noble")
		statePath     = flag.String("state", "state.json", "checkpoint state path")
		outDir        = flag.String("out", "found", "directory to write results")
		verifyFlag    = flag.Bool("verify", false, "verify batches on CPU when backend reports no match")
		checksumSpanF = flag.Int("checksum-span", 0, "Noble only: allow suffix to extend into first N checksum chars (0..6)")
	)
	flag.Parse()

	// Chain selection
	var chain contracts.Chain
	switch strings.ToLower(*chainName) {
	case noble.ID:
		chain = noble.ChainNoble{}
	default:
		chain = eth.ChainETH{}
	}

	// Backend selection
	var be contracts.Backend
	if *gpu {
		be = metalbe.New()
		if be.Available() {
			fmt.Println("Backend: Metal (GPU) active — hashing offloaded; CPU keygen is the bottleneck.")
		} else {
			fmt.Printf("Backend: GPU unavailable; falling back to CPU.\n")
			be = cpu.New()
		}
	} else {
		be = cpu.New()
	}

	// Checkpoint
	st := &checkpoint.State{
		Path:      *statePath,
		ChainID:   chain.ID(),
		Workers:   uint32(*workers),
		Chunk:     *chunk,
		Batch:     *batch,
		Tested:    0,
		LastSaved: time.Now(),
	}
	if _, err := os.Stat(*statePath); err == nil {
		if s2, err := checkpoint.Load(*statePath); err == nil {
			if s2.ChainID == chain.ID() {
				st = s2
				fmt.Printf("Resumed: tested=%d\n", st.Tested)
			}
		}
	}

	// Context & signals
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var paused atomic.Bool

	// Hotkeys: p=pause, r=resume, q=quit
	go func() {
		in := bufio.NewReader(os.Stdin)
		for {
			b, err := in.ReadByte()
			if err != nil {
				return
			}
			switch b {
			case 'p', 'P':
				paused.Store(true)
				fmt.Println("\n[control] Paused (press r to resume)")
			case 'r', 'R':
				paused.Store(false)
				fmt.Println("\n[control] Resumed")
			case 'q', 'Q':
				fmt.Println("\n[control] Quit signal received")
				cancel()
				return
			}
		}
	}()

	// Noble checksum span (clamped)
	checksumSpan := 0
	if chain.ID() == noble.ID {
		cs := *checksumSpanF
		if cs < 0 {
			cs = 0
		}
		if cs > 6 {
			cs = 6
		}
		checksumSpan = cs
	}

	// Compile user pattern for the selected chain
	pat, err := matcher.New(*prefix, *suffix, chain.Alphabet(), checksumSpan)
	if err != nil {
		log.Fatalf("pattern: %v", err)
	}

	// difficulty / header line (now that we have pat/base)
	printPattern(chain, pat, *prefix, *suffix, checksumSpan)

	// Background status ticker (uses pat.Base())
	statusCtx, stopStatus := context.WithCancel(ctx)
	go statusTicker(statusCtx, st, pat, *prefix, *suffix, &paused)

	// Run pipeline
	found, _, priv := pipeline.Search(ctx, &paused, st, chain, be, pat, *workers, *chunk, *batch, *verifyFlag)
	if found {
		// Stop status ticker while we write the result
		stopStatus()

		// priv is []byte (length 32) from pipeline.Search
		var priv32 [32]byte
		copy(priv32[:], priv)

		// Recompute address from the private key (canonical, chain-correct)
		addr20, displayAddr, err := verify.FromPriv(chain, priv32)
		if err != nil {
			log.Fatalf("verify: failed to derive address from private key: %v", err)
		}

		// Sanity check that this address satisfies the user pattern (chain-aware & checksum-span aware)
		if !matchesUserPattern(chain, pat, displayAddr, addr20, *prefix, *suffix) {
			log.Fatalf("verify: derived address %q does not satisfy pattern %q/%q",
				displayAddr, *prefix, *suffix)
		}

		// Build filename from display address
		fileName := resultFilename(chain, displayAddr)

		// JSON payload per spec (include addr20 hex and pattern)
		type result struct {
			Chain        string `json:"chain"`                   // "eth" or "noble"
			Address      string `json:"address"`                 // 0x... or noble1...
			PrivHex      string `json:"priv_hex"`                // 64 hex, lowercase
			Addr20Hex    string `json:"addr20_hex"`              // 40 hex, lowercase
			Prefix       string `json:"prefix"`                  // user-selected
			Suffix       string `json:"suffix"`                  // user-selected
			ChecksumSpan int    `json:"checksum_span,omitempty"` // noble only
		}
		out := result{
			Chain:     chain.ID(),
			Address:   displayAddr,
			PrivHex:   hex.EncodeToString(priv32[:]),
			Addr20Hex: hex.EncodeToString(addr20[:]),
			Prefix:    strings.ToLower(*prefix),
			Suffix:    strings.ToLower(*suffix),
			ChecksumSpan: func() int {
				if chain.ID() != noble.ID {
					return 0
				}
				return checksumSpan
			}(),
		}

		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			log.Fatal(err)
		}

		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			log.Fatal(err)
		}
		dest := filepath.Join(*outDir, fileName)
		if err := os.WriteFile(dest, b, 0o600); err != nil {
			log.Fatal(err)
		}
		fmt.Println("Result written:", dest)
		return
	}

	// ensure ticker stops on normal exit
	stopStatus()
	fmt.Println("Exit.")
}
