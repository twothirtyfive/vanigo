package pipeline

import (
	"bytes"
	"context"
	"golang.org/x/crypto/sha3"
	"log"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"vanigo/internal/backend/cpu"
	"vanigo/internal/checkpoint"
	"vanigo/internal/contracts"
	"vanigo/internal/engine/walker"
	"vanigo/internal/verify"
)

type chunk struct {
	privs [][32]byte
	pubs  *[]byte // pooled buffer: n*64 (X||Y); consumer must PutHostBuf
}

func producer(ctx context.Context, paused *atomic.Bool, wg *sync.WaitGroup, out chan<- chunk, size int, strideN, workerID uint32) {
	defer wg.Done()
	w, err := walker.New()
	if err != nil {
		return
	}
	w.SetStride(strideN, workerID)
	for {
		if ctx.Err() != nil {
			return
		}
		if paused.Load() {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		privs := make([][32]byte, size)
		bufBytes := int(size) * 64
		bufPtr := GetHostBuf(bufBytes)
		pubs := *bufPtr // []byte len==bufBytes
		for i := 0; i < size; i++ {
			priv, x, y := w.NextRaw()
			privs[i] = priv
			copy(pubs[i*64+0:i*64+32], x[:])
			copy(pubs[i*64+32:i*64+64], y[:])
		}
		select {
		case out <- chunk{privs: privs, pubs: bufPtr}:
		case <-ctx.Done():
			// drop the buffer on cancel
			PutHostBuf(bufPtr)
			return
		}
	}
}

// Search orchestrates multi-worker ECC → backend hashing/match and returns on first hit.
func Search(ctx context.Context, paused *atomic.Bool, st *checkpoint.State, chain contracts.Chain, backend contracts.Backend, pat contracts.Matcher, workers, chunkSize, batch int, verified bool) (bool, string, []byte) {
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if chunkSize < 16384 {
		chunkSize = 16384
	}
	if batch < chunkSize {
		batch = chunkSize
	}

	// start producers
	pctx, pcancel := context.WithCancel(ctx)
	ch := make(chan chunk, workers*2)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go producer(pctx, paused, &wg, ch, chunkSize, uint32(workers), uint32(i))
	}
	defer func() { pcancel(); wg.Wait() }()

	var ema float64
	const alpha = 0.2
	lastSave := time.Now()
	startTime := time.Now()
	nib := nibs(pat)

	for {
		if ctx.Err() != nil {
			return false, "", nil
		}
		if paused.Load() {
			time.Sleep(10 * time.Millisecond)
			continue
		}

		// fill up to batch with short coalescing timer
		want := batch
		privs := make([][32]byte, 0, want)
		toRelease := make([]*[]byte, 0, workers)
		batchBufPtr := GetHostBuf(want * 64)
		buf := *batchBufPtr
		off := 0

		fillStart := time.Now()
		timer := time.NewTimer(8 * time.Millisecond)
		for len(privs) < want {
			select {
			case ck := <-ch:
				// Coalescing invariant: pubs must line up with privs (64 bytes per pubkey)
				pubs := *ck.pubs
				if len(pubs) != len(ck.privs)*64 {
					// release and fail fast — this is a producer bug
					PutHostBuf(ck.pubs)
					for _, p := range toRelease {
						PutHostBuf(p)
					}
					PutHostBuf(batchBufPtr)
					log.Fatalf("producer invariant failed: pubs=%d privs=%d (expected pubs==privs*64)", len(pubs), len(ck.privs))
				}
				privs = append(privs, ck.privs...)
				copy(buf[off:off+len(pubs)], pubs)
				off += len(pubs)
				toRelease = append(toRelease, ck.pubs)
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(4 * time.Millisecond)
				if len(privs) >= want {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					goto filled
				}
			case <-timer.C:
				if len(privs) > 0 {
					goto filled
				}
				timer.Reset(8 * time.Millisecond)
			case <-ctx.Done():
				// return pooled buffers before exiting
				for _, p := range toRelease {
					PutHostBuf(p)
				}
				PutHostBuf(batchBufPtr)
				return false, "", nil
			}
		}
	filled:
		n := len(privs)

		// Reconcile item count with actual byte length (guard against any misalignment)
		if off%64 != 0 {
			// Defensive: never feed a partial XY to the backend
			// Drop the trailing partial bytes (should not happen) and recompute n.
			off -= off % 64
		}
		nBytes := off / 64
		if nBytes != n {
			// Use the authoritative count from bytes actually copied
			n = nBytes
			if n == 0 {
				for _, p := range toRelease {
					PutHostBuf(p)
				}
				PutHostBuf(batchBufPtr)
				continue
			}
			// Truncate privs to match exactly what was copied to the batch buffer
			if len(privs) > n {
				privs = privs[:n]
			}
		}

		// Final invariants before dispatch
		if off%64 != 0 {
			log.Fatalf("invariant failed: off=%d not multiple of 64", off)
		}
		if n*64 != off {
			log.Fatalf("invariant failed: n*64=%d != off=%d", n*64, off)
		}
		if n != len(privs) {
			log.Fatalf("invariant failed: n=%d privs=%d", n, len(privs))
		}

		idx, addr20, beErr := backend.FindFirst(buf[:off], n, chain, pat)
		// Treat backend errors distinctly from “no match”
		if beErr != nil {
			for _, p := range toRelease {
				PutHostBuf(p)
			}
			PutHostBuf(batchBufPtr)
			log.Fatalf("backend error: %v", beErr)
		}
		// Some backends may return special negative codes via idx; surface them.
		if idx < -1 {
			for _, p := range toRelease {
				PutHostBuf(p)
			}
			PutHostBuf(batchBufPtr)
			log.Fatalf("backend returned error code: %d", idx)
		}

		// If verification mode is on and backend says "no hit", double-check on CPU
		if verified && idx < 0 {
			if vIdx, vAddr, _ := cpu.New().FindFirst(buf[:off], n, chain, pat); vIdx >= 0 {
				// Inspect the exact XY bytes that were hashed at this index
				start := vIdx * 64
				end := start + 64
				if end > off {
					end = off
				}
				xy := buf[start:end]
				// Log the first 8 bytes of X and Y for quick visual comparison
				var xHead, yHead []byte
				if len(xy) >= 8 {
					xHead = xy[:8]
				}
				if len(xy) >= 40 {
					yHead = xy[32:40]
				}
				log.Printf("verified hit @%d: addr20=%x  X[:8]=%x  Y[:8]=%x", vIdx, vAddr, xHead, yHead)

				// Release pooled buffers before aborting to avoid leaks
				for _, p := range toRelease {
					PutHostBuf(p)
				}
				PutHostBuf(batchBufPtr)

				log.Fatalf("backend missed a match at index %d (verified caught it)", vIdx)
			}
		}

		total := time.Since(fillStart)

		// moving average over total time
		if total > 0 {
			r := float64(n) / total.Seconds()
			if ema == 0 {
				ema = r
			} else {
				ema = alpha*r + (1-alpha)*ema
			}
			st.Rate = ema
		}
		st.Tested += uint64(n)

		// periodic status
		if time.Since(lastSave) >= 5*time.Second {
			expSec := expectedSeconds(st.Rate, nib, pat.Base())
			elapsed := time.Since(startTime).Seconds()
			if math.IsInf(expSec, 1) || math.IsNaN(expSec) {
				//fmt.Printf("[status] tested=%d  rate≈%.0f/s  ETA≈n/a\n", st.Tested, st.Rate)
			} else {
				// Compute probability of zero hits so far
				rem := expSec - elapsed
				if rem >= 0 {
					//fmt.Printf("[status] tested=%d  rate≈%.0f/s  ETA≈%s\n", st.Tested, st.Rate, fmtDur(time.Duration(rem)*time.Second))
				} else {
					// Compute probability of zero hits so far
					//M := math.Pow(16.0, float64(nib))
					//p0 := math.Exp(-float64(st.Tested) / M)
					//fmt.Printf("[status] tested=%d  rate≈%.0f/s  ETA≈0s (overdue +%s)  P(no hit)≈%.3f%%\n", st.Tested, st.Rate, fmtDur(time.Duration(-rem)*time.Second), p0*100.0)
				}
			}
			_ = checkpoint.Save(st.Path, st)
			lastSave = time.Now()
		}

		if idx >= 0 {
			// Map back to the private key selected by the backend index and verified
			candPriv := privs[idx]
			addr20v, display, derr := verify.FromPriv(chain, candPriv)
			if derr != nil {
				// If we cannot derive, skip this candidate and continue
				log.Printf("verified: failed to derive from priv at idx=%d: %v", idx, derr)
			} else {
				// Ensure GPU-reported addr20 matches CPU recomputation (exact bytes)
				if !bytes.Equal(addr20v[:], addr20[:]) {
					// Mismatch indicates an index/packing bug; log and continue searching
					log.Printf("verified: GPU addr mismatch at idx=%d (gpu=%x cpu=%x)", idx, addr20, addr20v)
					// At the mismatch site in pipeline/searcher.go
					start := idx * 64
					x := [32]byte{}
					y := [32]byte{}
					copy(x[:], buf[start:start+32])
					copy(y[:], buf[start+32:start+64])

					addrXY, _ := chain.Derive(x, y)

					// Now we have three addresses to compare:
					/// 1) gpu:  addr20 (from backend)
					/// 2) cpu:  addr20v (verify.FromPriv from privs[idx])
					/// 3) cpu: addrXY  (Derive directly from the XY that GPU hashed)

					if !bytes.Equal(addr20[:], addrXY[:]) {
						// GPU hashed -> different result than CPU hashing SAME XY => GPU/path bug
						log.Printf("GPU vs CPU(XY) mismatch idx=%d gpu=%x cpuXY=%x", idx, addr20, addrXY)
					}

					if !bytes.Equal(addrXY[:], addr20v[:]) {
						// CPU hashing of XY ≠ CPU hashing of recomputed pub(XY from priv)
						// => walker serialization or priv→pub mapping bug
						log.Printf("CPU(XY) vs CPU(priv) mismatch idx=%d cpuXY=%x cpuPriv=%x", idx, addrXY, addr20v)
					}
					// cpu Keccak-256(X||Y), take last 20 bytes
					k := sha3.NewLegacyKeccak256() // from golang.org/x/crypto/sha3
					k.Write(x[:])
					k.Write(y[:])
					digK := k.Sum(nil) // 32 bytes

					// cpu SHA3-256(X||Y), take last 20 bytes
					s := sha3.New256() // NIST SHA
					s.Write(x[:])
					s.Write(y[:])
					digS := s.Sum(nil) // 32 bytes

					tailK := digK[12:32]
					tailS := digS[12:32]
					headK := digK[0:20]

					switch {
					case bytes.Equal(addr20[:], tailK):
						log.Printf("GPU matches Keccak tail (unexpected given previous logs)")
					case bytes.Equal(addr20[:], tailS):
						log.Printf("GPU is using SHA3-256 padding (0x06) instead of Keccak (0x01).")
					case bytes.Equal(addr20[:], headK):
						log.Printf("GPU is taking FIRST 20 bytes of Keccak digest, not last 20.")
					default:
						log.Printf("GPU digest selection/endianness bug (doesn't match common variants)")
					}

					// --- extended variant detector (ordering / endianness) ---
					rev := func(b []byte) []byte {
						out := make([]byte, len(b))
						for i := range b {
							out[i] = b[len(b)-1-i]
						}
						return out
					}
					revEach := func(b []byte, k int) []byte {
						out := make([]byte, len(b))
						for i := 0; i < len(b); i += k {
							for j := 0; j < k && i+j < len(b); j++ {
								out[i+j] = b[i+k-1-j]
							}
						}
						return out
					}
					nibbleSwap := func(b []byte) []byte {
						out := make([]byte, len(b))
						for i, v := range b {
							out[i] = (v<<4 | v>>4) & 0xFF
						}
						return out
					}

					// Helpers
					keccak := func(msg []byte) (dig [32]byte) {
						h := sha3.NewLegacyKeccak256()
						h.Write(msg)
						sum := h.Sum(nil)
						copy(dig[:], sum)
						return
					}
					tail := func(dig [32]byte) []byte { return dig[12:32] }

					// Build inputs
					xy := make([]byte, 64)
					copy(xy[0:32], x[:])
					copy(xy[32:64], y[:])

					candidates := []struct {
						label string
						msg   []byte
					}{
						{"Keccak tail of Y||X", append(append([]byte{}, y[:]...), x[:]...)},
						{"Keccak tail of 0x04||X||Y (65 bytes)", append(append([]byte{0x04}, x[:]...), y[:]...)},
						{"Keccak tail of reverse(xy)", rev(xy)},
						{"Keccak tail of reverseEach8(xy)", revEach(xy, 8)},
						{"Keccak tail of reverseEach4(xy)", revEach(xy, 4)},
						{"Keccak tail of nibbleSwap(x)||nibbleSwap(y)", append(nibbleSwap(x[:]), nibbleSwap(y[:])...)},
					}

					matched := false
					for _, c := range candidates {
						d := keccak(c.msg)
						if bytes.Equal(addr20[:], tail(d)) {
							log.Printf("GPU matches: %s", c.label)
							matched = true
							break
						}
					}
					if !matched {
						// Try “full-digest reversed then last-20”
						dk := keccak(xy)
						revDig := rev(dk[:])
						if bytes.Equal(addr20[:], revDig[12:32]) {
							log.Printf("GPU matches: Keccak tail of reverse(digest)")
							matched = true
						}
					}
					if !matched {
						log.Printf("GPU still unmatched after extended variants; likely lane-LE/BE load/store bug in GPU keccak.")
					}

					// After you computed x,y, addrXY, and have addr20 from GPU:

					// 1) Search the whole batch for a CPU-derived address equal to the GPU bytes
					foundAt := -1
					for j := 0; j < n; j++ {
						start := j * 64
						xx := [32]byte{}
						yy := [32]byte{}
						copy(xx[:], buf[start:start+32])
						copy(yy[:], buf[start+32:start+64])
						a, _ := chain.Derive(xx, yy) // CPU Keccak tail( X||Y )
						if bytes.Equal(a[:], addr20[:]) {
							foundAt = j
							break
						}
					}

					switch {
					case foundAt == idx:
						// This would be surprising given the mismatch — included for completeness.
						log.Printf("GPU idx and addr match CPU batch (but earlier triangle said mismatch?)")
					case foundAt >= 0 && foundAt != idx:
						log.Printf("INDEX BUG: GPU addr belongs to batch index %d, not %d", foundAt, idx)
						// Likely causes:
						//  - atomic foundIx overwritten by another thread before outAddr write
						//  - writing outAddr from gid != foundIx
						//  - kernel stride/pointer math off
					default:
						log.Printf("No CPU element in batch matches GPU addr — Keccak squeeze/store path is wrong")
					}
				} else {
					// All good – release buffers then return
					for _, p := range toRelease {
						PutHostBuf(p)
					}
					PutHostBuf(batchBufPtr)
					return true, display, candPriv[:]
				}
			}
		}
		// release pooled buffers for this batch (after ALL uses of `buf`)
		for _, p := range toRelease {
			PutHostBuf(p)
		}
		PutHostBuf(batchBufPtr)
	}
}

func nibs(p contracts.Matcher) int {
	return len(p.Prefix()) + len(p.Suffix())
}

func expectedSeconds(rate float64, nib int, base int) float64 {
	if rate <= 0 {
		return math.Inf(1)
	}
	if base <= 0 {
		base = 16
	}
	return math.Pow(float64(base), float64(nib)) / rate
}
