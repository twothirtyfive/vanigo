package pipeline

import "sync"

// pubsPool stores *[]byte where len==cap for (X||Y) pubs: chunk * 64 bytes.
var pubsPool sync.Pool

// GetHostBuf returns a *[]byte sized to bufBytes.
// Call PutHostBuf when done.
func GetHostBuf(bufBytes int) *[]byte {
	if v := pubsPool.Get(); v != nil {
		b := v.(*[]byte)
		if cap(*b) >= bufBytes {
			*b = (*b)[:bufBytes]
			return b
		}
	}
	nb := make([]byte, bufBytes)
	return &nb
}

func PutHostBuf(b *[]byte) {
	// reset to zero length; keep capacity for reuse
	*b = (*b)[:0]
	pubsPool.Put(b)
}
