package vless

import (
	"sync"
	"time"
)

const nonceTTL = 5 * time.Minute
const cleanupInterval = 30 * time.Second

// NonceCache tracks seen nonces to prevent replay attacks.
type NonceCache struct {
	entries sync.Map // [8]byte -> int64 (expire unix timestamp)
	done    chan struct{}
}

// NewNonceCache creates and starts a NonceCache with automatic cleanup.
func NewNonceCache() *NonceCache {
	nc := &NonceCache{
		done: make(chan struct{}),
	}
	go nc.cleanupLoop()
	return nc
}

// Add checks if the nonce has been seen before.
// Returns true if the nonce is fresh (not a replay).
// Returns false if the nonce was already seen (replay detected).
func (nc *NonceCache) Add(nonce [8]byte) bool {
	expireAt := time.Now().Add(nonceTTL).Unix()
	_, loaded := nc.entries.LoadOrStore(nonce, expireAt)
	return !loaded // true = fresh, false = replay
}

// Stop terminates the cleanup goroutine.
func (nc *NonceCache) Stop() {
	close(nc.done)
}

func (nc *NonceCache) cleanupLoop() {
	ticker := time.NewTicker(cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now().Unix()
			nc.entries.Range(func(key, value any) bool {
				if expireAt, ok := value.(int64); ok && now > expireAt {
					nc.entries.Delete(key)
				}
				return true
			})
		case <-nc.done:
			return
		}
	}
}
