package relay

import (
	"io"
	"sync"
)

const bufSize = 32 * 1024 // 32KB

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, bufSize)
		return &b
	},
}

// Relay copies data bidirectionally between two connections.
// When either direction finishes (EOF or error), both connections are closed.
func Relay(conn1, conn2 io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyAndClose := func(dst io.WriteCloser, src io.Reader) {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		io.CopyBuffer(dst, src, *bp)
		// close write direction to signal the other side
		dst.Close()
	}

	go copyAndClose(conn1, conn2)
	go copyAndClose(conn2, conn1)

	wg.Wait()
}
