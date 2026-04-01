package transport

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	utls "github.com/refraction-networking/utls"
)

// DialWSS establishes a WebSocket connection to the server using uTLS fingerprinting.
func DialWSS(serverAddr, wsPath, tlsFingerprint string) (*WSConn, error) {
	// Resolve server host for SNI
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		host = serverAddr
	}

	// Establish raw TCP connection
	rawConn, err := net.DialTimeout("tcp", serverAddr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("tcp dial: %w", err)
	}

	// uTLS handshake with browser fingerprint
	tlsConn := utls.UClient(rawConn, &utls.Config{
		ServerName: host,
	}, helloIDFromName(tlsFingerprint))

	if err := tlsConn.Handshake(); err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}

	// WebSocket upgrade over the TLS connection
	wsURL := "wss://" + host + wsPath
	dialer := &websocket.Dialer{
		NetDialTLSContext: nil, // unused, we provide the conn directly
		HandshakeTimeout:  10 * time.Second,
		NetDial: func(network, addr string) (net.Conn, error) {
			return tlsConn, nil
		},
	}

	headers := http.Header{}
	headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	headers.Set("Accept-Language", "en-US,en;q=0.9")

	wsConn, _, err := dialer.Dial(wsURL, headers)
	if err != nil {
		tlsConn.Close()
		return nil, fmt.Errorf("websocket dial: %w", err)
	}

	return NewWSConn(wsConn), nil
}

func helloIDFromName(name string) utls.ClientHelloID {
	switch name {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	default:
		return utls.HelloChrome_Auto
	}
}

// WSConn wraps a gorilla/websocket.Conn to implement io.ReadWriteCloser
// with binary message framing.
type WSConn struct {
	conn   *websocket.Conn
	reader io.Reader
	mu     sync.Mutex // protects writes
}

// NewWSConn wraps a websocket connection.
func NewWSConn(conn *websocket.Conn) *WSConn {
	return &WSConn{conn: conn}
}

func (c *WSConn) Read(p []byte) (int, error) {
	for {
		if c.reader != nil {
			n, err := c.reader.Read(p)
			if err == io.EOF {
				c.reader = nil
				if n > 0 {
					return n, nil
				}
				continue
			}
			return n, err
		}

		msgType, reader, err := c.conn.NextReader()
		if err != nil {
			return 0, err
		}
		if msgType != websocket.BinaryMessage {
			// skip non-binary messages
			continue
		}
		c.reader = reader
	}
}

func (c *WSConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.conn.WriteMessage(websocket.BinaryMessage, p)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *WSConn) Close() error {
	return c.conn.Close()
}
