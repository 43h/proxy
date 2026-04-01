package server

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io/fs"
	"math/rand"
	"net"
	"net/http"
	"time"

	"github.com/gorilla/websocket"

	embedfs "github.com/user/proxy/embed"
	"github.com/user/proxy/internal/config"
	applog "github.com/user/proxy/internal/log"
	"github.com/user/proxy/internal/relay"
	"github.com/user/proxy/internal/vless"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  32 * 1024,
	WriteBufferSize: 32 * 1024,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

// ProxyServer is the main server that listens on :443, handles WebSocket proxy
// and falls back to serving an embedded static website.
type ProxyServer struct {
	cfg        *config.ServerConfig
	uuidSet    map[[16]byte]bool
	nonceCache *vless.NonceCache
	staticFS   http.Handler
}

// New creates a new ProxyServer.
func New(cfg *config.ServerConfig) (*ProxyServer, error) {
	// Parse all user UUIDs
	uuidSet := make(map[[16]byte]bool, len(cfg.Server.Users))
	for _, u := range cfg.Server.Users {
		uid, err := vless.UUIDFromString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse uuid for user %s: %w", u.Name, err)
		}
		uuidSet[uid] = true
	}

	// Setup embedded filesystem
	websiteFS, err := embedfs.WebsiteFS()
	if err != nil {
		return nil, fmt.Errorf("init embed fs: %w", err)
	}

	return &ProxyServer{
		cfg:        cfg,
		uuidSet:    uuidSet,
		nonceCache: vless.NewNonceCache(),
		staticFS:   http.FileServer(http.FS(websiteFS)),
	}, nil
}

// Start begins listening on :443 (TLS) and :80 (redirect).
func (s *ProxyServer) Start() error {
	// Load TLS certificate
	cert, err := tls.LoadX509KeyPair(s.cfg.Server.TLS.Cert, s.cfg.Server.TLS.Key)
	if err != nil {
		return fmt.Errorf("load tls cert: %w", err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// Mimic Nginx cipher suite order to reduce JA3S fingerprint difference
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}

	httpServer := &http.Server{
		Addr:              s.cfg.Server.Listen,
		Handler:           s,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Port 80 HTTP→HTTPS redirect
	go s.startHTTPRedirect()

	applog.Info("server starting on %s", s.cfg.Server.Listen)
	return httpServer.ListenAndServeTLS("", "")
}

// ServeHTTP routes requests: ws_path → WebSocket proxy, everything else → static site.
func (s *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == s.cfg.Server.WSPath {
		s.handleWebSocket(w, r)
		return
	}
	// Serve static website with nginx Server header
	w.Header().Set("Server", "nginx")
	s.staticFS.ServeHTTP(w, r)
}

func (s *ProxyServer) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	wsConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		applog.Warn("ws upgrade failed: %v", err)
		return
	}
	defer wsConn.Close()

	// Read first binary message containing VLESS header
	msgType, msg, err := wsConn.ReadMessage()
	if err != nil {
		applog.Warn("ws read first message: %v", err)
		return
	}
	if msgType != websocket.BinaryMessage {
		s.fallback(wsConn)
		return
	}

	// Decode VLESS request
	req, err := vless.DecodeRequest(bytes.NewReader(msg))
	if err != nil {
		applog.Warn("vless decode: %v", err)
		s.fallback(wsConn)
		return
	}

	// Validate UUID
	if !s.uuidSet[req.UUID] {
		applog.Warn("unknown uuid")
		s.fallback(wsConn)
		return
	}

	// Validate timestamp
	if !vless.ValidateTimestamp(req.Timestamp) {
		applog.Warn("timestamp expired")
		s.fallback(wsConn)
		return
	}

	// Validate HMAC
	if !vless.ValidateHMAC(req) {
		applog.Warn("hmac mismatch")
		s.fallback(wsConn)
		return
	}

	// Check nonce replay
	if !s.nonceCache.Add(req.Nonce) {
		applog.Warn("nonce replay detected")
		s.fallback(wsConn)
		return
	}

	// Connect to target
	target := req.Target()
	applog.Info("proxy → %s", target)

	targetConn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		applog.Error("dial target %s: %v", target, err)
		return
	}
	defer targetConn.Close()

	// If there's remaining data after the VLESS header in the first message,
	// write it to the target
	headerLen := vlessHeaderLen(req)
	if headerLen < len(msg) {
		remaining := msg[headerLen:]
		if _, err := targetConn.Write(remaining); err != nil {
			applog.Error("write remaining to target: %v", err)
			return
		}
	}

	// Bidirectional relay
	wsRW := &wsReadWriteCloser{conn: wsConn}
	relay.Relay(wsRW, targetConn)
}

// fallback returns the static website content with a random delay to prevent timing analysis.
func (s *ProxyServer) fallback(wsConn *websocket.Conn) {
	delay := 500 + rand.Intn(2500) // 500ms - 3000ms
	time.Sleep(time.Duration(delay) * time.Millisecond)
	// Just close — the HTTP response was already sent during upgrade
	wsConn.Close()
}

func (s *ProxyServer) startHTTPRedirect() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		target := "https://" + r.Host + r.RequestURI
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})
	srv := &http.Server{
		Addr:              ":80",
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	applog.Info("http redirect listening on :80")
	if err := srv.ListenAndServe(); err != nil {
		applog.Error("http redirect: %v", err)
	}
}

// vlessHeaderLen calculates the byte length of the VLESS request header.
func vlessHeaderLen(req *vless.Request) int {
	// VER(1) + UUID(16) + Timestamp(8) + Nonce(8) + HMAC(8) + AddonLen(1) + CMD(1) + Port(2) + AddrType(1) = 46
	l := 46
	switch req.AddrType {
	case vless.AddrIPv4:
		l += 4
	case vless.AddrIPv6:
		l += 16
	case vless.AddrDomain:
		l += 1 + len(req.Addr) // length byte + domain
	}
	return l
}

// wsReadWriteCloser adapts a websocket.Conn to io.ReadWriteCloser using binary messages.
type wsReadWriteCloser struct {
	conn   *websocket.Conn
	reader *bytes.Reader
}

func (w *wsReadWriteCloser) Read(p []byte) (int, error) {
	for {
		if w.reader != nil && w.reader.Len() > 0 {
			return w.reader.Read(p)
		}
		msgType, msg, err := w.conn.ReadMessage()
		if err != nil {
			return 0, err
		}
		if msgType != websocket.BinaryMessage {
			continue
		}
		w.reader = bytes.NewReader(msg)
	}
}

func (w *wsReadWriteCloser) Write(p []byte) (int, error) {
	err := w.conn.WriteMessage(websocket.BinaryMessage, p)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsReadWriteCloser) Close() error {
	return w.conn.Close()
}

// Ensure embedfs is used (prevent import cycle detection issues)
var _ fs.FS
