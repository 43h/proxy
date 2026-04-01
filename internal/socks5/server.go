package socks5

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	applog "github.com/user/proxy/internal/log"
	"github.com/user/proxy/internal/relay"
	"github.com/user/proxy/internal/transport"
	"github.com/user/proxy/internal/vless"
)

const (
	socks5Version = 0x05
	cmdConnect    = 0x01
	atypIPv4      = 0x01
	atypDomain    = 0x03
	atypIPv6      = 0x04
	methodNoAuth  = 0x00
)

// Server is a SOCKS5 proxy server that forwards connections through VLESS/WSS.
type Server struct {
	ListenAddr     string
	ServerAddr     string
	WSPath         string
	UUID           [16]byte
	TLSFingerprint string
}

// Start begins listening for SOCKS5 connections.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return fmt.Errorf("socks5 listen: %w", err)
	}
	applog.Info("socks5 listening on %s", s.ListenAddr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			applog.Error("socks5 accept: %v", err)
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// ---- Phase 1: Method negotiation ----
	// Client sends: VER(1) NMETHODS(1) METHODS(1..255)
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		applog.Warn("socks5 read header: %v", err)
		return
	}
	if header[0] != socks5Version {
		applog.Warn("socks5 bad version: %d", header[0])
		return
	}
	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		applog.Warn("socks5 read methods: %v", err)
		return
	}

	// We only support no-auth
	found := false
	for _, m := range methods {
		if m == methodNoAuth {
			found = true
			break
		}
	}
	if !found {
		conn.Write([]byte{socks5Version, 0xFF}) // no acceptable methods
		return
	}
	conn.Write([]byte{socks5Version, methodNoAuth})

	// ---- Phase 2: Request ----
	// Client sends: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR(var) DST.PORT(2)
	reqHeader := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHeader); err != nil {
		applog.Warn("socks5 read request: %v", err)
		return
	}
	if reqHeader[0] != socks5Version {
		return
	}
	if reqHeader[1] != cmdConnect {
		// Only CONNECT supported
		s.sendReply(conn, 0x07, nil, 0) // command not supported
		return
	}

	atyp := reqHeader[3]
	var addr []byte
	var vlessAddrType byte

	switch atyp {
	case atypIPv4:
		addr = make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		vlessAddrType = vless.AddrIPv4

	case atypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return
		}
		addr = make([]byte, lenBuf[0])
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		vlessAddrType = vless.AddrDomain

	case atypIPv6:
		addr = make([]byte, 16)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		vlessAddrType = vless.AddrIPv6

	default:
		s.sendReply(conn, 0x08, nil, 0) // address type not supported
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)

	// ---- Phase 3: Connect to remote via WSS ----
	conn.SetDeadline(time.Time{}) // clear deadline for relay phase

	wsConn, err := transport.DialWSS(s.ServerAddr, s.WSPath, s.TLSFingerprint)
	if err != nil {
		applog.Error("dial wss: %v", err)
		s.sendReply(conn, 0x04, nil, 0) // host unreachable
		return
	}
	defer wsConn.Close()

	// Build and send VLESS header as first WebSocket message
	vlessHeader, err := vless.EncodeRequest(s.UUID, vless.CmdTCP, vlessAddrType, addr, port)
	if err != nil {
		applog.Error("vless encode: %v", err)
		s.sendReply(conn, 0x01, nil, 0) // general failure
		return
	}

	if _, err := wsConn.Write(vlessHeader); err != nil {
		applog.Error("write vless header: %v", err)
		s.sendReply(conn, 0x04, nil, 0)
		return
	}

	// Send SOCKS5 success reply
	s.sendReply(conn, 0x00, net.IPv4zero, 0)

	// ---- Phase 4: Bidirectional relay ----
	relay.Relay(conn, wsConn)
}

// sendReply sends a SOCKS5 reply to the client.
func (s *Server) sendReply(conn net.Conn, rep byte, bindAddr net.IP, bindPort uint16) {
	// VER(1) REP(1) RSV(1) ATYP(1) BND.ADDR(4) BND.PORT(2)
	reply := make([]byte, 10)
	reply[0] = socks5Version
	reply[1] = rep
	reply[2] = 0x00
	reply[3] = atypIPv4
	if bindAddr != nil {
		copy(reply[4:8], bindAddr.To4())
	}
	binary.BigEndian.PutUint16(reply[8:], bindPort)
	conn.Write(reply)
}
