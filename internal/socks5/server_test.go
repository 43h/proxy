package socks5

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestHandshake(t *testing.T) {
	// Start a listener that mimics a socks5 server's method negotiation
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		// Read method selection
		header := make([]byte, 2)
		io.ReadFull(server, header)
		if header[0] != 0x05 {
			t.Errorf("expected version 5, got %d", header[0])
		}
		nMethods := header[1]
		methods := make([]byte, nMethods)
		io.ReadFull(server, methods)

		// Reply with no auth
		server.Write([]byte{0x05, 0x00})
	}()

	// Client sends method negotiation
	client.SetDeadline(time.Now().Add(2 * time.Second))
	_, err := client.Write([]byte{0x05, 0x01, 0x00})
	if err != nil {
		t.Fatalf("write: %v", err)
	}

	reply := make([]byte, 2)
	_, err = io.ReadFull(client, reply)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Errorf("unexpected reply: %v", reply)
	}
}

func TestConnectRequestParseDomain(t *testing.T) {
	// Simulate a CONNECT request for www.google.com:443
	domain := "www.google.com"
	port := uint16(443)

	var buf bytes.Buffer
	// VER CMD RSV ATYP
	buf.Write([]byte{0x05, 0x01, 0x00, 0x03})
	// Domain length + domain
	buf.WriteByte(byte(len(domain)))
	buf.WriteString(domain)
	// Port
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, port)
	buf.Write(portBuf)

	data := buf.Bytes()

	// Parse
	if data[0] != 0x05 {
		t.Errorf("bad version")
	}
	if data[1] != 0x01 {
		t.Errorf("bad cmd")
	}
	if data[3] != 0x03 {
		t.Errorf("bad atyp")
	}

	offset := 4
	domainLen := int(data[offset])
	offset++
	parsedDomain := string(data[offset : offset+domainLen])
	offset += domainLen
	parsedPort := binary.BigEndian.Uint16(data[offset:])

	if parsedDomain != domain {
		t.Errorf("domain: got %q, want %q", parsedDomain, domain)
	}
	if parsedPort != port {
		t.Errorf("port: got %d, want %d", parsedPort, port)
	}
}

func TestConnectRequestParseIPv4(t *testing.T) {
	var buf bytes.Buffer
	// VER CMD RSV ATYP
	buf.Write([]byte{0x05, 0x01, 0x00, 0x01})
	// IPv4
	buf.Write([]byte{1, 2, 3, 4})
	// Port
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, 80)
	buf.Write(portBuf)

	data := buf.Bytes()
	if data[3] != 0x01 {
		t.Errorf("bad atyp")
	}

	ip := net.IP(data[4:8])
	port := binary.BigEndian.Uint16(data[8:10])

	if ip.String() != "1.2.3.4" {
		t.Errorf("ip: got %s", ip.String())
	}
	if port != 80 {
		t.Errorf("port: got %d", port)
	}
}
