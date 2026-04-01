package vless

import (
	"bytes"
	"testing"
	"time"
)

func TestEncodeDecodeRoundTrip_IPv4(t *testing.T) {
	uuid, _ := UUIDFromString("12345678-1234-1234-1234-123456789abc")
	addr := []byte{93, 184, 216, 34} // 93.184.216.34
	port := uint16(443)

	data, err := EncodeRequest(uuid, CmdTCP, AddrIPv4, addr, port)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	req, err := DecodeRequest(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if req.UUID != uuid {
		t.Errorf("uuid mismatch")
	}
	if req.Cmd != CmdTCP {
		t.Errorf("cmd mismatch: got %d", req.Cmd)
	}
	if req.Port != port {
		t.Errorf("port mismatch: got %d", req.Port)
	}
	if req.AddrType != AddrIPv4 {
		t.Errorf("addr type mismatch: got %d", req.AddrType)
	}
	if !bytes.Equal(req.Addr, addr) {
		t.Errorf("addr mismatch: got %v", req.Addr)
	}
	if !ValidateTimestamp(req.Timestamp) {
		t.Errorf("timestamp validation failed")
	}
	if !ValidateHMAC(req) {
		t.Errorf("hmac validation failed")
	}
}

func TestEncodeDecodeRoundTrip_IPv6(t *testing.T) {
	uuid, _ := UUIDFromString("abcdef01-2345-6789-abcd-ef0123456789")
	addr := make([]byte, 16) // ::1
	addr[15] = 1
	port := uint16(80)

	data, err := EncodeRequest(uuid, CmdTCP, AddrIPv6, addr, port)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	req, err := DecodeRequest(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if req.AddrType != AddrIPv6 {
		t.Errorf("addr type mismatch: got %d", req.AddrType)
	}
	if !bytes.Equal(req.Addr, addr) {
		t.Errorf("addr mismatch")
	}
}

func TestEncodeDecodeRoundTrip_Domain(t *testing.T) {
	uuid, _ := UUIDFromString("12345678-abcd-efab-cdef-123456789abc")
	addr := []byte("www.google.com")
	port := uint16(443)

	data, err := EncodeRequest(uuid, CmdTCP, AddrDomain, addr, port)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	req, err := DecodeRequest(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if req.AddrType != AddrDomain {
		t.Errorf("addr type mismatch: got %d", req.AddrType)
	}
	if string(req.Addr) != "www.google.com" {
		t.Errorf("domain mismatch: got %s", string(req.Addr))
	}
	if req.Target() != "www.google.com:443" {
		t.Errorf("target mismatch: got %s", req.Target())
	}
}

func TestTimestampExpired(t *testing.T) {
	// 10 minutes ago — should be rejected
	expired := time.Now().Add(-10 * time.Minute).Unix()
	if ValidateTimestamp(expired) {
		t.Errorf("expected expired timestamp to be rejected")
	}
}

func TestTimestampValid(t *testing.T) {
	now := time.Now().Unix()
	if !ValidateTimestamp(now) {
		t.Errorf("expected current timestamp to be accepted")
	}
}

func TestHMACTamper(t *testing.T) {
	uuid, _ := UUIDFromString("12345678-1234-1234-1234-123456789abc")
	addr := []byte{1, 2, 3, 4}

	data, err := EncodeRequest(uuid, CmdTCP, AddrIPv4, addr, 443)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	req, err := DecodeRequest(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	// Tamper with HMAC
	req.HMAC[0] ^= 0xFF
	if ValidateHMAC(req) {
		t.Errorf("expected tampered HMAC to be rejected")
	}
}

func TestUUIDFromString(t *testing.T) {
	tests := []struct {
		input string
		ok    bool
	}{
		{"12345678-1234-1234-1234-123456789abc", true},
		{"ABCDEF01-2345-6789-ABCD-EF0123456789", true},
		{"invalid", false},
		{"12345678-1234-1234-1234-12345678ZZZZ", false},
		{"", false},
	}
	for _, tt := range tests {
		_, err := UUIDFromString(tt.input)
		if (err == nil) != tt.ok {
			t.Errorf("UUIDFromString(%q): got err=%v, want ok=%v", tt.input, err, tt.ok)
		}
	}
}

func TestNonceCache(t *testing.T) {
	nc := NewNonceCache()
	defer nc.Stop()

	nonce := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}

	// First add should succeed
	if !nc.Add(nonce) {
		t.Errorf("first add should return true (fresh)")
	}

	// Second add should fail (replay)
	if nc.Add(nonce) {
		t.Errorf("second add should return false (replay)")
	}

	// Different nonce should succeed
	nonce2 := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}
	if !nc.Add(nonce2) {
		t.Errorf("different nonce should return true")
	}
}
