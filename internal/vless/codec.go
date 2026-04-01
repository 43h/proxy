package vless

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"time"
)

const (
	Version = 0x01

	CmdTCP byte = 0x01
	CmdUDP byte = 0x02

	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x02
	AddrIPv6   byte = 0x03

	// MaxTimeDrift is the maximum allowed clock skew between client and server.
	MaxTimeDrift = 150 * time.Second

	hmacLen = 8
)

// Request represents a decoded VLESS request header.
type Request struct {
	Version   byte
	UUID      [16]byte
	Timestamp int64
	Nonce     [8]byte
	HMAC      [8]byte
	Cmd       byte
	Port      uint16
	AddrType  byte
	Addr      []byte // raw address bytes (4 for IPv4, 16 for IPv6, or domain string)
}

// Target returns "host:port" suitable for net.Dial.
func (r *Request) Target() string {
	switch r.AddrType {
	case AddrIPv4:
		return fmt.Sprintf("%s:%d", net.IP(r.Addr).String(), r.Port)
	case AddrIPv6:
		return fmt.Sprintf("[%s]:%d", net.IP(r.Addr).String(), r.Port)
	case AddrDomain:
		return fmt.Sprintf("%s:%d", string(r.Addr), r.Port)
	default:
		return fmt.Sprintf("%s:%d", string(r.Addr), r.Port)
	}
}

// EncodeRequest builds an enhanced VLESS request header.
// Header layout:
//
//	[VER:1][UUID:16][Timestamp:8][Nonce:8][HMAC:8][AddonLen:1][CMD:1][Port:2][AddrType:1][Addr:var]
func EncodeRequest(uuid [16]byte, cmd byte, addrType byte, addr []byte, port uint16) ([]byte, error) {
	ts := time.Now().Unix()

	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	mac := computeHMAC(uuid, ts, nonce)

	// calculate total length
	addrLen := len(addr)
	if addrType == AddrDomain {
		addrLen++ // 1 byte length prefix
	}
	// VER(1) + UUID(16) + Timestamp(8) + Nonce(8) + HMAC(8) + AddonLen(1) + CMD(1) + Port(2) + AddrType(1) + Addr(var)
	total := 1 + 16 + 8 + 8 + 8 + 1 + 1 + 2 + 1 + addrLen
	buf := make([]byte, total)
	offset := 0

	buf[offset] = Version
	offset++

	copy(buf[offset:], uuid[:])
	offset += 16

	binary.BigEndian.PutUint64(buf[offset:], uint64(ts))
	offset += 8

	copy(buf[offset:], nonce[:])
	offset += 8

	copy(buf[offset:], mac[:])
	offset += hmacLen

	buf[offset] = 0 // addon length = 0
	offset++

	buf[offset] = cmd
	offset++

	binary.BigEndian.PutUint16(buf[offset:], port)
	offset += 2

	buf[offset] = addrType
	offset++

	if addrType == AddrDomain {
		if len(addr) > 255 {
			return nil, fmt.Errorf("domain too long: %d", len(addr))
		}
		buf[offset] = byte(len(addr))
		offset++
		copy(buf[offset:], addr)
	} else {
		copy(buf[offset:], addr)
	}

	return buf, nil
}

// DecodeRequest reads and parses an enhanced VLESS request header from a reader.
func DecodeRequest(r io.Reader) (*Request, error) {
	// Read fixed header: VER(1) + UUID(16) + Timestamp(8) + Nonce(8) + HMAC(8) + AddonLen(1) = 42
	fixedHeader := make([]byte, 42)
	if _, err := io.ReadFull(r, fixedHeader); err != nil {
		return nil, fmt.Errorf("read fixed header: %w", err)
	}

	req := &Request{}
	offset := 0

	req.Version = fixedHeader[offset]
	offset++
	if req.Version != Version {
		return nil, fmt.Errorf("unsupported version: %d", req.Version)
	}

	copy(req.UUID[:], fixedHeader[offset:offset+16])
	offset += 16

	req.Timestamp = int64(binary.BigEndian.Uint64(fixedHeader[offset:]))
	offset += 8

	copy(req.Nonce[:], fixedHeader[offset:offset+8])
	offset += 8

	copy(req.HMAC[:], fixedHeader[offset:offset+hmacLen])
	offset += hmacLen

	addonLen := fixedHeader[offset]
	// skip addon bytes
	if addonLen > 0 {
		addon := make([]byte, addonLen)
		if _, err := io.ReadFull(r, addon); err != nil {
			return nil, fmt.Errorf("read addon: %w", err)
		}
	}

	// Read CMD(1) + Port(2) + AddrType(1) = 4
	cmdBuf := make([]byte, 4)
	if _, err := io.ReadFull(r, cmdBuf); err != nil {
		return nil, fmt.Errorf("read cmd/port/addrtype: %w", err)
	}

	req.Cmd = cmdBuf[0]
	req.Port = binary.BigEndian.Uint16(cmdBuf[1:3])
	req.AddrType = cmdBuf[3]

	// Read address
	switch req.AddrType {
	case AddrIPv4:
		req.Addr = make([]byte, 4)
		if _, err := io.ReadFull(r, req.Addr); err != nil {
			return nil, fmt.Errorf("read ipv4: %w", err)
		}
	case AddrIPv6:
		req.Addr = make([]byte, 16)
		if _, err := io.ReadFull(r, req.Addr); err != nil {
			return nil, fmt.Errorf("read ipv6: %w", err)
		}
	case AddrDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return nil, fmt.Errorf("read domain len: %w", err)
		}
		domainLen := lenBuf[0]
		if domainLen == 0 {
			return nil, fmt.Errorf("empty domain")
		}
		req.Addr = make([]byte, domainLen)
		if _, err := io.ReadFull(r, req.Addr); err != nil {
			return nil, fmt.Errorf("read domain: %w", err)
		}
	default:
		return nil, fmt.Errorf("unknown addr type: 0x%02x", req.AddrType)
	}

	return req, nil
}

// ValidateTimestamp checks that the request timestamp is within MaxTimeDrift of now.
func ValidateTimestamp(ts int64) bool {
	now := time.Now().Unix()
	diff := now - ts
	if diff < 0 {
		diff = -diff
	}
	return diff <= int64(MaxTimeDrift.Seconds())
}

// ValidateHMAC verifies the HMAC field in the request.
func ValidateHMAC(req *Request) bool {
	expected := computeHMAC(req.UUID, req.Timestamp, req.Nonce)
	return hmac.Equal(req.HMAC[:], expected[:])
}

// computeHMAC calculates HMAC-SHA256(key=UUID, data=UUID+Timestamp+Nonce) and returns first 8 bytes.
func computeHMAC(uuid [16]byte, ts int64, nonce [8]byte) [8]byte {
	mac := hmac.New(sha256.New, uuid[:])
	mac.Write(uuid[:])
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(ts))
	mac.Write(tsBuf[:])
	mac.Write(nonce[:])
	sum := mac.Sum(nil)
	var result [8]byte
	copy(result[:], sum[:8])
	return result
}

// UUIDFromString parses a UUID string (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx) into [16]byte.
func UUIDFromString(s string) ([16]byte, error) {
	var uuid [16]byte
	if len(s) != 36 {
		return uuid, fmt.Errorf("invalid uuid length: %d", len(s))
	}
	hexStr := ""
	for _, c := range s {
		if c != '-' {
			hexStr += string(c)
		}
	}
	if len(hexStr) != 32 {
		return uuid, fmt.Errorf("invalid uuid format")
	}
	for i := 0; i < 16; i++ {
		b, err := hexByte(hexStr[i*2], hexStr[i*2+1])
		if err != nil {
			return uuid, fmt.Errorf("invalid uuid hex at pos %d: %w", i*2, err)
		}
		uuid[i] = b
	}
	return uuid, nil
}

func hexByte(hi, lo byte) (byte, error) {
	h, err := hexVal(hi)
	if err != nil {
		return 0, err
	}
	l, err := hexVal(lo)
	if err != nil {
		return 0, err
	}
	return h<<4 | l, nil
}

func hexVal(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	default:
		return 0, fmt.Errorf("invalid hex char: %c", c)
	}
}

// init ensures MaxTimeDrift fits in int64 seconds
func init() {
	if MaxTimeDrift.Seconds() > float64(math.MaxInt64) {
		panic("MaxTimeDrift overflow")
	}
}
