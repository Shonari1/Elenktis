package core

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
)

// UUID represents a canonical 16-byte RFC 4122 identifier.
type UUID [16]byte

// NewUUIDv4 generates a cryptographically random RFC 4122 version 4 UUID.
func NewUUIDv4() (UUID, error) {
	var u UUID
	if _, err := rand.Read(u[:]); err != nil {
		return UUID{}, fmt.Errorf("generate random UUIDv4: %w", err)
	}
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return u, nil
}

// ParseUUID strictly parses canonical 36-character hyphenated UUID strings.
func ParseUUID(raw string) (UUID, error) {
	if len(raw) != 36 || raw[8] != '-' || raw[13] != '-' || raw[18] != '-' || raw[23] != '-' {
		return UUID{}, fmt.Errorf("invalid UUID format %q", raw)
	}
	hexPart := strings.ReplaceAll(raw, "-", "")
	if len(hexPart) != 32 {
		return UUID{}, fmt.Errorf("invalid UUID hex length")
	}
	decoded, err := hex.DecodeString(hexPart)
	if err != nil || len(decoded) != 16 {
		return UUID{}, fmt.Errorf("invalid UUID hex bytes: %w", err)
	}
	var u UUID
	copy(u[:], decoded)
	return u, nil
}

// String formats u in canonical lowercase 8-4-4-4-12 form.
func (u UUID) String() string {
	var buf [36]byte
	hex.Encode(buf[0:8], u[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], u[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], u[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], u[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], u[10:16])
	return string(buf[:])
}
