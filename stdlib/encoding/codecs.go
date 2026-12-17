package encoding

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// Base64Encode encodes raw bytes using standard padded Base64.
func Base64Encode(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// Base64Decode strictly decodes padded Base64 (rejecting non-canonical padding or whitespace).
func Base64Decode(raw string) ([]byte, error) {
	out, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid strict Base64 input: %w", err)
	}
	return out, nil
}

// HexEncode encodes raw bytes as lowercase hexadecimal.
func HexEncode(data []byte) string {
	return hex.EncodeToString(data)
}

// HexDecode decodes hexadecimal text or returns an error on invalid length/digits.
func HexDecode(raw string) ([]byte, error) {
	out, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid hex input: %w", err)
	}
	return out, nil
}
