package validation

import (
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"io"
	"math"
	"net/http"
	"strings"
	"unicode/utf8"

	"elenktis/proxy/blueprint"
	"elenktis/runtime/errors"
	elcrypto "elenktis/stdlib/crypto"
)

// SniffMIME detects MIME type strictly from magic bytes without trusting Content-Type.
func SniffMIME(data []byte) string {
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "image/png"
	case len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff:
		return "image/jpeg"
	case len(data) >= 6 && (string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a"):
		return "image/gif"
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return "image/webp"
	case len(data) >= 5 && string(data[:5]) == "%PDF-":
		return "application/pdf"
	case len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && (data[2] == 0x03 || data[2] == 0x05 || data[2] == 0x07):
		return "application/zip"
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		return "application/gzip"
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && utf8.Valid(trimmed) {
		return "application/json"
	}
	if len(trimmed) > 0 && utf8.Valid(data) {
		return "text/plain"
	}
	return "application/octet-stream"
}

// InspectUpload verifies declared Content-Type against magic bytes, checks gzip
// decompression ratios against bombs, and validates Content-Digest SHA-512 when required.
func InspectUpload(body []byte, contentType, contentDigest string, policy *blueprint.UploadPolicySpec) error {
	if policy == nil {
		return nil
	}
	if policy.RequireDigest {
		if err := verifyContentDigestSHA512(body, contentDigest); err != nil {
			return err
		}
	} else if strings.TrimSpace(contentDigest) != "" && strings.Contains(strings.ToLower(contentDigest), "sha-512=") {
		if err := verifyContentDigestSHA512(body, contentDigest); err != nil {
			return err
		}
	}

	sniffed := SniffMIME(body)
	declared := baseMIME(contentType)
	if declared != "" && declared != "application/octet-stream" && declared != "multipart/form-data" && declared != sniffed {
		if !compatibleMIME(declared, sniffed) {
			return errors.New(errors.CodeUnsupportedMedia, http.StatusUnsupportedMediaType, "uploaded content does not match declared Content-Type")
		}
	}

	if len(policy.AllowedMIME) > 0 && !mimeAllowed(sniffed, policy.AllowedMIME) {
		return errors.New(errors.CodeUnsupportedMedia, http.StatusUnsupportedMediaType, "uploaded media type not permitted")
	}

	if sniffed == "application/gzip" && (policy.MaxGzipRatio > 0 || policy.MaxDecompressedBytes > 0) {
		if err := checkGzipBomb(body, policy.MaxGzipRatio, policy.MaxDecompressedBytes); err != nil {
			return err
		}
	}
	return nil
}

func checkGzipBomb(compressed []byte, maxRatio int, maxBytes uint64) error {
	if maxRatio <= 0 {
		maxRatio = 25
	}
	if maxBytes == 0 {
		maxBytes = 16 << 20
	}
	if maxBytes > uint64(math.MaxInt64-1) {
		maxBytes = uint64(math.MaxInt64 - 1)
	}
	var limit uint64
	if uint64(len(compressed)) > maxBytes/uint64(maxRatio) {
		limit = maxBytes
	} else {
		limit = uint64(len(compressed)) * uint64(maxRatio)
	}
	if limit < 64<<10 {
		limit = 64 << 10
	}
	if limit > maxBytes {
		limit = maxBytes
	}
	gr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid gzip payload").WithCause(err)
	}
	defer gr.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(gr, int64(limit)+1))
	if err != nil {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "corrupt gzip payload").WithCause(err)
	}
	if uint64(n) > limit {
		return errors.New(errors.CodePayloadTooLarge, http.StatusRequestEntityTooLarge, "gzip payload exceeds allowed decompression ratio")
	}
	return nil
}

func verifyContentDigestSHA512(body []byte, headerVal string) error {
	headerVal = strings.TrimSpace(headerVal)
	if headerVal == "" {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "missing Content-Digest sha-512 header")
	}
	sum := sha512.Sum512(body)
	found := false
	for _, part := range strings.Split(headerVal, ",") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(strings.ToLower(part), "sha-512=") {
			continue
		}
		if found {
			return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "duplicate Content-Digest sha-512 entry")
		}
		found = true
		enc := strings.TrimSpace(part[8:])
		if strings.HasPrefix(enc, ":") && strings.HasSuffix(enc, ":") && len(enc) >= 2 {
			enc = enc[1 : len(enc)-1]
		}
		got, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "malformed Content-Digest sha-512")
		}
		if !elcrypto.ConstantTimeEqual(got, sum[:]) {
			return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "Content-Digest sha-512 mismatch")
		}
	}
	if !found {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "Content-Digest must include sha-512")
	}
	return nil
}

func baseMIME(ct string) string {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	return ct
}

func mimeAllowed(sniffed string, allowed []string) bool {
	for _, a := range allowed {
		if baseMIME(a) == sniffed {
			return true
		}
	}
	return false
}

func compatibleMIME(declared, sniffed string) bool {
	if declared == "text/plain" && sniffed == "application/json" {
		return true
	}
	if sniffed == "application/json" && (declared == "application/problem+json" || strings.HasSuffix(declared, "+json")) {
		return true
	}
	if sniffed == "text/plain" && (declared == "text/csv" || declared == "image/svg+xml") {
		return true
	}
	return false
}
