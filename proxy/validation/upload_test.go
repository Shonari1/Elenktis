package validation

import (
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"testing"

	"elenktis/proxy/blueprint"
)

func TestInspectUpload(t *testing.T) {
	png := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00}
	sum := sha512.Sum512(png)
	digest := "sha-512=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"

	pol := &blueprint.UploadPolicySpec{AllowedMIME: []string{"image/png"}, RequireDigest: true}
	if err := InspectUpload(png, "image/png", digest, pol); err != nil {
		t.Fatalf("expected valid png upload, got %v", err)
	}
	if err := InspectUpload(png, "application/pdf", digest, pol); err == nil {
		t.Fatalf("expected spoofed Content-Type rejection")
	}
	if err := InspectUpload(png, "image/png", "sha-512=:AAAA:", pol); err == nil {
		t.Fatalf("expected digest mismatch rejection")
	}

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write(bytes.Repeat([]byte("A"), 200*1024))
	_ = gw.Close()
	if err := InspectUpload(buf.Bytes(), "application/gzip", "", &blueprint.UploadPolicySpec{
		AllowedMIME:          []string{"application/gzip"},
		MaxGzipRatio:         2,
		MaxDecompressedBytes: 1024,
	}); err == nil {
		t.Fatalf("expected gzip bomb ratio rejection")
	}
}
