package grpcguard

import (
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"elenktis/proxy/blueprint"
)

func TestGRPCGuard(t *testing.T) {
	spec := &blueprint.GRPCPolicySpec{
		Enabled:         true,
		AllowedMethods:  []string{"/pay.Ledger/Transfer"},
		MaxMessageBytes: 1024,
		MaxTimeoutNs:    int64(5 * time.Second),
	}
	req := httptest.NewRequest(http.MethodPost, "/pay.Ledger/Transfer", nil)
	req.Header.Set("Content-Type", "application/grpc+proto")
	req.Header.Set("Grpc-Timeout", "30S")
	if !IsGRPC(req) {
		t.Fatalf("expected IsGRPC=true")
	}
	frame := make([]byte, 5)
	binary.BigEndian.PutUint32(frame[1:5], 256)
	to, err := Validate(req, frame, spec)
	if err != nil || to != 5*time.Second {
		t.Fatalf("expected capped 5s timeout, got %v err=%v", to, err)
	}
	binary.BigEndian.PutUint32(frame[1:5], 4096)
	if _, err := Validate(req, frame, spec); err == nil {
		t.Fatalf("expected frame size rejection")
	}
	req.URL.Path = "/pay.Admin/Reset"
	if _, err := Validate(req, frame[:0], spec); err == nil {
		t.Fatalf("expected method allowlist rejection")
	}
}
