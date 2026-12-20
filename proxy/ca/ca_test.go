package ca

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuthorityIssueRotateRevoke(t *testing.T) {
	auth, err := New("test-ca", time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	leaf, err := auth.IssueLeaf("svc-orders", []string{"orders.internal"}, 10*time.Minute)
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	block, _ := pem.Decode(leaf.CertPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(auth.RootPEM())
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "orders.internal"}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !NeedsRotation(leaf.NotBefore, leaf.NotAfter, leaf.NotBefore.Add(9*time.Minute)) {
		t.Fatalf("expected NeedsRotation=true")
	}
	if err := auth.Revoke(context.Background(), leaf.SerialHex); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if !auth.IsRevoked(context.Background(), leaf.SerialHex) {
		t.Fatalf("expected IsRevoked=true")
	}
	rec := httptest.NewRecorder()
	auth.CRLHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ca/crl", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), leaf.SerialHex) {
		t.Fatalf("unexpected CRL response: %d %s", rec.Code, rec.Body.String())
	}
}
