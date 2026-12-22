package network

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPExtMethodsStreamRetryAndTrace(t *testing.T) {
	var getAttempts atomic.Int32
	var postAttempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/method":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(r.Method))
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: one\n\ndata: two\n")
		case "/flaky":
			if getAttempts.Add(1) < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("recovered"))
		case "/mut":
			postAttempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/trace":
			_, _ = w.Write([]byte(r.Header.Get("traceparent")))
		}
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.AllowPrivateIPs = true
	cli := NewHTTPClient(cfg, NewTLSConfig())
	ctx := context.Background()

	for _, tc := range []struct {
		fn   func() (*HTTPResponse, error)
		want string
	}{
		{func() (*HTTPResponse, error) { return cli.Put(ctx, srv.URL+"/method", []byte("x")) }, "PUT"},
		{func() (*HTTPResponse, error) { return cli.Patch(ctx, srv.URL+"/method", []byte("x")) }, "PATCH"},
		{func() (*HTTPResponse, error) { return cli.Delete(ctx, srv.URL+"/method") }, "DELETE"},
	} {
		resp, err := tc.fn()
		if err != nil || resp.Text() != tc.want {
			t.Fatalf("got (%v, %v), want %s", resp, err, tc.want)
		}
	}

	tp := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	hdrs := PropagateTraceparent(map[string]string{"Accept": "text/plain"}, tp)
	resp, err := cli.Do(ctx, &HTTPRequest{Method: "GET", URL: srv.URL + "/trace", Headers: hdrs})
	if err != nil || resp.Text() != tp {
		t.Fatalf("traceparent mismatch: got %q err=%v", resp.Text(), err)
	}
	badHdrs := PropagateTraceparent(nil, "bad\r\nvalue")
	if _, ok := badHdrs["traceparent"]; ok {
		t.Fatal("invalid traceparent should be ignored")
	}

	sr, err := cli.DoStream(ctx, &HTTPRequest{Method: "GET", URL: srv.URL + "/stream"})
	if err != nil {
		t.Fatalf("DoStream failed: %v", err)
	}
	defer sr.Close()
	line, err := sr.ReadLine()
	if err != nil || line != "data: one" {
		t.Fatalf("unexpected first stream line: %q err=%v", line, err)
	}

	rResp, err := cli.DoWithRetry(ctx, &HTTPRequest{Method: "GET", URL: srv.URL + "/flaky"}, 3, 5*time.Millisecond)
	if err != nil || rResp.Status != http.StatusOK || rResp.Text() != "recovered" {
		t.Fatalf("expected retry recovery, got resp=%+v err=%v", rResp, err)
	}
	if _, err := cli.DoWithRetry(ctx, &HTTPRequest{Method: "POST", URL: srv.URL + "/mut"}, 3, 5*time.Millisecond); err != nil {
		t.Fatalf("POST DoWithRetry err=%v", err)
	}
	if postAttempts.Load() != 1 {
		t.Fatalf("mutating POST must not retry, got %d attempts", postAttempts.Load())
	}
}

func TestTLSMTLSAndSPKIPinning(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	pinHex := hex.EncodeToString(sum[:])

	tc := NewTLSConfig()
	tc.EnablePQCurvePreferences()
	tc.AddRootCert(cert)
	if err := tc.LoadClientCertPEM(certPEM, keyPEM); err != nil {
		t.Fatalf("LoadClientCertPEM failed: %v", err)
	}
	if err := tc.AddPinnedSPKISHA256(pinHex); err != nil {
		t.Fatalf("AddPinnedSPKISHA256 failed: %v", err)
	}
	goCfg := tc.GoTLSConfig()
	if err := goCfg.VerifyPeerCertificate(nil, [][]*x509.Certificate{{cert}}); err != nil {
		t.Fatalf("expected matching SPKI pin to pass: %v", err)
	}

	badTC := NewTLSConfig()
	if err := badTC.AddPinnedSPKISHA256(hex.EncodeToString(make([]byte, 32))); err != nil {
		t.Fatal(err)
	}
	if err := badTC.GoTLSConfig().VerifyPeerCertificate(nil, [][]*x509.Certificate{{cert}}); err == nil {
		t.Fatal("expected mismatched SPKI pin to fail")
	}
	if tc.MinVersion != tls.VersionTLS13 || len(tc.CurvePreferences) != 1 {
		t.Fatal("expected TLS 1.3 + PQ curve preference")
	}
}

func TestUDPConnPoolCIDRAndResolvePinned(t *testing.T) {
	ctx := context.Background()
	// SSRF blocked by default for loopback UDP.
	if _, err := DialUDP(ctx, "127.0.0.1:9999", DefaultConfig()); err == nil {
		t.Fatal("expected SSRF block on loopback UDP")
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 128)
		n, addr, err := pc.ReadFromUDP(buf)
		if err == nil {
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()

	cfg := DefaultConfig()
	cfg.AllowPrivateIPs = true
	uc, err := DialUDP(ctx, pc.LocalAddr().String(), cfg)
	if err != nil {
		t.Fatalf("DialUDP loopback failed: %v", err)
	}
	defer uc.Close()
	if _, err := uc.Send(ctx, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	got, err := uc.Recv(ctx, 64)
	if err != nil || string(got) != "ping" {
		t.Fatalf("UDP echo mismatch: %q err=%v", string(got), err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	pool := NewConnPool(cfg, 2, time.Minute, nil)
	defer pool.Close()
	c1, err := pool.Get(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	pool.Put(ln.Addr().String(), c1)
	c2, err := pool.Get(ctx, ln.Addr().String())
	if err != nil || c1 != c2 {
		t.Fatalf("expected pooled connection reuse, got err=%v same=%v", err, c1 == c2)
	}
	_ = c2.Close()

	ok, err := MatchCIDR("10.0.0.0/8", "10.42.1.2")
	if err != nil || !ok {
		t.Fatalf("expected CIDR match, got ok=%v err=%v", ok, err)
	}
	m, err := NewCIDRMatcher([]string{"192.168.1.0/24", "2001:db8::/32"})
	if err != nil || !m.MatchString("192.168.1.9") || !m.MatchString("2001:db8::1") || m.MatchString("8.8.8.8") {
		t.Fatal("CIDRMatcher returned unexpected results")
	}
	ips, err := ResolvePinned(ctx, nil, "127.0.0.1", cfg)
	if err != nil || len(ips) == 0 {
		t.Fatalf("ResolvePinned failed: %v", err)
	}
}
