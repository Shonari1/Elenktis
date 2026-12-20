package network

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSecureResolverDoHAndDrift(t *testing.T) {
	call := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call++
		w.Header().Set("Content-Type", "application/dns-json")
		if call == 1 {
			_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"type":1,"TTL":10,"data":"93.184.216.34"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"type":1,"TTL":10,"data":"198.51.100.5"}]}`))
	}))
	defer srv.Close()

	now := time.Now()
	drifted := false
	sr := NewSecureResolver(srv.URL, "", "")
	sr.Client = srv.Client()
	sr.NowFunc = func() time.Time { return now }
	sr.OnDrift = func(_ string, _, _ []net.IP) { drifted = true }

	ips, err := sr.LookupIPs(context.Background(), "example.com", DefaultConfig())
	if err != nil || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected DoH lookup: %v %v", ips, err)
	}
	// Cached hit should not increment server calls.
	_, _ = sr.LookupIPs(context.Background(), "example.com", DefaultConfig())
	if call != 1 {
		t.Fatalf("expected cached hit, got %d calls", call)
	}
	// Expired TTL triggers refresh and drift callback.
	now = now.Add(30 * time.Second)
	ips, err = sr.LookupIPs(context.Background(), "example.com", DefaultConfig())
	if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.5" || !drifted {
		t.Fatalf("expected drift detection: ips=%v drifted=%v err=%v", ips, drifted, err)
	}
}
