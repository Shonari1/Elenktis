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
		w.Header().Set("Content-Type", "application/dns-json")
		if r.URL.Query().Get("type") == "AAAA" {
			_, _ = w.Write([]byte(`{"Status":0,"Answer":[]}`))
			return
		}
		call++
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

func TestParseDNSIPAnswersRejectsTxIDMismatch(t *testing.T) {
	pkt, txID := buildDNSQueryPacket("example.com", 1)
	if _, _, err := parseDNSIPAnswers(pkt, [2]byte{txID[0] ^ 0xff, txID[1]}); err == nil {
		t.Fatalf("expected DNS transaction ID mismatch error")
	}
	if _, _, err := parseDNSIPAnswers(pkt, txID); err != nil {
		t.Fatalf("expected matching txID to parse cleanly, got %v", err)
	}
}

func TestQueryDualStackMergesAndSurvivesSingleFamilyError(t *testing.T) {
	ips, ttl, err := queryDualStack(
		func() ([]net.IP, time.Duration, error) {
			return []net.IP{net.ParseIP("93.184.216.34")}, 60 * time.Second, nil
		},
		func() ([]net.IP, time.Duration, error) {
			return []net.IP{net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")}, 30 * time.Second, nil
		},
	)
	if err != nil || len(ips) != 2 || ttl != 30*time.Second {
		t.Fatalf("expected merged dual-stack IPs with min TTL, got ips=%v ttl=%v err=%v", ips, ttl, err)
	}
	ips, _, err = queryDualStack(
		func() ([]net.IP, time.Duration, error) { return nil, 0, context.DeadlineExceeded },
		func() ([]net.IP, time.Duration, error) {
			return []net.IP{net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")}, 30 * time.Second, nil
		},
	)
	if err != nil || len(ips) != 1 {
		t.Fatalf("expected AAAA fallback on A error, got ips=%v err=%v", ips, err)
	}
}

func TestSecureResolverCacheEvictsEarliestExpiry(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"type":1,"TTL":60,"data":"93.184.216.34"}]}`))
	}))
	defer srv.Close()

	now := time.Now()
	sr := NewSecureResolver(srv.URL, "", "")
	sr.Client = srv.Client()
	sr.NowFunc = func() time.Time { return now }

	for i := 0; i < maxDNSCacheEntries; i++ {
		exp := now.Add(time.Duration(i+10) * time.Minute)
		sr.cache["host-"+time.Duration(i).String()] = cachedDNS{ips: []net.IP{net.ParseIP("93.184.216.34")}, expiresAt: exp}
	}
	// Mark one entry as soonest to expire.
	sr.cache["soonest.example"] = cachedDNS{ips: []net.IP{net.ParseIP("93.184.216.34")}, expiresAt: now.Add(1 * time.Second)}
	delete(sr.cache, "host-"+time.Duration(0).String())

	if _, err := sr.LookupIPs(context.Background(), "new.example", DefaultConfig()); err != nil {
		t.Fatalf("LookupIPs: %v", err)
	}
	if _, exists := sr.cache["soonest.example"]; exists {
		t.Fatalf("expected soonest-to-expire cache entry evicted")
	}
	if _, exists := sr.cache["new.example"]; !exists {
		t.Fatalf("expected new cache entry stored")
	}
}
