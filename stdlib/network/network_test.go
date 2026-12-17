package network

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestURLValidationAndSSRFProtection(t *testing.T) {
	u, err := ParseURL("https://example.com:8443/v1/items?a=1")
	if err != nil {
		t.Fatalf("ParseURL valid failed: %v", err)
	}
	if u.Scheme != "https" || u.Host != "example.com" || u.Port != 8443 {
		t.Fatalf("unexpected parsed URL: %+v", u)
	}
	if _, err := ParseURL("ftp://example.com/a"); err == nil {
		t.Fatalf("expected ftp scheme rejection")
	}
	if _, err := ParseURL("https://user:pass@example.com/"); err == nil {
		t.Fatalf("expected embedded credential rejection")
	}

	// Default config blocks loopback / private / metadata IPs.
	cfg := DefaultConfig()
	for _, target := range []string{"http://127.0.0.1:8080/x", "http://10.0.0.1/", "http://169.254.169.254/latest/meta-data/"} {
		cli := NewHTTPClient(cfg, nil)
		if _, err := cli.Get(context.Background(), target); err == nil {
			t.Fatalf("expected SSRF block for %s", target)
		}
	}
}

func TestHTTPClientBoundsTLSAndRedirectPolicy(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("X", 128)))
		default:
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Mode", r.Method)
			_, _ = w.Write([]byte("echo:" + string(body)))
		}
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.AllowPrivateIPs = true
	cfg.MaxBodyBytes = 64

	tlsCfg := NewTLSConfig()
	tlsCfg.AddRootCert(srv.Certificate())
	cli := NewHTTPClient(cfg, tlsCfg)
	defer cli.CloseIdleConnections()

	// POST echoes cleanly over TLS.
	resp, err := cli.Post(context.Background(), srv.URL+"/ok", []byte("hi"))
	if err != nil {
		t.Fatalf("TLS POST failed: %v", err)
	}
	if resp.Status != 200 || resp.Text() != "echo:hi" || resp.Header("X-Mode") != "POST" {
		t.Fatalf("unexpected HTTP response: %+v", resp)
	}
	_ = resp.Close()

	// Redirect is returned directly, not auto-followed.
	redir, err := cli.Get(context.Background(), srv.URL+"/redir")
	if err != nil || redir.Status != http.StatusFound {
		t.Fatalf("expected direct 302 non-followed redirect, got %+v err=%v", redir, err)
	}

	// Oversized response rejected cleanly.
	if _, err := cli.Get(context.Background(), srv.URL+"/big"); err == nil {
		t.Fatalf("expected MaxBodyBytes rejection on /big")
	}
}

func TestTCPLoopbackAndWebSocketRoundtrip(t *testing.T) {
	// TCP Listen + Connect roundtrip.
	ln, err := ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer func() { _ = ln.Close() }()

	cfg := DefaultConfig()
	cfg.AllowPrivateIPs = true

	srvDone := make(chan error, 1)
	go func() {
		conn, aErr := ln.Accept(context.Background())
		if aErr != nil {
			srvDone <- aErr
			return
		}
		defer func() { _ = conn.Close() }()
		msg, rErr := conn.Read(context.Background(), 64)
		if rErr != nil {
			srvDone <- rErr
			return
		}
		_, wErr := conn.Write(context.Background(), append([]byte("pong:"), msg...))
		srvDone <- wErr
	}()

	cliConn, err := ConnectTCP(context.Background(), ln.Addr(), cfg)
	if err != nil {
		t.Fatalf("ConnectTCP: %v", err)
	}
	defer func() { _ = cliConn.Close() }()
	if _, err := cliConn.Write(context.Background(), []byte("ping")); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	got, err := cliConn.Read(context.Background(), 64)
	if err != nil || string(got) != "pong:ping" {
		t.Fatalf("expected pong:ping, got %q err=%v", string(got), err)
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("tcp server error: %v", err)
	}

	// WebSocket handshake + frame roundtrip.
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := AcceptWS(w, r, cfg)
		if err != nil {
			return
		}
		defer func() { _ = ws.Close() }()
		msg, err := ws.Recv(r.Context())
		if err != nil {
			return
		}
		_ = ws.SendText(r.Context(), "ws:"+string(msg.Data))
	}))
	defer wsSrv.Close()

	wsURL := "ws://" + strings.TrimPrefix(wsSrv.URL, "http://") + "/chat"
	wsCli, err := DialWS(context.Background(), wsURL, cfg, nil)
	if err != nil {
		t.Fatalf("DialWS: %v", err)
	}
	defer func() { _ = wsCli.Close() }()
	if err := wsCli.SendText(context.Background(), "hello"); err != nil {
		t.Fatalf("SendText: %v", err)
	}
	reply, err := wsCli.Recv(context.Background())
	if err != nil || string(reply.Data) != "ws:hello" {
		t.Fatalf("expected ws:hello, got %+v err=%v", reply, err)
	}
}
