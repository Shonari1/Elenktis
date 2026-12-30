package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"elenktis/proxy/artifacts"
	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/listener"
	"elenktis/proxy/replay"
	"elenktis/proxy/router"
	"elenktis/proxy/signatures"
	elcrypto "elenktis/stdlib/crypto"
)

type proxySecurityCheck struct {
	Name   string `json:"name"`
	Status int    `json:"status"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

func cmdProxyTest(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target := "."
	hasTarget := false
	proxyName := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--proxy" && i+1 < len(args):
			proxyName = args[i+1]
			i++
		case strings.HasPrefix(a, "--proxy="):
			proxyName = strings.TrimPrefix(a, "--proxy=")
		case strings.HasPrefix(a, "-"):
			return emitUsageError(stderr, jsonMode, "proxy test", fmt.Sprintf("unknown flag %q", a))
		default:
			if hasTarget {
				return emitUsageError(stderr, jsonMode, "proxy test", fmt.Sprintf("unexpected extra argument %q", a))
			}
			target = a
			hasTarget = true
		}
	}

	bundle, code := loadProxyBundle(target, true, stderr, jsonMode, "proxy test")
	if code != ExitOK {
		return code
	}

	var backendRejectHits atomic.Int64
	backendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendRejectHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer backendSrv.Close()

	testBundle, err := cloneBundleForTestHarness(bundle, backendSrv.URL)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy test", "ELEN-PRX-0014", err.Error())
	}
	spec, err := router.SelectProxy(testBundle.Registry, proxyName)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy test", "ELEN-PRX-0014", err.Error())
	}

	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy test", "ELEN-CLI-0031", err.Error())
	}
	jwtSecret := []byte("elenktis-proxy-test-jwt-secret")
	sessions := authentication.NewSessionStore()
	sessions.Put("proxy-test-session", authentication.SessionRecord{
		Identity: authentication.Identity{
			ID:         "test_user",
			Subject:    "test_user",
			Role:       "user",
			Tenant:     "default",
			SigningKey: authentication.KeyMaterial{KeyID: "k-test", Alg: "ml-dsa-65", MLDSA65Pub: pub},
		},
		ExpiresAt: time.Now().Add(10 * time.Minute),
	})

	srv, err := listener.NewServer(listener.Config{
		Bundle:                 testBundle,
		ProxyName:              spec.Name,
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
		ReplayStore:            replay.NewMemoryStore(4096, nil),
		Authenticator: authentication.New(authentication.Config{
			Sessions: sessions,
			JWT: &authentication.JWTConfig{
				AllowedAlgs: map[string]bool{"HS512": true},
				HMACSecrets: map[string][]byte{"jwt-test": jwtSecret},
			},
		}),
	})
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy test", "ELEN-PRX-0014", err.Error())
	}

	edge := httptest.NewServer(srv.Handler())
	defer edge.Close()

	checks := runProxySecurityHarness(edge, spec, priv, jwtSecret, &backendRejectHits)
	passed, failed := 0, 0
	for _, c := range checks {
		if c.Passed {
			passed++
		} else {
			failed++
		}
	}
	exitCode := ExitOK
	if failed > 0 {
		exitCode = ExitError
	}
	if jsonMode {
		return writeJSON(stdout, map[string]any{
			"command":                "proxy test",
			"proxy":                  spec.Name,
			"routes":                 len(spec.Requests),
			"passed":                 passed,
			"failed":                 failed,
			"backend_hits_on_reject": backendRejectHits.Load(),
			"checks":                 checks,
			"ok":                     failed == 0,
		}, exitCode)
	}
	fmt.Fprintf(stdout, "proxy %q security tests: %d passed, %d failed (rejected requests reached backend %d times)\n",
		spec.Name, passed, failed, backendRejectHits.Load())
	for _, c := range checks {
		state := "PASS"
		if !c.Passed {
			state = "FAIL"
		}
		fmt.Fprintf(stdout, "  [%s] %s (%d): %s\n", state, c.Name, c.Status, c.Detail)
	}
	return exitCode
}

func cloneBundleForTestHarness(orig *artifacts.VerifiedBundle, testOrigin string) (*artifacts.VerifiedBundle, error) {
	u, err := url.Parse(testOrigin)
	if err != nil {
		return nil, err
	}
	man := *orig.Manifest
	man.Backends = append([]blueprint.BackendSpec(nil), orig.Manifest.Backends...)
	for i := range man.Backends {
		man.Backends[i].Origin = testOrigin
		man.Backends[i].Scheme = u.Scheme
		man.Backends[i].Host = u.Host
		man.Backends[i].TLS = "disabled"
		man.Backends[i].InsecureAllowHTTP = true
	}
	reg, err := blueprint.NewRegistry(&man)
	if err != nil {
		return nil, err
	}
	return &artifacts.VerifiedBundle{
		Header:       orig.Header,
		ModuleName:   orig.ModuleName,
		EntryPoint:   orig.EntryPoint,
		Capabilities: orig.Capabilities,
		Functions:    orig.Functions,
		Manifest:     &man,
		Registry:     reg,
		RawBytes:     append([]byte(nil), orig.RawBytes...),
	}, nil
}

func runProxySecurityHarness(edge *httptest.Server, spec blueprint.ProxySpec, priv []byte, jwtSecret []byte, hits *atomic.Int64) []proxySecurityCheck {
	checks := make([]proxySecurityCheck, 0, 4+len(spec.Requests)*3)

	before := hits.Load()
	resp, err := edge.Client().Get(edge.URL + "/__elenktis_unknown_route__")
	status := 0
	if err == nil {
		status = resp.StatusCode
		resp.Body.Close()
	}
	checks = append(checks, proxySecurityCheck{
		Name:   "unknown-route-404",
		Status: status,
		Passed: err == nil && status == http.StatusNotFound && hits.Load() == before,
		Detail: "unmapped paths must return 404 with zero backend hits",
	})

	before = hits.Load()
	reqTrav, _ := http.NewRequest(http.MethodGet, edge.URL+"/v1/../etc/passwd", nil)
	resp, err = edge.Client().Do(reqTrav)
	status = 0
	if err == nil {
		status = resp.StatusCode
		resp.Body.Close()
	}
	checks = append(checks, proxySecurityCheck{
		Name:   "path-traversal-rejected",
		Status: status,
		Passed: err == nil && status == http.StatusBadRequest && hits.Load() == before,
		Detail: "dot-segment traversal must return 400 with zero backend hits",
	})

	before = hits.Load()
	status, err = sendRawSmugglingProbe(edge.Listener.Addr().String())
	checks = append(checks, proxySecurityCheck{
		Name:   "smuggling-te-cl-rejected",
		Status: status,
		Passed: err == nil && status == http.StatusBadRequest && hits.Load() == before,
		Detail: "conflicting Transfer-Encoding/Content-Length rejected before routing",
	})

	jwtTok := makeTestHS512JWT(jwtSecret)
	for _, r := range spec.Requests {
		samplePath := materializeRoutePath(r)
		if r.Authentication != "none" {
			before = hits.Load()
			req, _ := http.NewRequest(r.Method, edge.URL+samplePath, nil)
			resp, err = edge.Client().Do(req)
			status = 0
			if err == nil {
				status = resp.StatusCode
				resp.Body.Close()
			}
			checks = append(checks, proxySecurityCheck{
				Name:   r.ID + "/unauthenticated",
				Status: status,
				Passed: err == nil && status == http.StatusUnauthorized && hits.Load() == before,
				Detail: "unauthenticated call rejected with 401 and zero backend hits",
			})
		}

		if r.Signature == "required" && (r.Authentication == "session" || r.Authentication == "jwt" || r.Authentication == "oidc") {
			before = hits.Load()
			req, _ := http.NewRequest(r.Method, edge.URL+samplePath, nil)
			if r.Authentication == "session" {
				req.Header.Set("Authorization", "Bearer proxy-test-session")
			} else {
				req.Header.Set("Authorization", "Bearer "+jwtTok)
			}
			resp, err = edge.Client().Do(req)
			status = 0
			if err == nil {
				status = resp.StatusCode
				resp.Body.Close()
			}
			checks = append(checks, proxySecurityCheck{
				Name:   r.ID + "/unsigned-rejected",
				Status: status,
				Passed: err == nil && status == http.StatusUnauthorized && hits.Load() == before,
				Detail: "authenticated request without RFC 9421 signature rejected with 401",
			})
		}

		if r.Authentication == "session" && r.ContentType == "application/json" && r.UnknownFields == "reject" {
			before = hits.Load()
			badJSON := []byte(`{"__elenktis_unknown_probe":true}`)
			req, _ := http.NewRequest(r.Method, edge.URL+samplePath, bytes.NewReader(badJSON))
			req.Header.Set("Authorization", "Bearer proxy-test-session")
			req.Header.Set("Content-Type", "application/json")
			if r.Signature == "required" {
				_ = signatures.SignHTTPRequest(req, badJSON, r.ID, signatures.RandomNonce(), "k-test", "ml-dsa-65", priv, nil, time.Now(), 30*time.Second)
			}
			resp, err = edge.Client().Do(req)
			status = 0
			if err == nil {
				status = resp.StatusCode
				resp.Body.Close()
			}
			checks = append(checks, proxySecurityCheck{
				Name:   r.ID + "/unknown-field-rejected",
				Status: status,
				Passed: err == nil && status == http.StatusUnprocessableEntity && hits.Load() == before,
				Detail: "unknown JSON field rejected with 422 and zero backend hits",
			})
		}
	}
	return checks
}

func materializeRoutePath(r blueprint.RequestSpec) string {
	if len(r.Segments) == 0 {
		return r.CanonicalPath
	}
	parts := make([]string, 0, len(r.Segments))
	for _, s := range r.Segments {
		if s.Kind == "param" {
			parts = append(parts, "sample-id")
		} else {
			parts = append(parts, s.Value)
		}
	}
	return "/" + strings.Join(parts, "/")
}

func makeTestHS512JWT(secret []byte) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS512","kid":"jwt-test"}`))
	claims, _ := json.Marshal(map[string]any{
		"sub": "test_user",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	pay := base64.RawURLEncoding.EncodeToString(claims)
	inp := hdr + "." + pay
	mac := hmac.New(sha512.New, secret)
	_, _ = mac.Write([]byte(inp))
	return inp + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func sendRawSmugglingProbe(addr string) (int, error) {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	raw := "POST /v1/smug HTTP/1.1\r\nHost: " + addr + "\r\nContent-Length: 4\r\nContent-Length: 5\r\nConnection: close\r\n\r\ntest"
	if _, err := conn.Write([]byte(raw)); err != nil {
		return 0, err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0, fmt.Errorf("unexpected HTTP status line %q", line)
	}
	return strconv.Atoi(fields[1])
}
