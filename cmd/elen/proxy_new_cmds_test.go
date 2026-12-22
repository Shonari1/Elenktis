package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyInitTemplatesValidateAndBuild(t *testing.T) {
	dir := t.TempDir()
	for _, tmpl := range []string{"rest", "grpc", "websocket", "tunnel"} {
		var out, errBuf bytes.Buffer
		if code := cmdProxyInit([]string{"--template", tmpl, "--out", dir}, &out, &errBuf, false); code != ExitOK {
			t.Fatalf("init %s failed (code=%d): %s", tmpl, code, errBuf.String())
		}
		file := filepath.Join(dir, tmpl+"_proxy.elen")
		out.Reset()
		errBuf.Reset()
		if code := cmdProxyValidate([]string{file}, &out, &errBuf, false); code != ExitOK {
			t.Fatalf("validate %s failed (code=%d): %s", tmpl, code, errBuf.String())
		}
	}

	restSrc := filepath.Join(dir, "rest_proxy.elen")
	elrpA := filepath.Join(dir, "a.elrp")
	var out, errBuf bytes.Buffer
	if code := cmdProxyBuild([]string{restSrc, "--out", elrpA}, &out, &errBuf, false); code != ExitOK {
		t.Fatalf("build a.elrp failed: %s", errBuf.String())
	}

	// Diff identical artifacts.
	out.Reset()
	errBuf.Reset()
	if code := cmdProxyDiff([]string{elrpA, elrpA}, &out, &errBuf, false); code != ExitOK || !strings.Contains(out.String(), "no route") {
		t.Fatalf("diff failed (code=%d): out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Client generation (Frontman SDK wrapper).
	tsPath := filepath.Join(dir, "client.ts")
	out.Reset()
	errBuf.Reset()
	if code := cmdProxyClientGen([]string{elrpA, "--out", tsPath, "--sdk-import", "../frontman/index.ts"}, &out, &errBuf, false); code != ExitOK {
		t.Fatalf("client-gen failed: %s", errBuf.String())
	}
	tsRaw, _ := os.ReadFile(tsPath)
	tsStr := string(tsRaw)
	for _, want := range []string{"createFrontman", "PUBLIC_MANIFEST", "client.callRoute", "../frontman/index.ts"} {
		if !strings.Contains(tsStr, want) {
			t.Fatalf("generated TS client missing %q:\n%s", want, tsStr)
		}
	}
	if strings.Contains(tsStr, "fetch(") || strings.Contains(tsStr, "forward_to") || strings.Contains(tsStr, "use_backend") {
		t.Fatalf("generated TS client bypassed Frontman or leaked backend internals:\n%s", tsStr)
	}

	// Lint and doctor.
	out.Reset()
	errBuf.Reset()
	if code := cmdProxyLint([]string{elrpA}, &out, &errBuf, false); code != ExitOK {
		t.Fatalf("lint failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := cmdProxyDoctor([]string{elrpA}, &out, &errBuf, false); code != ExitOK || !strings.Contains(out.String(), "policy_lint") {
		t.Fatalf("doctor failed (code=%d): out=%q err=%q", code, out.String(), errBuf.String())
	}

	// OpenAPI export -> import round-trip.
	oaPath := filepath.Join(dir, "openapi.json")
	out.Reset()
	errBuf.Reset()
	if code := cmdProxyOpenAPI([]string{"export", elrpA, "--out", oaPath}, &out, &errBuf, false); code != ExitOK {
		t.Fatalf("openapi export failed: %s", errBuf.String())
	}
	importPath := filepath.Join(dir, "imported.elen")
	out.Reset()
	errBuf.Reset()
	if code := cmdProxyOpenAPI([]string{"import", oaPath, "--out", importPath}, &out, &errBuf, false); code != ExitOK {
		t.Fatalf("openapi import failed: %s", errBuf.String())
	}
	rawImp, _ := os.ReadFile(importPath)
	if !strings.Contains(string(rawImp), "request OrdersCreate") {
		t.Fatalf("unexpected imported .elen:\n%s", string(rawImp))
	}

	// Shadow / promote / rollback admin commands against httptest server.
	var seenPaths []string
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		seenPaths = append(seenPaths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer adminSrv.Close()
	t.Setenv("ELEN_TEST_ADMIN_TOK", "test-token-123")
	for _, tc := range []struct {
		action string
		args   []string
	}{
		{"shadow", []string{"--admin", adminSrv.URL, "--token-env", "ELEN_TEST_ADMIN_TOK", "--artifact", elrpA}},
		{"promote", []string{"--admin", adminSrv.URL, "--token-env", "ELEN_TEST_ADMIN_TOK", "--artifact", elrpA}},
		{"rollback", []string{"--admin", adminSrv.URL, "--token-env", "ELEN_TEST_ADMIN_TOK"}},
	} {
		out.Reset()
		errBuf.Reset()
		if code := cmdProxyAdminAction(tc.action, tc.args, &out, &errBuf, false); code != ExitOK {
			t.Fatalf("%s failed (code=%d): %s", tc.action, code, errBuf.String())
		}
	}
	if len(seenPaths) != 3 || seenPaths[0] != "/admin/policy/shadow" || seenPaths[1] != "/admin/policy/activate" || seenPaths[2] != "/admin/policy/rollback" {
		t.Fatalf("unexpected admin paths hit: %v", seenPaths)
	}
}
