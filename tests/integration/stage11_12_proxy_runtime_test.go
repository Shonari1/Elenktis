package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStage11And12ProxyCLIBuildTestAndLiveRun(t *testing.T) {
	root := repoRoot(t)
	bin := filepath.Join(t.TempDir(), "elen")
	build := exec.Command("go", "build", "-o", bin, "./cmd/elen")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("failed building elen binary: %v\n%s", err, string(out))
	}

	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "edge.elen")
	src := `module stage12_e2e
import proxy

pub backend API {
    origin = "https://api.internal"
    tls = required
    connect_timeout = 2s
    request_timeout = 5s
    max_connections = 64
    allow_redirects = false
}

pub proxy Edge {
    listen = "127.0.0.1:9090"
    use_backend = API

    limits {
        max_header_bytes = 8KB
        max_body_bytes = 8KB
        max_response_bytes = 8KB
        max_concurrent_requests = 32
        request_timeout = 5s
        queue_capacity = 16
        max_json_depth = 16
        max_array_items = 64
        rate_limit_rpm = 120
    }

    request CreateNote {
        id = "notes.create.v1"
        method = POST
        path = "/v1/notes"
        content_type = "application/json"
        authentication = session
        signature = required
        unknown_fields = reject
        duplicate_fields = reject

        body {
            title: String where length(title) >= 1 && length(title) <= 80
        }

        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            clock_skew = 5s
            store = memory
        }
    }
}
`
	if err := os.WriteFile(srcFile, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. `elen proxy build` compiles to .elrp artifact.
	elrpPath := filepath.Join(tmp, "edge.elrp")
	if out, code := runCLI(t, bin, root, "proxy", "build", srcFile, "-o", elrpPath); code != 0 {
		t.Fatalf("proxy build failed (%d): %s", code, out)
	}

	// 2. `elen proxy test --json` executes security verification harness against the compiled .elrp.
	out, code := runCLI(t, bin, root, "proxy", "test", elrpPath, "--json")
	if code != 0 {
		t.Fatalf("proxy test failed (%d):\n%s", code, out)
	}
	var report struct {
		OK                  bool `json:"ok"`
		Passed              int  `json:"passed"`
		Failed              int  `json:"failed"`
		BackendHitsOnReject int  `json:"backend_hits_on_reject"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("invalid proxy test JSON: %v\n%s", err, out)
	}
	if !report.OK || report.Passed < 5 || report.Failed != 0 || report.BackendHitsOnReject != 0 {
		t.Fatalf("unexpected proxy test report: %+v\nraw:\n%s", report, out)
	}

	// 3. Real subprocess `elen proxy run --dev-http --listen <freePort> --allow-private-backends` + live HTTP check + SIGINT graceful exit.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	runElrpSrc := strings.Replace(src, `origin = "https://api.internal"`, `origin = "http://127.0.0.1:9"`, 1)
	runElrpSrc = strings.Replace(runElrpSrc, `tls = required`, `tls = disabled`, 1)
	runFile := filepath.Join(tmp, "run_edge.elen")
	if err := os.WriteFile(runFile, []byte(runElrpSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "proxy", "run", runFile, "--dev-http", "--allow-unsigned", "--allow-private-backends", "--listen", addr)
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed starting elen proxy run: %v", err)
	}

	client := &http.Client{Timeout: time.Second}
	var resp *http.Response
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err = client.Get("http://" + addr + "/unknown-probe")
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("failed connecting to live proxy run server at %s: %v (stdout=%s stderr=%s)", addr, err, stdoutBuf.String(), stderrBuf.String())
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		_ = cmd.Process.Kill()
		t.Fatalf("expected 404 from live proxy run, got %d", resp.StatusCode)
	}

	_ = cmd.Process.Signal(os.Interrupt)
	waitErr := cmd.Wait()
	if waitErr != nil {
		t.Fatalf("expected graceful shutdown on SIGINT, got %v (stderr=%s)", waitErr, stderrBuf.String())
	}
}
