package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"elenktis/internal/redisclient"
	"elenktis/proxy/artifacts"
	"elenktis/proxy/blueprint"
	"elenktis/stdlib/network"
)

func cmdProxyDoctor(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target := ""
	redisURL := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--redis" && i+1 < len(args):
			redisURL = args[i+1]
			i++
		case strings.HasPrefix(a, "--redis="):
			redisURL = strings.TrimPrefix(a, "--redis=")
		case strings.HasPrefix(a, "-"):
			return emitUsageError(stderr, jsonMode, "proxy doctor", fmt.Sprintf("unknown flag %q", a))
		default:
			target = a
		}
	}
	if target == "" {
		return emitUsageError(stderr, jsonMode, "proxy doctor", "missing required <artifact.elrp> argument")
	}
	bundle, err := artifacts.LoadFile(target, artifacts.DevLoadConfig())
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy doctor", "ELEN-ART-0002", err.Error())
	}

	type check struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	}
	var checks []check
	findings := blueprint.LintManifest(bundle.Manifest)
	if len(findings) == 0 {
		checks = append(checks, check{Name: "policy_lint", Status: "ok", Detail: "0 findings"})
	} else {
		checks = append(checks, check{Name: "policy_lint", Status: "warn", Detail: fmt.Sprintf("%d finding(s)", len(findings))})
	}
	for _, p := range bundle.Manifest.Proxies {
		status := "ok"
		detail := fmt.Sprintf("max_header_bytes=%d", p.Limits.MaxHeaderBytes)
		if p.Limits.MaxHeaderBytes < 16000 {
			status = "warn"
			detail += " (recommend >= 16KB for signed PQ headers)"
		}
		checks = append(checks, check{Name: "headers:" + p.Name, Status: status, Detail: detail})
	}
	for _, b := range bundle.Manifest.Backends {
		u, uErr := url.Parse(b.Origin)
		if uErr != nil {
			checks = append(checks, check{Name: "backend:" + b.Name, Status: "fail", Detail: "invalid origin URL"})
			continue
		}
		hostPort := u.Host
		if u.Port() == "" {
			if u.Scheme == "https" {
				hostPort = net.JoinHostPort(u.Hostname(), "443")
			} else {
				hostPort = net.JoinHostPort(u.Hostname(), "80")
			}
		}
		conn, dErr := net.DialTimeout("tcp", hostPort, 1500*time.Millisecond)
		if dErr != nil {
			checks = append(checks, check{Name: "backend:" + b.Name, Status: "warn", Detail: fmt.Sprintf("unreachable: %s", hostPort)})
		} else {
			_ = conn.Close()
			checks = append(checks, check{Name: "backend:" + b.Name, Status: "ok", Detail: fmt.Sprintf("reachable (%s, tls=%s)", hostPort, b.TLS)})
		}
	}
	if redisURL != "" {
		rc, rErr := redisclient.New(redisclient.Config{URL: redisURL, AllowPrivateIPs: true, DialTimeout: 2 * time.Second, CommandTimeout: 2 * time.Second})
		if rErr != nil {
			checks = append(checks, check{Name: "redis", Status: "fail", Detail: rErr.Error()})
		} else {
			defer rc.Close()
			if pErr := rc.Ping(context.Background()); pErr != nil {
				checks = append(checks, check{Name: "redis", Status: "fail", Detail: pErr.Error()})
			} else {
				checks = append(checks, check{Name: "redis", Status: "ok", Detail: "PING succeeded"})
			}
		}
	}
	if jsonMode {
		return writeJSON(stdout, map[string]any{"command": "proxy doctor", "checks": checks, "findings": findings}, ExitOK)
	}
	for _, c := range checks {
		fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
	}
	return ExitOK
}

func cmdProxyAdminAction(action string, args []string, stdout, stderr io.Writer, jsonMode bool) int {
	adminURL := ""
	tokenEnv := ""
	artifactPath := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--admin" && i+1 < len(args):
			adminURL = strings.TrimRight(strings.TrimSpace(args[i+1]), "/")
			i++
		case strings.HasPrefix(a, "--admin="):
			adminURL = strings.TrimRight(strings.TrimSpace(strings.TrimPrefix(a, "--admin=")), "/")
		case a == "--token-env" && i+1 < len(args):
			tokenEnv = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--token-env="):
			tokenEnv = strings.TrimSpace(strings.TrimPrefix(a, "--token-env="))
		case a == "--artifact" && i+1 < len(args):
			artifactPath = args[i+1]
			i++
		case strings.HasPrefix(a, "--artifact="):
			artifactPath = strings.TrimPrefix(a, "--artifact=")
		default:
			return emitUsageError(stderr, jsonMode, "proxy "+action, fmt.Sprintf("unknown flag %q", a))
		}
	}
	if adminURL == "" || tokenEnv == "" {
		return emitUsageError(stderr, jsonMode, "proxy "+action, "requires --admin <url> and --token-env <ENV>")
	}
	token := strings.TrimSpace(os.Getenv(tokenEnv))
	if token == "" {
		return emitCLIError(stderr, jsonMode, "proxy "+action, "ELEN-CLI-0023", fmt.Sprintf("environment variable %s is empty", tokenEnv))
	}
	parsed, err := url.Parse(adminURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Hostname() == "" {
		return emitCLIError(stderr, jsonMode, "proxy "+action, "ELEN-CLI-0024", "invalid --admin URL")
	}
	isLoopback := parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "::1" || strings.EqualFold(parsed.Hostname(), "localhost")
	if parsed.Scheme == "http" && !isLoopback {
		return emitCLIError(stderr, jsonMode, "proxy "+action, "ELEN-CLI-0024", "admin URL must use https:// for non-loopback hosts")
	}

	var endpoint string
	var body []byte
	switch action {
	case "shadow":
		endpoint = "/admin/policy/shadow"
		if artifactPath == "" {
			return emitUsageError(stderr, jsonMode, "proxy shadow", "requires --artifact <file.elrp>")
		}
		body, err = readBoundedRegularFile(artifactPath, 64<<20)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "proxy shadow", "ELEN-CLI-0020", err.Error())
		}
	case "promote":
		endpoint = "/admin/policy/activate"
		if artifactPath == "" {
			return emitUsageError(stderr, jsonMode, "proxy promote", "requires --artifact <file.elrp>")
		}
		body, err = readBoundedRegularFile(artifactPath, 64<<20)
		if err != nil {
			return emitCLIError(stderr, jsonMode, "proxy promote", "ELEN-CLI-0020", err.Error())
		}
	case "rollback":
		endpoint = "/admin/policy/rollback"
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, adminURL+endpoint, bytes.NewReader(body))
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy "+action, "ELEN-CLI-0024", err.Error())
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	cli := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: network.NewTLSConfig().GoTLSConfig(),
		},
	}
	resp, err := cli.Do(req)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy "+action, "ELEN-CLI-0025", err.Error())
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return emitCLIError(stderr, jsonMode, "proxy "+action, "ELEN-CLI-0025", fmt.Sprintf("admin API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody))))
	}
	if jsonMode {
		_, _ = stdout.Write(append(bytes.TrimSpace(respBody), '\n'))
		return ExitOK
	}
	fmt.Fprintf(stdout, "%s succeeded: %s\n", action, strings.TrimSpace(string(respBody)))
	return ExitOK
}
