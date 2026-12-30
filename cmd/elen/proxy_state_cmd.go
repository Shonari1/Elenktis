package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"elenktis/internal/redisclient"
	"elenktis/proxy/authentication"
	"elenktis/proxy/ratelimit"
	"elenktis/proxy/replay"
)

func cmdProxyStateServer(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	listenAddr := "127.0.0.1:9450"
	redisURL := os.Getenv("ELEN_REDIS_URL")
	replayDir := ""
	token := os.Getenv("ELEN_STATE_TOKEN")
	if token == "" {
		token = os.Getenv("ELEN_REPLAY_TOKEN")
	}
	tlsCert, tlsKey := "", ""
	devHTTP, allowPriv := false, false

	for i := 0; i < len(args); i++ {
		a := args[i]
		val := ""
		hasNext := i+1 < len(args)
		consumeFlagVal := func(prefix string) (string, bool) {
			if strings.HasPrefix(a, prefix+"=") {
				return strings.TrimPrefix(a, prefix+"="), true
			}
			if a == prefix && hasNext {
				i++
				return args[i], true
			}
			return "", false
		}
		switch {
		case a == "--dev" || a == "--dev-http":
			devHTTP = true
		case a == "--allow-private-redis":
			allowPriv = true
		case a == "--deny-private-redis":
			allowPriv = false
		case func() bool { v, ok := consumeFlagVal("--listen"); val = v; return ok }():
			listenAddr = val
		case func() bool { v, ok := consumeFlagVal("--redis-url"); val = v; return ok }():
			redisURL = val
		case func() bool { v, ok := consumeFlagVal("--replay-dir"); val = v; return ok }():
			replayDir = val
		case func() bool { v, ok := consumeFlagVal("--token"); val = v; return ok }():
			token = val
		case func() bool { v, ok := consumeFlagVal("--tls-cert"); val = v; return ok }():
			tlsCert = val
		case func() bool { v, ok := consumeFlagVal("--tls-key"); val = v; return ok }():
			tlsKey = val
		default:
			return emitUsageError(stderr, jsonMode, "proxy state-server", fmt.Sprintf("unknown flag %q", a))
		}
	}

	tlsCfg, err := buildTLSServerConfig(tlsCert, tlsKey, "state-server")
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy state-server", "ELEN-CLI-0030", err.Error())
	}
	if tlsCfg == nil && !isLoopbackListenAddr(listenAddr) {
		return emitUsageError(stderr, jsonMode, "proxy state-server", "--tls-cert and --tls-key required for non-loopback --listen")
	}

	if strings.TrimSpace(token) == "" && !devHTTP {
		return emitUsageError(stderr, jsonMode, "proxy state-server", "--token or ELEN_STATE_TOKEN is required unless --dev-http is set")
	}

	var (
		replayBackend replay.DistributedBackend
		rlBackend     ratelimit.Backend
		sessBackend   authentication.SessionBackend
		pingFn        = func(context.Context) error { return nil }
		backendKind   = "memory"
		redisCli      *redisclient.Client
	)

	if strings.TrimSpace(redisURL) != "" {
		u, err := url.Parse(strings.TrimSpace(redisURL))
		if err != nil {
			return emitUsageError(stderr, jsonMode, "proxy state-server", fmt.Sprintf("invalid --redis-url: %v", err))
		}
		if strings.EqualFold(u.Scheme, "redis") && !devHTTP {
			return emitUsageError(stderr, jsonMode, "proxy state-server", "redis:// requires --dev-http; use rediss:// in production")
		}
		cli, err := redisclient.New(redisclient.Config{URL: redisURL, AllowPrivateIPs: allowPriv})
		if err != nil {
			return emitCLIError(stderr, jsonMode, "proxy state-server", "ELEN-CLI-0031", err.Error())
		}
		redisCli = cli
		defer redisCli.Close()
		replayBackend = replay.NewRedisBackend(cli, "")
		rlBackend = ratelimit.NewRedisBackend(cli, "")
		sessBackend = authentication.NewRedisSessionBackend(cli, "")
		pingFn = cli.Ping
		backendKind = "redis"
	} else {
		if replayDir != "" {
			kv, err := replay.NewFileKVBackend(replayDir, 200000, nil)
			if err != nil {
				return emitCLIError(stderr, jsonMode, "proxy state-server", "ELEN-PRX-0016", err.Error())
			}
			defer kv.Close()
			replayBackend = kv
			pingFn = kv.Ping
			backendKind = "file"
		} else {
			replayBackend = replay.NewMemoryStore(200000, nil)
		}
		rlBackend = &localRLBackend{lim: ratelimit.New(131072, nil)}
		sessBackend = &memSessionBackend{store: authentication.NewBoundedSessionStore(200000)}
	}

	replayHandler := replay.NewSharedHTTPHandler(replayBackend, token)
	rlHandler := ratelimit.NewSharedHTTPHandler(rlBackend, token)
	sessHandler := authentication.NewSharedSessionHandler(sessBackend, token)

	mux := http.NewServeMux()
	mux.Handle("/consume", replayHandler)
	mux.Handle("/replay/", http.StripPrefix("/replay", replayHandler))
	mux.Handle("/ratelimit/", http.StripPrefix("/ratelimit", rlHandler))
	mux.Handle("/session/", http.StripPrefix("/session", sessHandler))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := pingFn(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"unavailable"}`))
			return
		}
		_, _ = fmt.Fprintf(w, `{"status":"ok","backend":%q}`, backendKind)
	})

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy state-server", "ELEN-PRX-0015", err.Error())
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16384,
	}

	if jsonMode {
		_ = writeJSON(stdout, map[string]any{
			"command": "proxy state-server",
			"status":  "listening",
			"listen":  ln.Addr().String(),
			"backend": backendKind,
			"tls":     tlsCfg != nil,
		}, ExitOK)
	} else {
		fmt.Fprintf(stdout, "elenktis cluster state-server listening on %s (backend=%s tls=%v)\n",
			ln.Addr().String(), backendKind, tlsCfg != nil)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return emitCLIError(stderr, jsonMode, "proxy state-server", "ELEN-PRX-0015", err.Error())
	}
	return ExitOK
}

type localRLBackend struct {
	lim *ratelimit.Limiter
}

func (l *localRLBackend) Allow(ctx context.Context, key string, rpm int64, now time.Time) (bool, error) {
	return l.lim.AllowKey(ctx, key, rpm, now)
}

type memSessionBackend struct {
	store *authentication.SessionStore
}

func (m *memSessionBackend) Get(_ context.Context, tokenHash string) (authentication.SessionRecord, bool, error) {
	rec, ok := m.store.Lookup(tokenHash, time.Now())
	return rec, ok, nil
}

func (m *memSessionBackend) Put(_ context.Context, tokenHash string, rec authentication.SessionRecord) error {
	m.store.Put(tokenHash, rec)
	return nil
}

func (m *memSessionBackend) Delete(_ context.Context, tokenHash string) error {
	m.store.Delete(tokenHash)
	return nil
}
