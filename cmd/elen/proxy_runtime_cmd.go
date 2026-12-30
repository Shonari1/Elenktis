package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"elenktis/compiler/artifact"
	"elenktis/compiler/source"
	"elenktis/proxy/artifacts"
	"elenktis/proxy/authentication"
	"elenktis/proxy/listener"
	"elenktis/proxy/observability"
	"elenktis/proxy/transport"
	elcrypto "elenktis/stdlib/crypto"
)

func loadProxyBundle(target string, allowUnsigned bool, stderr io.Writer, jsonMode bool, cmdName string) (*artifacts.VerifiedBundle, int) {
	loadCfg := artifacts.DefaultLoadConfig()
	if allowUnsigned {
		loadCfg = artifacts.DevLoadConfig()
	}
	if strings.HasSuffix(target, ".elrp") {
		bundle, err := artifacts.LoadFile(target, loadCfg)
		if err != nil {
			return nil, emitCLIError(stderr, jsonMode, cmdName, "ELEN-ART-0002", err.Error())
		}
		return bundle, ExitOK
	}
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, _, err := loadTargetUnits(target, false, bag)
	if err != nil {
		return nil, emitCLIError(stderr, jsonMode, cmdName, "ELEN-CLI-0020", err.Error())
	}
	raw, dec, ok := compileUnits(units, bag)
	if !ok {
		return nil, writeDiagnosticsResult(stderr, jsonMode, cmdName, ExitError, bag.Diagnostics())
	}
	if dec.Header.Kind != artifact.KindELRP {
		return nil, emitCLIError(stderr, jsonMode, cmdName, "ELEN-PRX-0005", "target contains no proxy or backend declarations (.elrp required)")
	}
	bundle, err := artifacts.LoadBytes(raw, loadCfg)
	if err != nil {
		return nil, emitCLIError(stderr, jsonMode, cmdName, "ELEN-PRX-0014", err.Error())
	}
	return bundle, ExitOK
}

func cmdProxyRun(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	target := "."
	hasTarget := false
	listenAddr, proxyName, tlsCert, tlsKey := "", "", "", ""
	adminAddr, adminCert, adminKey, adminClientCA := "", "", "", ""
	adminToken := os.Getenv("ELEN_ADMIN_TOKEN")
	redisURL := os.Getenv("ELEN_REDIS_URL")
	replayDir, replayURL, replayToken := "", "", os.Getenv("ELEN_REPLAY_TOKEN")
	rateLimitURL, rateLimitToken := "", os.Getenv("ELEN_RATELIMIT_TOKEN")
	sessionURL, sessionToken := "", os.Getenv("ELEN_SESSION_TOKEN")
	otlpEndpoint := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
	configPath, publisherKeyB64 := "", ""
	jwksURL, jwksRefreshStr := os.Getenv("ELEN_JWKS_URL"), ""
	subjectSalt := os.Getenv("ELEN_SUBJECT_SALT")
	var trustedProxyFlags []string
	devHTTP, allowPriv, rateLimitFailOpen, allowUnsigned, allowInsecurePublicHTTP := false, false, false, false, false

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
		case a == "--allow-unsigned":
			allowUnsigned = true
		case a == "--allow-insecure-public-http":
			allowInsecurePublicHTTP = true
		case a == "--allow-private-backends":
			allowPriv = true
		case a == "--ratelimit-fail-open":
			rateLimitFailOpen = true
		case func() bool { v, ok := consumeFlagVal("--listen"); val = v; return ok }():
			listenAddr = val
		case func() bool { v, ok := consumeFlagVal("--admin-listen"); val = v; return ok }():
			adminAddr = val
		case func() bool { v, ok := consumeFlagVal("--admin-token"); val = v; return ok }():
			adminToken = val
		case func() bool { v, ok := consumeFlagVal("--admin-tls-cert"); val = v; return ok }():
			adminCert = val
		case func() bool { v, ok := consumeFlagVal("--admin-tls-key"); val = v; return ok }():
			adminKey = val
		case func() bool { v, ok := consumeFlagVal("--admin-client-ca"); val = v; return ok }():
			adminClientCA = val
		case func() bool { v, ok := consumeFlagVal("--redis-url"); val = v; return ok }():
			redisURL = val
		case func() bool { v, ok := consumeFlagVal("--replay-dir"); val = v; return ok }():
			replayDir = val
		case func() bool { v, ok := consumeFlagVal("--replay-url"); val = v; return ok }():
			replayURL = val
		case func() bool { v, ok := consumeFlagVal("--replay-token"); val = v; return ok }():
			replayToken = val
		case func() bool { v, ok := consumeFlagVal("--ratelimit-url"); val = v; return ok }():
			rateLimitURL = val
		case func() bool { v, ok := consumeFlagVal("--ratelimit-token"); val = v; return ok }():
			rateLimitToken = val
		case func() bool { v, ok := consumeFlagVal("--session-url"); val = v; return ok }():
			sessionURL = val
		case func() bool { v, ok := consumeFlagVal("--session-token"); val = v; return ok }():
			sessionToken = val
		case func() bool { v, ok := consumeFlagVal("--otlp-endpoint"); val = v; return ok }():
			otlpEndpoint = val
		case func() bool { v, ok := consumeFlagVal("--subject-salt"); val = v; return ok }():
			subjectSalt = val
		case func() bool { v, ok := consumeFlagVal("--trusted-proxies"); val = v; return ok }():
			for _, p := range strings.Split(val, ",") {
				if p = strings.TrimSpace(p); p != "" {
					trustedProxyFlags = append(trustedProxyFlags, p)
				}
			}
		case func() bool { v, ok := consumeFlagVal("--config"); val = v; return ok }():
			configPath = val
		case func() bool { v, ok := consumeFlagVal("--auth-config"); val = v; return ok }():
			configPath = val
		case func() bool { v, ok := consumeFlagVal("--publisher-key"); val = v; return ok }():
			publisherKeyB64 = val
		case func() bool { v, ok := consumeFlagVal("--jwks-url"); val = v; return ok }():
			jwksURL = val
		case func() bool { v, ok := consumeFlagVal("--jwks-refresh"); val = v; return ok }():
			jwksRefreshStr = val
		case func() bool { v, ok := consumeFlagVal("--proxy"); val = v; return ok }():
			proxyName = val
		case func() bool { v, ok := consumeFlagVal("--tls-cert"); val = v; return ok }():
			tlsCert = val
		case func() bool { v, ok := consumeFlagVal("--tls-key"); val = v; return ok }():
			tlsKey = val
		case strings.HasPrefix(a, "-"):
			return emitUsageError(stderr, jsonMode, "proxy run", fmt.Sprintf("unknown flag %q", a))
		default:
			if hasTarget {
				return emitUsageError(stderr, jsonMode, "proxy run", fmt.Sprintf("unexpected extra argument %q", a))
			}
			target = a
			hasTarget = true
		}
	}

	rtCfg, err := loadProxyRuntimeConfig(configPath)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0031", err.Error())
	}
	if adminCert == "" {
		adminCert = rtCfg.AdminTLSCert
	}
	if adminKey == "" {
		adminKey = rtCfg.AdminTLSKey
	}
	if adminClientCA == "" {
		adminClientCA = rtCfg.AdminClientCA
	}
	if redisURL == "" {
		redisURL = rtCfg.RedisURL
	}
	if replayURL == "" {
		replayURL = rtCfg.ReplayURL
	}
	if replayToken == "" {
		replayToken = rtCfg.ReplayToken
	}
	if rateLimitURL == "" {
		rateLimitURL = rtCfg.RateLimitURL
	}
	if rateLimitToken == "" {
		rateLimitToken = rtCfg.RateLimitToken
	}
	if !rateLimitFailOpen {
		rateLimitFailOpen = rtCfg.RateLimitFailOpen
	}
	if sessionURL == "" {
		sessionURL = rtCfg.SessionURL
	}
	if sessionToken == "" {
		sessionToken = rtCfg.SessionToken
	}
	if otlpEndpoint == "" {
		otlpEndpoint = rtCfg.OTLPEndpoint
	}
	if subjectSalt == "" {
		subjectSalt = rtCfg.SubjectSalt
	}
	if publisherKeyB64 == "" {
		publisherKeyB64 = rtCfg.PublisherPublicKeyB64
	}
	if jwksURL == "" {
		jwksURL = rtCfg.JWKSURL
	}
	if jwksRefreshStr == "" {
		jwksRefreshStr = rtCfg.JWKSRefresh
	}
	trustedProxies := append(append([]string(nil), rtCfg.TrustedProxies...), trustedProxyFlags...)

	tlsCfg, err := buildTLSServerConfig(tlsCert, tlsKey, "public")
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0030", err.Error())
	}
	if tlsCfg == nil && !devHTTP {
		return emitUsageError(stderr, jsonMode, "proxy run", "HTTPS TLS certificate (--tls-cert and --tls-key) required unless --dev-http is set")
	}
	if tlsCfg == nil && devHTTP && listenAddr != "" && !isLoopbackListenAddr(listenAddr) && !allowInsecurePublicHTTP {
		return emitUsageError(stderr, jsonMode, "proxy run", "--dev-http without TLS is restricted to loopback addresses unless --allow-insecure-public-http is set")
	}
	adminTLSCfg, err := buildTLSServerConfigWithClientCA(adminCert, adminKey, adminClientCA, "admin")
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0030", err.Error())
	}
	if adminAddr != "" && adminTLSCfg == nil && !isLoopbackListenAddr(adminAddr) {
		return emitUsageError(stderr, jsonMode, "proxy run", "--admin-tls-cert and --admin-tls-key required for non-loopback --admin-listen")
	}
	if otlpEndpoint != "" {
		if err := validateEndpointURL(otlpEndpoint, devHTTP, "otlp"); err != nil {
			return emitUsageError(stderr, jsonMode, "proxy run", err.Error())
		}
	}

	var pubKey []byte
	if strings.TrimSpace(publisherKeyB64) != "" {
		pubKey, err = base64.StdEncoding.DecodeString(strings.TrimSpace(publisherKeyB64))
		if err != nil || len(pubKey) != elcrypto.MLDSA65PublicKeySize {
			return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0031", "invalid ML-DSA-65 publisher public key")
		}
	}
	if len(pubKey) == 0 && !allowUnsigned {
		return emitUsageError(stderr, jsonMode, "proxy run", "--publisher-key (or publisher_public_key_b64 in --config) required unless --allow-unsigned is explicitly set")
	}

	bundle, code := loadProxyBundle(target, allowUnsigned, stderr, jsonMode, "proxy run")
	if code != ExitOK {
		return code
	}

	backends, err := buildClusterBackends(clusterBackendOpts{
		RedisURL:          redisURL,
		ReplayDir:         replayDir,
		ReplayURL:         replayURL,
		ReplayToken:       replayToken,
		RateLimitURL:      rateLimitURL,
		RateLimitToken:    rateLimitToken,
		RateLimitFailOpen: rateLimitFailOpen,
		SessionURL:        sessionURL,
		SessionToken:      sessionToken,
		DevHTTP:           devHTTP,
		AllowPrivate:      allowPriv,
	})
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0031", err.Error())
	}
	defer backends.Close()

	var jwksCache *authentication.JWKSCache
	if strings.TrimSpace(jwksURL) != "" {
		if err := validateEndpointURL(jwksURL, devHTTP, "jwks"); err != nil {
			return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0031", err.Error())
		}
		var refreshDur time.Duration
		if strings.TrimSpace(jwksRefreshStr) != "" {
			refreshDur, err = time.ParseDuration(jwksRefreshStr)
			if err != nil || refreshDur <= 0 {
				return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0031", "invalid --jwks-refresh duration")
			}
		}
		jwksCache = authentication.NewJWKSCache(authentication.JWKSConfig{
			URL:             strings.TrimSpace(jwksURL),
			RefreshInterval: refreshDur,
			AllowPrivateIPs: allowPriv,
		})
	}

	auth, err := buildAuthenticatorFromConfigWithJWKS(rtCfg, backends.SessionStore, jwksCache, devHTTP, allowPriv)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0031", err.Error())
	}
	sigVer, err := buildSignatureVerifierFromConfig(rtCfg)
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0031", err.Error())
	}

	var drainDur, cbCooldown time.Duration
	if rtCfg.DrainTimeout != "" {
		if drainDur, err = time.ParseDuration(rtCfg.DrainTimeout); err != nil || drainDur < 0 {
			return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0031", "invalid drain_timeout")
		}
	}
	if rtCfg.CircuitBreakerCooldown != "" {
		if cbCooldown, err = time.ParseDuration(rtCfg.CircuitBreakerCooldown); err != nil || cbCooldown < 0 {
			return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0031", "invalid circuit_breaker_cooldown")
		}
	}

	var resLoader listener.ResourceLoader
	if rtCfg.ResourceLoader != nil && strings.TrimSpace(rtCfg.ResourceLoader.Endpoint) != "" {
		if err := validateEndpointURL(rtCfg.ResourceLoader.Endpoint, devHTTP, "resource_loader"); err != nil {
			return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-CLI-0031", err.Error())
		}
		resLoader = &httpResourceLoader{
			endpoint: rtCfg.ResourceLoader.Endpoint,
			token:    rtCfg.ResourceLoader.Token,
			client:   buildSafeHTTPClient(allowPriv),
			breaker:  newAdapterBreaker(rtCfg.CircuitBreakerFailures, cbCooldown),
		}
	}

	obs := observability.NewRecorder(stderr, subjectSalt)
	adminAuth := buildAdminAuthFromConfig(rtCfg, adminToken)

	srv, err := listener.NewServer(listener.Config{
		Bundle:                  bundle,
		ProxyName:               proxyName,
		ListenAddr:              listenAddr,
		DevHTTP:                 devHTTP,
		AllowInsecurePublicHTTP: allowInsecurePublicHTTP,
		TLSConfig:               tlsCfg,
		AllowPrivateBackend:     allowPriv,
		PublisherPubKey:         pubKey,
		AllowUnsignedArtifacts:  allowUnsigned,
		Authenticator:           auth,
		SignatureVerifier:       sigVer,
		ReplayStore:             backends.ReplayStore,
		RateLimiter:             backends.RateLimiter,
		ResourceLoader:          resLoader,
		TransportPool: transport.NewPool(transport.PoolConfig{
			AllowPrivateInTests:    allowPriv,
			CircuitBreakerFailures: rtCfg.CircuitBreakerFailures,
			CircuitBreakerCooldown: cbCooldown,
		}),
		Observability:          obs,
		SubjectSalt:            subjectSalt,
		TrustedProxies:         trustedProxies,
		DrainTimeout:           drainDur,
		AdminListenAddr:        adminAddr,
		AdminTLSConfig:         adminTLSCfg,
		AdminAuth:              adminAuth,
		AdminRequireClientCert: adminClientCA != "",
		OTLPEndpoint:           otlpEndpoint,
		OTLPClient:             buildSafeHTTPClient(allowPriv),
	})
	if err != nil {
		return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-PRX-0014", err.Error())
	}

	if jsonMode {
		_ = writeJSON(stdout, map[string]any{
			"command":      "proxy run",
			"status":       "starting",
			"listen":       srv.Addr(),
			"admin_listen": srv.AdminAddr(),
			"dev_http":     devHTTP,
			"module":       bundle.ModuleName,
		}, ExitOK)
	} else {
		fmt.Fprintf(stdout, "elenktis proxy starting on %s (dev_http=%v)\n", srv.Addr(), devHTTP)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if jwksCache != nil {
		jwksCache.Start(ctx)
		defer jwksCache.Close()
	}
	if err := srv.Start(ctx); err != nil {
		return emitCLIError(stderr, jsonMode, "proxy run", "ELEN-PRX-0015", err.Error())
	}
	return ExitOK
}
