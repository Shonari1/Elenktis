package replay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"elenktis/internal/httputil"
)

// FileKVBackend provides an atomic, multi-instance POSIX-locked shared replay store
// persisted in dir/replay.db via flock + atomic temp-file rename.
type FileKVBackend struct {
	mu         sync.Mutex
	dir        string
	maxEntries int
	nowFunc    func() time.Time
	closed     atomic.Bool
}

// NewFileKVBackend initializes a persistent atomic replay directory backend.
func NewFileKVBackend(dir string, maxEntries int, nowFunc func() time.Time) (*FileKVBackend, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("shared replay directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create shared replay directory: %w", err)
	}
	if maxEntries <= 0 {
		maxEntries = 100000
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &FileKVBackend{
		dir:        dir,
		maxEntries: maxEntries,
		nowFunc:    nowFunc,
	}, nil
}

// Close marks the backend unavailable so subsequent Consume or Ping calls fail closed.
func (b *FileKVBackend) Close() {
	if b != nil {
		b.closed.Store(true)
	}
}

// Ping verifies the shared replay directory is open and lockable.
func (b *FileKVBackend) Ping(_ context.Context) error {
	if b == nil || b.closed.Load() {
		return fmt.Errorf("shared replay backend closed")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	unlock, err := b.flock()
	if err != nil {
		return err
	}
	defer unlock()
	return nil
}

// PutIfAbsent atomically checks and inserts key with ttl across processes/instances.
func (b *FileKVBackend) PutIfAbsent(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if b == nil || b.closed.Load() {
		return false, fmt.Errorf("shared replay backend unavailable")
	}
	if ctx != nil && ctx.Err() != nil {
		return false, ctx.Err()
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed.Load() {
		return false, fmt.Errorf("shared replay backend unavailable")
	}

	unlock, err := b.flock()
	if err != nil {
		return false, err
	}
	defer unlock()

	dbPath := filepath.Join(b.dir, "replay.db")
	entries := make(map[string]int64)
	if f, err := os.Open(dbPath); err == nil {
		const maxReplayDBBytes = 64 << 20
		if fi, sErr := f.Stat(); sErr != nil {
			_ = f.Close()
			return false, sErr
		} else if fi.Size() > maxReplayDBBytes {
			_ = f.Close()
			return false, fmt.Errorf("shared replay database exceeds %d bytes", maxReplayDBBytes)
		}
		raw, rErr := io.ReadAll(io.LimitReader(f, maxReplayDBBytes+1))
		_ = f.Close()
		if rErr != nil {
			return false, rErr
		}
		if len(raw) > maxReplayDBBytes {
			return false, fmt.Errorf("shared replay database exceeds %d bytes", maxReplayDBBytes)
		}
		if len(raw) > 0 {
			if uErr := json.Unmarshal(raw, &entries); uErr != nil {
				return false, fmt.Errorf("corrupt shared replay database: %w", uErr)
			}
		}
	} else if !os.IsNotExist(err) {
		return false, err
	}

	nowUnix := b.nowFunc().UTC().UnixNano()
	if exp, exists := entries[key]; exists && nowUnix < exp {
		return true, nil
	}

	for k, exp := range entries {
		if nowUnix >= exp {
			delete(entries, k)
		}
	}
	if len(entries) >= b.maxEntries {
		return false, fmt.Errorf("shared replay store saturated (%d entries)", len(entries))
	}

	entries[key] = nowUnix + ttl.Nanoseconds()
	encoded, err := json.Marshal(entries)
	if err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(b.dir, ".replay-*.tmp")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false, err
	}
	if err := os.Rename(tmpName, dbPath); err != nil {
		_ = os.Remove(tmpName)
		return false, err
	}
	return false, nil
}

func (b *FileKVBackend) flock() (func(), error) {
	lockPath := filepath.Join(b.dir, "replay.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// HTTPBackend delegates atomic nonce consumption over HTTPS/HTTP to a central shared replay service.
type HTTPBackend struct {
	Endpoint string
	Token    string
	Client   *http.Client
}

func (h *HTTPBackend) httpClient() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	return httputil.DefaultPooledClient()
}

type consumeRequest struct {
	Key        string `json:"key"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

type consumeResponse struct {
	Existed bool `json:"existed"`
}

// PutIfAbsent performs an atomic HTTP POST /consume against Endpoint.
func (h *HTTPBackend) PutIfAbsent(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return false, fmt.Errorf("shared HTTP replay endpoint missing")
	}
	cli := h.httpClient()
	ttlSec := int64(ttl.Seconds())
	if ttlSec <= 0 {
		ttlSec = 60
	}
	body, _ := json.Marshal(consumeRequest{Key: key, TTLSeconds: ttlSec})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(h.Endpoint, "/")+"/consume", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return false, fmt.Errorf("read remote replay response: %w", err)
	}
	if resp.StatusCode == http.StatusConflict {
		return true, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("remote replay service returned %d", resp.StatusCode)
	}
	var out consumeResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return false, err
	}
	return out.Existed, nil
}

// Ping checks remote replay service health via GET /healthz.
func (h *HTTPBackend) Ping(ctx context.Context) error {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return fmt.Errorf("shared HTTP replay endpoint missing")
	}
	cli := h.httpClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(h.Endpoint, "/")+"/healthz", nil)
	if err != nil {
		return err
	}
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("remote replay service unhealthy (%d)", resp.StatusCode)
	}
	return nil
}

const (
	minReplayTTLSeconds = int64(1)
	maxReplayTTLSeconds = int64(7 * 24 * 3600)
)

// NewSharedHTTPHandler serves DistributedBackend operations over /consume and /healthz
// with optional required bearer token authentication.
func NewSharedHTTPHandler(backend DistributedBackend, authToken string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if p, ok := backend.(interface{ Ping(context.Context) error }); ok {
			if err := p.Ping(r.Context()); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":"unavailable"}`))
				return
			}
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/consume", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !httputil.VerifyBearerAuth(w, r, authToken) {
			return
		}
		var req consumeRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Key == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad request"}`))
			return
		}
		ttlSec := req.TTLSeconds
		if ttlSec <= 0 {
			ttlSec = 60
		} else if ttlSec < minReplayTTLSeconds {
			ttlSec = minReplayTTLSeconds
		} else if ttlSec > maxReplayTTLSeconds {
			ttlSec = maxReplayTTLSeconds
		}
		existed, err := backend.PutIfAbsent(r.Context(), req.Key, time.Duration(ttlSec)*time.Second)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"unavailable"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if existed {
			w.WriteHeader(http.StatusConflict)
		}
		_ = json.NewEncoder(w).Encode(consumeResponse{Existed: existed})
	})
	return mux
}
