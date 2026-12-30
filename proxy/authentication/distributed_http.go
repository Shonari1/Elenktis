package authentication

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"elenktis/internal/httputil"
)

// HTTPSessionBackend delegates session lookup/write/delete to a central cluster state service.
type HTTPSessionBackend struct {
	Endpoint string
	Token    string
	Client   *http.Client
}

func (h *HTTPSessionBackend) httpClient() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	return httputil.DefaultPooledClient()
}

type sessionPutReq struct {
	TokenHash string        `json:"token_hash"`
	Record    SessionRecord `json:"record"`
}

// Get fetches a session record from /get?token_hash=...
func (h *HTTPSessionBackend) Get(ctx context.Context, tokenHash string) (SessionRecord, bool, error) {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return SessionRecord{}, false, fmt.Errorf("shared HTTP session endpoint missing")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(h.Endpoint, "/")+"/get?token_hash="+url.QueryEscape(tokenHash), nil)
	if err != nil {
		return SessionRecord{}, false, err
	}
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return SessionRecord{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return SessionRecord{}, false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return SessionRecord{}, false, fmt.Errorf("remote session service returned %d", resp.StatusCode)
	}
	var rec SessionRecord
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(&rec); err != nil {
		return SessionRecord{}, false, err
	}
	return rec, true, nil
}

// Put stores a session record via POST /put.
func (h *HTTPSessionBackend) Put(ctx context.Context, tokenHash string, rec SessionRecord) error {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return fmt.Errorf("shared HTTP session endpoint missing")
	}
	raw, err := json.Marshal(sessionPutReq{TokenHash: tokenHash, Record: rec})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(h.Endpoint, "/")+"/put", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("remote session service returned %d", resp.StatusCode)
	}
	return nil
}

// Delete removes a session record via POST /delete.
func (h *HTTPSessionBackend) Delete(ctx context.Context, tokenHash string) error {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return fmt.Errorf("shared HTTP session endpoint missing")
	}
	raw, _ := json.Marshal(map[string]string{"token_hash": tokenHash})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(h.Endpoint, "/")+"/delete", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("remote session service returned %d", resp.StatusCode)
	}
	return nil
}

// Ping checks remote session service health via GET /healthz.
func (h *HTTPSessionBackend) Ping(ctx context.Context) error {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return fmt.Errorf("shared HTTP session endpoint missing")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(h.Endpoint, "/")+"/healthz", nil)
	if err != nil {
		return err
	}
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("remote session service unhealthy (%d)", resp.StatusCode)
	}
	return nil
}

func validTokenHash(h string) bool {
	if len(h) == 0 || len(h) > 128 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

func writeSessionJSONErr(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// NewSharedSessionHandler serves distributed session get/put/delete/healthz over HTTP.
func NewSharedSessionHandler(backend SessionBackend, authToken string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if p, ok := backend.(interface{ Ping(context.Context) error }); ok {
			if err := p.Ping(r.Context()); err != nil {
				writeSessionJSONErr(w, http.StatusServiceUnavailable, `{"status":"unavailable"}`)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/get", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !httputil.VerifyBearerAuth(w, r, authToken) {
			return
		}
		h := r.URL.Query().Get("token_hash")
		if !validTokenHash(h) {
			writeSessionJSONErr(w, http.StatusBadRequest, `{"error":"bad request"}`)
			return
		}
		rec, ok, err := backend.Get(r.Context(), h)
		if err != nil {
			writeSessionJSONErr(w, http.StatusServiceUnavailable, `{"error":"unavailable"}`)
			return
		}
		if !ok {
			writeSessionJSONErr(w, http.StatusNotFound, `{"error":"not found"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rec)
	})
	mux.HandleFunc("/put", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !httputil.VerifyBearerAuth(w, r, authToken) {
			return
		}
		var req sessionPutReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 32768)).Decode(&req); err != nil || !validTokenHash(req.TokenHash) {
			writeSessionJSONErr(w, http.StatusBadRequest, `{"error":"bad request"}`)
			return
		}
		if req.Record.ExpiresAt.IsZero() {
			req.Record.ExpiresAt = time.Now().UTC().Add(24 * time.Hour)
		} else if maxExp := time.Now().UTC().Add(7 * 24 * time.Hour); req.Record.ExpiresAt.After(maxExp) {
			req.Record.ExpiresAt = maxExp
		}
		if err := backend.Put(r.Context(), req.TokenHash, req.Record); err != nil {
			writeSessionJSONErr(w, http.StatusServiceUnavailable, `{"error":"unavailable"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !httputil.VerifyBearerAuth(w, r, authToken) {
			return
		}
		var req struct {
			TokenHash string `json:"token_hash"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || !validTokenHash(req.TokenHash) {
			writeSessionJSONErr(w, http.StatusBadRequest, `{"error":"bad request"}`)
			return
		}
		if err := backend.Delete(r.Context(), req.TokenHash); err != nil {
			writeSessionJSONErr(w, http.StatusServiceUnavailable, `{"error":"unavailable"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	return mux
}
