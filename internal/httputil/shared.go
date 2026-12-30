// Package httputil provides shared internal HTTP bearer-auth verification
// and pooled client helpers reused across distributed proxy stores.
package httputil

import (
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	sharedClientOnce sync.Once
	sharedClient     *http.Client
)

// DefaultPooledClient returns a process-wide pooled HTTP client with bounded timeouts,
// TLS 1.3 minimum, and redirects disabled.
func DefaultPooledClient() *http.Client {
	sharedClientOnce.Do(func() {
		sharedClient = &http.Client{
			Timeout: 2 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				MaxIdleConns:        128,
				MaxIdleConnsPerHost: 64,
				IdleConnTimeout:     60 * time.Second,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS13,
				},
			},
		}
	})
	return sharedClient
}

// ExtractBearerToken parses an RFC 6750 Authorization: Bearer <token> header strictly,
// rejecting duplicate Authorization headers.
func ExtractBearerToken(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return "", false
	}
	auth := strings.TrimSpace(vals[0])
	if len(auth) < 8 || !strings.EqualFold(auth[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(auth[7:])
	return tok, tok != ""
}

// VerifyBearerAuth enforces constant-time Bearer token auth and fails closed
// when expectedToken is empty.
func VerifyBearerAuth(w http.ResponseWriter, r *http.Request, expectedToken string) bool {
	if strings.TrimSpace(expectedToken) == "" {
		http.Error(w, `{"error":"authentication not configured"}`, http.StatusUnauthorized)
		return false
	}
	got, ok := ExtractBearerToken(r)
	if !ok {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return false
	}
	gotSum := sha512.Sum512([]byte(got))
	expSum := sha512.Sum512([]byte(expectedToken))
	if subtle.ConstantTimeCompare(gotSum[:], expSum[:]) != 1 {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return false
	}
	return true
}
