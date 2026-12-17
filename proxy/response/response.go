package response

import (
	"encoding/json"
	stderrors "errors"
	"io"
	"net/http"
	"strings"

	"elenktis/runtime/errors"
)

// UpstreamResponse holds a bounded, header-sanitized upstream HTTP response.
type UpstreamResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

var strippedResponseHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"proxy-connection":    true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"server":              true,
	"x-powered-by":        true,
}

// ReadAndSanitize reads up to maxBytes of upstream response body and strips unsafe headers.
func ReadAndSanitize(resp *http.Response, maxBytes uint64, authenticated bool) (*UpstreamResponse, error) {
	if resp == nil {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "empty upstream response")
	}
	defer resp.Body.Close()

	if maxBytes == 0 {
		maxBytes = 262144
	}
	if resp.ContentLength > int64(maxBytes) {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "upstream response exceeds size limit")
	}
	lr := io.LimitReader(resp.Body, int64(maxBytes)+1)
	body, err := io.ReadAll(lr)
	if err != nil {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "failed reading upstream response").WithCause(err)
	}
	if uint64(len(body)) > maxBytes {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "upstream response exceeds size limit")
	}

	connDrop := make(map[string]bool)
	for _, v := range resp.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				connDrop[t] = true
			}
		}
	}

	clean := make(http.Header, len(resp.Header)+2)
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if strippedResponseHeaders[lk] || connDrop[lk] || strings.HasPrefix(lk, "x-elenktis-internal-") {
			continue
		}
		clean[k] = append([]string(nil), vals...)
	}
	clean.Set("X-Content-Type-Options", "nosniff")
	if authenticated && clean.Get("Cache-Control") == "" {
		clean.Set("Cache-Control", "no-store")
	}

	return &UpstreamResponse{
		StatusCode: resp.StatusCode,
		Headers:    clean,
		Body:       body,
	}, nil
}

// WriteUpstream writes a sanitized upstream response to the client ResponseWriter.
func WriteUpstream(w http.ResponseWriter, up *UpstreamResponse, requestID string) {
	if up == nil {
		WriteError(w, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "missing upstream response"), requestID)
		return
	}
	for k, vals := range up.Headers {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	if requestID != "" {
		w.Header().Set("X-Request-Id", requestID)
	}
	w.WriteHeader(up.StatusCode)
	if len(up.Body) > 0 {
		_, _ = w.Write(up.Body)
	}
}

// WriteError emits a redacted Section 11 JSON error envelope without leaking internal details.
func WriteError(w http.ResponseWriter, err error, requestID string) {
	var rtErr *errors.RuntimeError
	if !stderrors.As(err, &rtErr) || rtErr == nil {
		rtErr = errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "request rejected")
	}
	if requestID != "" && rtErr.RequestID == "" {
		rtErr = rtErr.WithRequestID(requestID)
	}
	status := rtErr.HTTPStatus
	if status < 400 || status > 599 {
		status = errors.StatusForCode(rtErr.Code)
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if rtErr.RequestID != "" {
		w.Header().Set("X-Request-Id", rtErr.RequestID)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rtErr.PublicPayload())
}
