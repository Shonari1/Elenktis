package network

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"elenktis/runtime/errors"
)

// URL represents a parsed, scheme-validated HTTP/WebSocket URL.
type URL struct {
	Scheme   string
	Host     string
	Port     int
	Path     string
	Query    string
	Fragment string
	Raw      string
}

// ParseURL parses and validates raw as an HTTP(S) or WebSocket (WS/WSS) URL.
func ParseURL(raw string) (*URL, error) {
	if raw == "" || strings.ContainsAny(raw, "\r\n\x00") {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid URL control characters or empty URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "malformed URL").WithCause(err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest,
			fmt.Sprintf("unsupported URL scheme %q (expected http/https/ws/wss)", u.Scheme))
	}
	if u.User != nil {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "embedded URL credentials are forbidden")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "URL missing host")
	}
	port := defaultPortForScheme(scheme)
	if pStr := u.Port(); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest,
				fmt.Sprintf("invalid URL port %q", pStr))
		}
		port = p
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return &URL{
		Scheme:   scheme,
		Host:     host,
		Port:     port,
		Path:     path,
		Query:    u.RawQuery,
		Fragment: u.Fragment,
		Raw:      u.String(),
	}, nil
}

// HostPort returns "host:port" safely bracketed for IPv6 literals.
func (u *URL) HostPort() string {
	if strings.Contains(u.Host, ":") {
		return fmt.Sprintf("[%s]:%d", u.Host, u.Port)
	}
	return fmt.Sprintf("%s:%d", u.Host, u.Port)
}

// String formats the validated canonical URL.
func (u *URL) String() string {
	if u == nil {
		return ""
	}
	return u.Raw
}

func defaultPortForScheme(scheme string) int {
	switch scheme {
	case "https", "wss":
		return 443
	default:
		return 80
	}
}
