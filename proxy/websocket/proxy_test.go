package websocket

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"elenktis/proxy/blueprint"
)

func TestWebSocketPolicyGuards(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Origin", "https://app.example.com")
	if !IsUpgradeRequest(req) {
		t.Fatalf("expected upgrade detection")
	}
	pol := &blueprint.WebSocketPolicySpec{
		Enabled:           true,
		AllowedOrigins:    []string{"https://app.example.com"},
		AllowedJSONFields: []string{"type", "body"},
	}
	if err := ValidateUpgrade(req, pol); err != nil {
		t.Fatalf("expected valid upgrade: %v", err)
	}
	req.Header.Set("Origin", "https://evil.example")
	if err := ValidateUpgrade(req, pol); err == nil {
		t.Fatalf("expected origin rejection")
	}
	if err := CheckFrameFields([]byte(`{"type":"msg","body":"hi"}`), pol.AllowedJSONFields); err != nil {
		t.Fatalf("expected allowed fields: %v", err)
	}
	if err := CheckFrameFields([]byte(`{"type":"msg","evil":1}`), pol.AllowedJSONFields); err == nil {
		t.Fatalf("expected disallowed JSON field rejection")
	}
}
