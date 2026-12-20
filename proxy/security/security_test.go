package security

import (
	"context"
	"strings"
	"testing"
	"time"

	"elenktis/proxy/blueprint"
)

func TestFieldCryptoAndTokenization(t *testing.T) {
	fc, err := NewFieldCrypto(nil, nil, nil)
	if err != nil {
		t.Fatalf("NewFieldCrypto: %v", err)
	}
	spec := &blueprint.FieldCryptoSpec{
		EncryptFields:            []string{"ssn"},
		TokenizeFields:           []string{"email"},
		DetokenizeResponseFields: []string{"email"},
	}
	in := []byte(`{"ssn":"123-45-6789","email":"alice@example.com"}`)
	out, err := fc.TransformRequestJSON(in, spec)
	if err != nil {
		t.Fatalf("TransformRequestJSON: %v", err)
	}
	s := string(out)
	if strings.Contains(s, "123-45-6789") || strings.Contains(s, "alice@example.com") {
		t.Fatalf("sensitive field leaked: %s", s)
	}
	if !strings.Contains(s, "enc:mlkem768:") || !strings.Contains(s, "tok:") {
		t.Fatalf("expected envelope and token markers: %s", s)
	}
	restored, err := fc.DetokenizeResponseJSON(out, spec)
	if err != nil {
		t.Fatalf("DetokenizeResponseJSON: %v", err)
	}
	if !strings.Contains(string(restored), "alice@example.com") {
		t.Fatalf("expected detokenized email: %s", string(restored))
	}
}

func TestThreatScorerAndTarpit(t *testing.T) {
	now := time.Now()
	ts := NewThreatScorer(blueprint.ThreatPolicySpec{
		Enabled:         true,
		TarpitThreshold: 4,
		BlockThreshold:  6,
		TarpitDelayNs:   int64(10 * time.Millisecond),
		CooldownNs:      int64(time.Minute),
	}, func() time.Time { return now })

	ts.Record("198.51.100.10", "auth_fail")
	ts.Record("198.51.100.10", "auth_fail")
	if act, _ := ts.Evaluate("198.51.100.10"); act != ThreatTarpit {
		t.Fatalf("expected tarpit, got %v", act)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	SleepTarpit(ctx, time.Second) // must return immediately on cancel

	ts.Record("198.51.100.10", "sig_fail")
	if act, _ := ts.Evaluate("198.51.100.10"); act != ThreatBlock {
		t.Fatalf("expected block, got %v", act)
	}
	now = now.Add(2 * time.Minute)
	if act, _ := ts.Evaluate("198.51.100.10"); act != ThreatAllow {
		t.Fatalf("expected cooldown recovery, got %v", act)
	}
}

func TestEvaluateAccessGate(t *testing.T) {
	now := time.Now()
	spec := &blueprint.AccessGatewaySpec{
		Required:             true,
		RequireManagedDevice: true,
		MinOSVersion:         "14.2",
		MaxCertAgeNs:         int64(time.Hour),
		AllowedGroups:        []string{"eng", "ops"},
	}
	good := AccessPosture{
		ManagedDevice: true,
		OSVersion:     "14.10",
		CertIssuedAt:  now.Add(-15 * time.Minute),
		Groups:        []string{"eng"},
	}
	if err := EvaluateAccessGate(spec, good, now); err != nil {
		t.Fatalf("expected allow, got %v", err)
	}
	badOS := good
	badOS.OSVersion = "14.1"
	if err := EvaluateAccessGate(spec, badOS, now); err == nil {
		t.Fatalf("expected OS version rejection")
	}
}
