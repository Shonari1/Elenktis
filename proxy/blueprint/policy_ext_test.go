package blueprint

import (
	"strings"
	"testing"
)

func TestManifestOptionalExtensionsRoundTrip(t *testing.T) {
	m := &Manifest{
		SchemaVersion: ManifestSchemaVersion,
		Module:        "secure_edge",
		Backends: []BackendSpec{{
			Name:   "api",
			Origin: "https://api.example.com",
			Origins: []BackendOriginSpec{
				{Origin: "https://us.api.example.com", Weight: 3, Region: "us-east", HealthPath: "/healthz"},
				{Origin: "https://canary.api.example.com", Weight: 1, Region: "us-east", Canary: true},
			},
			LoadBalance: &LoadBalanceSpec{Strategy: "latency", LocalRegion: "us-east", CanaryPercent: 10},
		}},
		Proxies: []ProxySpec{{
			Name:            "edge",
			Listen:          ":8443",
			CORS:            &CORSPolicySpec{AllowOrigins: []string{"https://app.example.com"}, AllowCredentials: true},
			SecurityHeaders: &SecurityHeadersSpec{HSTS: "max-age=31536000; includeSubDomains", XFrameOptions: "DENY"},
			Threat:          &ThreatPolicySpec{Enabled: true, BlockThreshold: 10, TarpitThreshold: 5},
			Requests: []RequestSpec{{
				Name:           "Transfer",
				ID:             "transfer.create",
				Method:         "POST",
				Path:           "/v1/transfers",
				CanonicalPath:  "/v1/transfers",
				ResponsePolicy: &ResponsePolicySpec{RedactFields: []string{"secret"}, RedactPatterns: true},
				FieldCrypto:    &FieldCryptoSpec{EncryptFields: []string{"account_no"}, TokenizeFields: []string{"email"}},
				Idempotency:    &IdempotencySpec{Required: true, Header: "Idempotency-Key"},
				Upload:         &UploadPolicySpec{AllowedMIME: []string{"application/pdf"}, MaxGzipRatio: 20},
				Access:         &AccessGatewaySpec{Required: true, RequireManagedDevice: true, MinOSVersion: "14.2"},
				WebSocket:      &WebSocketPolicySpec{Enabled: true, MaxFrameBytes: 65536},
				GRPC:           &GRPCPolicySpec{Enabled: true, AllowedMethods: []string{"/pay.Service/Send"}},
				Quota:          &RateQuotaSpec{Cost: 5, Tier: "pro", Burst: 20, WindowRPM: 120},
			}},
		}},
	}
	raw, err := m.MarshalCanonical()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Backends[0].LoadBalance == nil || parsed.Backends[0].LoadBalance.Strategy != "latency" {
		t.Fatalf("lost load balance config")
	}
	req := parsed.Proxies[0].Requests[0]
	if req.Idempotency == nil || !req.Idempotency.Required || req.Quota == nil || req.Quota.Cost != 5 {
		t.Fatalf("lost request extension config")
	}
	pubRaw, err := parsed.MarshalPublicCanonical("abc")
	if err != nil {
		t.Fatalf("public marshal: %v", err)
	}
	if strings.Contains(string(pubRaw), "canary.api.example.com") || strings.Contains(string(pubRaw), "account_no") {
		t.Fatalf("public manifest leaked internal extension fields")
	}
}
