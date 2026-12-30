package hooks

import (
	"net/http"
	"testing"
	"time"

	"elenktis/proxy/artifacts"
	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/response"
	"elenktis/proxy/validation"
	"elenktis/vm/engine"
	"elenktis/vm/limits"
	"elenktis/vm/memory"
)

func TestSanitizeHeadersStripsSensitiveCredentials(t *testing.T) {
	in := http.Header{
		"Authorization":              []string{"Bearer secret-jwt"},
		"Cookie":                     []string{"sid=secret-cookie"},
		"Set-Cookie":                 []string{"sid=new"},
		"X-Api-Key":                  []string{"sk_test_123"},
		"Proxy-Authorization":        []string{"Basic xyz"},
		"X-Elenktis-Internal":        []string{"ok"},
		"X-Elenktis-Internal-Secret": []string{"drop"},
		"X-Custom-Tenant":            []string{"acme"},
	}
	clean := SanitizeHeaders(in)
	for _, stripped := range []string{"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization", "x-elenktis-internal-secret"} {
		if _, exists := clean[stripped]; exists {
			t.Fatalf("expected sensitive header %q to be stripped, got %+v", stripped, clean)
		}
	}
	if clean["x-custom-tenant"] != "acme" {
		t.Fatalf("expected safe custom header preserved, got %+v", clean)
	}
}

func TestNewRunnerRequiresRawArtifactBytes(t *testing.T) {
	if _, err := NewRunner(&artifacts.VerifiedBundle{}, blueprint.ProxySpec{}); err == nil {
		t.Fatalf("expected NewRunner to fail closed when RawBytes are missing")
	}
}

func TestClampHookQuotasTightensWithinSandboxCeiling(t *testing.T) {
	base := limits.HookSandboxQuotas()
	tight := clampHookQuotas(blueprint.LimitsSpec{
		MaxHookFuel:        500,
		MaxHookMemoryBytes: 64 * 1024,
		MaxTasksPerRequest: 2,
		RequestTimeoutNs:   int64(15 * time.Millisecond),
	}, Options{})
	if tight.MaxFuel != 500 {
		t.Fatalf("expected clamped fuel=500, got %d", tight.MaxFuel)
	}
	if tight.MaxHeapBytes != 64*1024 {
		t.Fatalf("expected clamped heap=64KB, got %d", tight.MaxHeapBytes)
	}
	if tight.MaxTasks != 2 {
		t.Fatalf("expected clamped tasks=2, got %d", tight.MaxTasks)
	}
	if tight.Deadline != 15*time.Millisecond {
		t.Fatalf("expected clamped deadline=15ms, got %s", tight.Deadline)
	}

	capped := clampHookQuotas(blueprint.LimitsSpec{
		MaxHookFuel:        999_999_999,
		MaxHookMemoryBytes: 1 << 30,
		MaxTasksPerRequest: 999,
		RequestTimeoutNs:   int64(30 * time.Second),
	}, Options{})
	if capped.MaxFuel != maxHookFuelCeiling {
		t.Fatalf("expected huge fuel capped at %d, got %d", maxHookFuelCeiling, capped.MaxFuel)
	}
	if capped.MaxHeapBytes != base.MaxHeapBytes {
		t.Fatalf("expected huge heap capped at %d, got %d", base.MaxHeapBytes, capped.MaxHeapBytes)
	}
	if capped.MaxTasks != base.MaxTasks {
		t.Fatalf("expected huge tasks capped at %d, got %d", base.MaxTasks, capped.MaxTasks)
	}
	if capped.Deadline != base.Deadline {
		t.Fatalf("expected huge deadline capped at %s, got %s", base.Deadline, capped.Deadline)
	}
}

func TestBuildHookContextAndInterpretDecision(t *testing.T) {
	ctxVal := buildHookContextValue(StageAfterResponse, Input{
		RequestID: "req_123",
		Method:    "POST",
		Path:      "/v1/items",
		Headers: http.Header{
			"Authorization": []string{"Bearer topsecret"},
			"X-Trace-Id":    []string{"trace-9"},
		},
		Query: map[string][]string{"dry_run": {"true"}},
		Route: &blueprint.CompiledRoute{
			Request: blueprint.RequestSpec{ID: "items.create.v1"},
		},
		Identity: &authentication.Identity{
			Subject:       "usr_1",
			Tenant:        "tenant_a",
			Role:          "editor",
			Authenticated: true,
			Scopes:        []string{"items:write"},
		},
		Response: &response.UpstreamResponse{
			StatusCode: 201,
			Headers:    http.Header{"X-Upstream": []string{"ok"}},
		},
	})
	if ctxVal.Kind != memory.ValProxyObj || ctxVal.Struct == nil {
		t.Fatalf("expected ValProxyObj HookContext")
	}
	if ctxVal.Struct.Fields["status"].Int != 201 {
		t.Fatalf("expected status=201, got %+v", ctxVal.Struct.Fields["status"])
	}
	if ctxVal.Struct.Fields["subject_id"].Str != "usr_1" || ctxVal.Struct.Fields["tenant"].Str != "tenant_a" {
		t.Fatalf("unexpected identity fields: %+v", ctxVal.Struct.Fields)
	}

	bodyVal := buildValidatedBodyValue(&validation.ValidatedPayload{
		Body: map[string]any{"name": "Ada", "count": int64(3), "active": true},
	})
	if bodyVal.Struct.Fields["count"].Int != 3 || !bodyVal.Struct.Fields["active"].Bool {
		t.Fatalf("unexpected ValidatedBody fields: %+v", bodyVal.Struct.Fields)
	}

	r := &Runner{}
	if err := r.interpretDecision(StageBeforeForward, memory.OkVal(memory.ProxyObjVal("HookDecision", map[string]memory.Value{
		"allowed": memory.BoolVal(true),
	}))); err != nil {
		t.Fatalf("expected Ok(allow) to pass, got %v", err)
	}
	if err := r.interpretDecision(StageBeforeForward, memory.ProxyObjVal("HookDecision", map[string]memory.Value{
		"allowed": memory.BoolVal(false),
		"code":    memory.IntVal(429),
		"message": memory.StringVal("quota exceeded"),
	})); err == nil {
		t.Fatalf("expected deny HookDecision to reject")
	}
	if err := r.interpretDecision(StageBeforeForward, memory.StringVal("not-a-decision")); err == nil {
		t.Fatalf("expected invalid hook return type to fail closed")
	}

	optRunner := &Runner{opts: Options{NonSecurityStages: map[string]bool{StageAfterResponse: true}}}
	if err := optRunner.interpretDecision(StageAfterResponse, memory.ErrVal(memory.ErrorVal("LOG", "telemetry blip"))); err != nil {
		t.Fatalf("expected explicit non-security stage to allow fail-open telemetry, got %v", err)
	}
}

func TestFailOpenBlockedOnSecurityCriticalStages(t *testing.T) {
	critical := []string{StageAfterAuthentication, StageAfterSchemaValidation, StageBeforeForward}
	bundle := &artifacts.VerifiedBundle{RawBytes: []byte("non-empty")}
	for _, stage := range critical {
		_, err := NewRunner(bundle, blueprint.ProxySpec{}, Options{
			NonSecurityStages: map[string]bool{stage: true},
		})
		if err == nil {
			t.Fatalf("expected NewRunner to reject fail-open config on security-critical stage %q", stage)
		}
		forced := &Runner{opts: Options{NonSecurityStages: map[string]bool{stage: true}}}
		if err := forced.interpretDecision(stage, memory.ErrVal(memory.ErrorVal("AUTH", "denied"))); err == nil {
			t.Fatalf("expected handleFailure to stay fail-closed on security-critical stage %q", stage)
		}
	}
}

func TestVerifyCompiledHookBindingsRejectsMissingFunc(t *testing.T) {
	prog := &engine.LoadedProgram{}
	if err := verifyCompiledHookBindings(prog, []blueprint.HookBinding{{Stage: StageBeforeForward, FuncID: 0}}); err == nil {
		t.Fatal("expected verifyCompiledHookBindings to reject missing module/function")
	}
}
