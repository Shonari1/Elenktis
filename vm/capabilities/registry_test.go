package capabilities

import (
	"context"
	"testing"

	"elenktis/compiler/bytecode"
	"elenktis/vm/memory"
)

func TestDefaultDenyAndPanicIsolation(t *testing.T) {
	reg := NewRegistry()
	_ = reg.Register("core.logging.info", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		return memory.UnitVal(), nil
	})
	_ = reg.Register("net.http.get", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		return memory.UnitVal(), nil
	})
	_ = reg.Register("core.math.boom", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		panic("boom")
	})

	pol := HookSandboxPolicy()
	if _, err := reg.Invoke(context.Background(), pol, "core.logging.info", nil); err != nil {
		t.Fatalf("expected core.logging.info allowed, got %v", err)
	}
	for _, denied := range []string{
		"net.http.get",
		"network.http.get",
		"fs.read",
		"core.math.boom",
		"core.concurrency.channel",
		"core.testing.assert",
		"core.future_priv",
		"proxy.future_priv",
	} {
		if pol.Permitted(denied) {
			t.Fatalf("expected HookSandboxPolicy to deny %q", denied)
		}
	}
	if _, err := reg.Invoke(context.Background(), pol, "net.http.get", nil); err == nil {
		t.Fatalf("expected default-deny on net.http.get")
	}

	mod := &bytecode.Module{
		Capabilities: []bytecode.CapImport{{ID: 0, Module: "net.http", Member: "get", Full: "net.http.get"}},
	}
	if err := reg.VerifyModuleCapabilities(mod, pol); err == nil {
		t.Fatalf("expected VerifyModuleCapabilities to reject disallowed import")
	}

	// Unlisted core.* capability must be denied until explicitly allowlisted.
	if _, err := reg.Invoke(context.Background(), pol, "core.math.boom", nil); err == nil {
		t.Fatalf("expected HookSandboxPolicy to deny unlisted core.math.boom")
	}
	pol.Allow("core.math.boom")
	if _, err := reg.Invoke(context.Background(), pol, "core.math.boom", nil); err == nil {
		t.Fatalf("expected recovered panic error from core.math.boom")
	}
}
