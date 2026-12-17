package host

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"elenktis/stdlib/network"
	"elenktis/vm/capabilities"
	"elenktis/vm/limits"
	"elenktis/vm/memory"
	"elenktis/vm/scheduler"
)

func TestConcurrencyAndNetworkHostCapabilities(t *testing.T) {
	reg := capabilities.NewRegistry()
	netCfg := network.DefaultConfig()
	netCfg.AllowPrivateIPs = true
	RegisterStandardWithNetwork(reg, &LogSink{}, netCfg)

	pol := capabilities.StandardPolicy()
	hookPol := capabilities.HookSandboxPolicy()
	sched := scheduler.New(limits.DefaultQuotas())
	defer func() { _ = sched.Close() }()
	ctx := scheduler.WithScheduler(context.Background(), sched)

	// HookSandboxPolicy must strictly deny network.* capabilities.
	if _, err := reg.Invoke(ctx, hookPol, "network.url.parse", []memory.Value{memory.StringVal("https://example.com")}); err == nil {
		t.Fatalf("expected HookSandboxPolicy to deny network.url.parse")
	}

	// core.concurrency primitives via host registry.
	chVal, err := reg.Invoke(ctx, pol, "core.concurrency.channel_buffered", []memory.Value{memory.IntVal(1)})
	if err != nil || chVal.Kind != memory.ValChannel {
		t.Fatalf("channel_buffered failed: %+v err=%v", chVal, err)
	}
	if err := sched.ChanSend(ctx, chVal.HandleID, memory.IntVal(55)); err != nil {
		t.Fatalf("ChanSend: %v", err)
	}
	selRes, err := reg.Invoke(ctx, pol, "core.concurrency.select_timeout", []memory.Value{chVal, memory.DurationVal(int64(50 * time.Millisecond))})
	if err != nil || selRes.Kind != memory.ValOption || !selRes.IsSome || selRes.Inner.Int != 55 {
		t.Fatalf("select_timeout failed: %+v err=%v", selRes, err)
	}

	// network.http.get against loopback test server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("host-http-ok"))
	}))
	defer srv.Close()

	httpRes, err := reg.Invoke(ctx, pol, "network.http.get", []memory.Value{memory.StringVal(srv.URL)})
	if err != nil || httpRes.Kind != memory.ValResult || !httpRes.IsOk {
		t.Fatalf("network.http.get failed: %+v err=%v", httpRes, err)
	}
	respObj, ok := httpRes.Inner.Opaque.Val.(*network.HTTPResponse)
	if !ok || respObj.Status != 200 || respObj.Text() != "host-http-ok" {
		t.Fatalf("unexpected HTTP response object: %+v", httpRes.Inner)
	}
}
