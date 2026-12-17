package host

import (
	"context"
	"net"

	"elenktis/stdlib/network"
	"elenktis/vm/capabilities"
	"elenktis/vm/memory"
	"elenktis/vm/scheduler"
)

func registerNetworkCapabilities(reg *capabilities.Registry, netCfg network.Config) {
	_ = reg.Register("network.url.parse", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("network.url.parse expects String")
		}
		u, err := network.ParseURL(args[0].Str)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("URL_PARSE", err.Error())), nil
		}
		return memory.OkVal(memory.OpaqueVal("network.url", "URL", u)), nil
	})

	_ = reg.RegisterAsync("network.dns.lookup", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("network.dns.lookup expects String host")
		}
		ips, err := network.Lookup(ctx, args[0].Str, netCfg)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("DNS_LOOKUP", err.Error())), nil
		}
		items := make([]memory.Value, len(ips))
		for i, ip := range ips {
			items[i] = memory.StringVal(ip.String())
		}
		return memory.OkVal(memory.ListVal(items)), nil
	})

	_ = reg.Register("network.dns.is_private", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("network.dns.is_private expects String IP")
		}
		ip := net.ParseIP(args[0].Str)
		return memory.BoolVal(network.IsRestrictedIP(ip)), nil
	})

	_ = reg.Register("network.tls.config", func(_ context.Context, _ []memory.Value) (memory.Value, error) {
		return memory.OpaqueVal("network.tls", "Config", network.NewTLSConfig()), nil
	})

	_ = reg.Register("network.tcp.listen", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("network.tcp.listen expects String addr")
		}
		if !netCfg.AllowPrivateIPs {
			return memory.ErrVal(memory.ErrorVal("SSRF_FORBIDDEN", "listening requires private/local network policy allowance")), nil
		}
		ln, err := network.ListenTCP(args[0].Str)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("TCP_LISTEN", err.Error())), nil
		}
		if s, ok := scheduler.FromContext(ctx); ok {
			_, _ = s.RegisterResource("tcp_listener", ln.Close)
		}
		return memory.OkVal(memory.OpaqueVal("network.tcp", "Listener", ln)), nil
	})

	_ = reg.RegisterAsync("network.tcp.connect", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("network.tcp.connect expects String addr")
		}
		conn, err := network.ConnectTCP(ctx, args[0].Str, netCfg)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("TCP_CONNECT", err.Error())), nil
		}
		if s, ok := scheduler.FromContext(ctx); ok {
			_, _ = s.RegisterResource("tcp_conn", conn.Close)
		}
		return memory.OkVal(memory.OpaqueVal("network.tcp", "Conn", conn)), nil
	})

	_ = reg.Register("network.http.client", func(ctx context.Context, _ []memory.Value) (memory.Value, error) {
		cli := network.NewHTTPClient(netCfg, nil)
		if s, ok := scheduler.FromContext(ctx); ok {
			_, _ = s.RegisterResource("http_client", func() error { cli.CloseIdleConnections(); return nil })
		}
		return memory.OpaqueVal("network.http", "Client", cli), nil
	})

	_ = reg.Register("network.http.client_with_tls", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValOpaque || args[0].Opaque == nil {
			return memory.Value{}, trapErr("network.http.client_with_tls expects tls.Config")
		}
		tcfg, ok := args[0].Opaque.Val.(*network.TLSConfig)
		if !ok {
			return memory.Value{}, trapErr("invalid tls.Config handle")
		}
		cli := network.NewHTTPClient(netCfg, tcfg)
		if s, ok := scheduler.FromContext(ctx); ok {
			_, _ = s.RegisterResource("http_client", func() error { cli.CloseIdleConnections(); return nil })
		}
		return memory.OpaqueVal("network.http", "Client", cli), nil
	})

	_ = reg.RegisterAsync("network.http.get", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("network.http.get expects String URL")
		}
		cli := network.NewHTTPClient(netCfg, nil)
		defer cli.CloseIdleConnections()
		resp, err := cli.Get(ctx, args[0].Str)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("HTTP_GET", err.Error())), nil
		}
		return memory.OkVal(memory.OpaqueVal("network.http", "Response", resp)), nil
	})

	_ = reg.RegisterAsync("network.http.post", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValString || args[1].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("network.http.post expects (String URL, Bytes)")
		}
		cli := network.NewHTTPClient(netCfg, nil)
		defer cli.CloseIdleConnections()
		resp, err := cli.Post(ctx, args[0].Str, args[1].Bytes)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("HTTP_POST", err.Error())), nil
		}
		return memory.OkVal(memory.OpaqueVal("network.http", "Response", resp)), nil
	})

	_ = reg.RegisterAsync("network.websocket.connect", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("network.websocket.connect expects String URL")
		}
		ws, err := network.DialWS(ctx, args[0].Str, netCfg, nil)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("WS_CONNECT", err.Error())), nil
		}
		if s, ok := scheduler.FromContext(ctx); ok {
			_, _ = s.RegisterResource("ws_conn", ws.Close)
		}
		return memory.OkVal(memory.OpaqueVal("network.websocket", "Conn", ws)), nil
	})

	_ = reg.RegisterAsync("network.websocket.connect_tls", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValString || args[1].Kind != memory.ValOpaque || args[1].Opaque == nil {
			return memory.Value{}, trapErr("network.websocket.connect_tls expects (String URL, tls.Config)")
		}
		tcfg, ok := args[1].Opaque.Val.(*network.TLSConfig)
		if !ok {
			return memory.Value{}, trapErr("invalid tls.Config handle")
		}
		ws, err := network.DialWS(ctx, args[0].Str, netCfg, tcfg)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("WS_CONNECT", err.Error())), nil
		}
		if s, ok := scheduler.FromContext(ctx); ok {
			_, _ = s.RegisterResource("ws_conn", ws.Close)
		}
		return memory.OkVal(memory.OpaqueVal("network.websocket", "Conn", ws)), nil
	})
}
