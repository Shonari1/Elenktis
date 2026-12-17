package engine

import (
	"context"
	"net/http"

	"elenktis/runtime/errors"
	"elenktis/stdlib/network"
	"elenktis/vm/memory"
)

func (vm *VM) evalOpaqueMethod(ctx context.Context, recv memory.Value, method string, args []memory.Value) (memory.Value, bool, error) {
	if recv.Opaque == nil {
		return memory.Value{}, false, nil
	}
	switch v := recv.Opaque.Val.(type) {
	case *network.URL:
		return evalURLMethod(v, method), true, nil
	case *network.TLSConfig:
		return evalTLSMethod(v, method, args)
	case *network.TCPListener:
		return vm.evalTCPListenerMethod(ctx, v, method)
	case *network.TCPConn:
		return vm.evalTCPConnMethod(ctx, v, method, args)
	case *network.HTTPClient:
		return vm.evalHTTPClientMethod(ctx, v, method, args)
	case *network.HTTPResponse:
		return evalHTTPResponseMethod(v, method, args)
	case *network.WSConn:
		return vm.evalWSConnMethod(ctx, v, method, args)
	}
	return memory.Value{}, false, nil
}

func evalURLMethod(u *network.URL, method string) memory.Value {
	switch method {
	case "scheme":
		return memory.StringVal(u.Scheme)
	case "host":
		return memory.StringVal(u.Host)
	case "port":
		return memory.IntVal(int64(u.Port))
	case "path":
		return memory.StringVal(u.Path)
	case "query":
		return memory.StringVal(u.Query)
	case "to_string":
		return memory.StringVal(u.String())
	}
	return memory.UnitVal()
}

func evalTLSMethod(c *network.TLSConfig, method string, args []memory.Value) (memory.Value, bool, error) {
	switch method {
	case "add_root_ca":
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, true, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "tls.Config.add_root_ca expects Bytes")
		}
		if err := c.AddRootCAPEM(args[0].Bytes); err != nil {
			return memory.ErrVal(memory.ErrorVal("TLS_CA", err.Error())), true, nil
		}
		return memory.OkVal(memory.UnitVal()), true, nil
	case "set_server_name":
		if len(args) == 1 && args[0].Kind == memory.ValString {
			c.SetServerName(args[0].Str)
			return memory.UnitVal(), true, nil
		}
	case "set_min_tls13":
		c.SetMinTLS13()
		return memory.UnitVal(), true, nil
	}
	return memory.Value{}, false, nil
}

func (vm *VM) evalTCPListenerMethod(ctx context.Context, ln *network.TCPListener, method string) (memory.Value, bool, error) {
	switch method {
	case "addr":
		return memory.StringVal(ln.Addr()), true, nil
	case "close":
		return memory.UnitVal(), true, ln.Close()
	case "accept":
		tid, err := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
			conn, aErr := ln.Accept(cctx)
			if aErr != nil {
				return memory.ErrVal(memory.ErrorVal("TCP_ACCEPT", aErr.Error())), nil
			}
			_, _ = vm.sched.RegisterResource("tcp_conn", conn.Close)
			return memory.OkVal(memory.OpaqueVal("network.tcp", "Conn", conn)), nil
		})
		if err != nil {
			return memory.Value{}, true, err
		}
		return memory.TaskVal(tid), true, nil
	}
	return memory.Value{}, false, nil
}

func (vm *VM) evalTCPConnMethod(ctx context.Context, c *network.TCPConn, method string, args []memory.Value) (memory.Value, bool, error) {
	switch method {
	case "remote_addr":
		return memory.StringVal(c.RemoteAddr()), true, nil
	case "close":
		return memory.UnitVal(), true, c.Close()
	case "read":
		maxN := 4096
		if len(args) == 1 && args[0].Kind == memory.ValInt {
			maxN = int(args[0].Int)
		}
		tid, err := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
			data, rErr := c.Read(cctx, maxN)
			if rErr != nil {
				return memory.ErrVal(memory.ErrorVal("TCP_READ", rErr.Error())), nil
			}
			return memory.OkVal(memory.BytesVal(data)), nil
		})
		if err != nil {
			return memory.Value{}, true, err
		}
		return memory.TaskVal(tid), true, nil
	case "write":
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, true, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "tcp.Conn.write expects Bytes")
		}
		payload := args[0].Bytes
		tid, err := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
			n, wErr := c.Write(cctx, payload)
			if wErr != nil {
				return memory.ErrVal(memory.ErrorVal("TCP_WRITE", wErr.Error())), nil
			}
			return memory.OkVal(memory.IntVal(int64(n))), nil
		})
		if err != nil {
			return memory.Value{}, true, err
		}
		return memory.TaskVal(tid), true, nil
	}
	return memory.Value{}, false, nil
}

func (vm *VM) evalHTTPClientMethod(ctx context.Context, cli *network.HTTPClient, method string, args []memory.Value) (memory.Value, bool, error) {
	switch method {
	case "get":
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, true, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "http.Client.get expects String URL")
		}
		u := args[0].Str
		tid, err := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
			resp, gErr := cli.Get(cctx, u)
			if gErr != nil {
				return memory.ErrVal(memory.ErrorVal("HTTP_GET", gErr.Error())), nil
			}
			return memory.OkVal(memory.OpaqueVal("network.http", "Response", resp)), nil
		})
		if err != nil {
			return memory.Value{}, true, err
		}
		return memory.TaskVal(tid), true, nil
	case "post":
		if len(args) != 2 || args[0].Kind != memory.ValString || args[1].Kind != memory.ValBytes {
			return memory.Value{}, true, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "http.Client.post expects (String, Bytes)")
		}
		u, body := args[0].Str, args[1].Bytes
		tid, err := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
			resp, pErr := cli.Post(cctx, u, body)
			if pErr != nil {
				return memory.ErrVal(memory.ErrorVal("HTTP_POST", pErr.Error())), nil
			}
			return memory.OkVal(memory.OpaqueVal("network.http", "Response", resp)), nil
		})
		if err != nil {
			return memory.Value{}, true, err
		}
		return memory.TaskVal(tid), true, nil
	case "close":
		cli.CloseIdleConnections()
		return memory.UnitVal(), true, nil
	}
	return memory.Value{}, false, nil
}

func evalHTTPResponseMethod(resp *network.HTTPResponse, method string, args []memory.Value) (memory.Value, bool, error) {
	switch method {
	case "status":
		return memory.IntVal(int64(resp.Status)), true, nil
	case "text":
		return memory.StringVal(resp.Text()), true, nil
	case "body":
		return memory.BytesVal(resp.Body), true, nil
	case "header":
		if len(args) == 1 && args[0].Kind == memory.ValString {
			return memory.StringVal(resp.Header(args[0].Str)), true, nil
		}
	case "headers":
		entries := make([]memory.MapEntry, 0, len(resp.Headers))
		for k, v := range resp.Headers {
			entries = append(entries, memory.MapEntry{Key: memory.StringVal(k), Value: memory.StringVal(v)})
		}
		return memory.MapVal(entries), true, nil
	case "close":
		return memory.UnitVal(), true, resp.Close()
	}
	return memory.Value{}, false, nil
}

func (vm *VM) evalWSConnMethod(ctx context.Context, ws *network.WSConn, method string, args []memory.Value) (memory.Value, bool, error) {
	switch method {
	case "send_text":
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, true, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "ws.Conn.send_text expects String")
		}
		txt := args[0].Str
		tid, err := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
			if sErr := ws.SendText(cctx, txt); sErr != nil {
				return memory.ErrVal(memory.ErrorVal("WS_SEND", sErr.Error())), nil
			}
			return memory.OkVal(memory.UnitVal()), nil
		})
		if err != nil {
			return memory.Value{}, true, err
		}
		return memory.TaskVal(tid), true, nil
	case "send_binary":
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, true, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "ws.Conn.send_binary expects Bytes")
		}
		payload := args[0].Bytes
		tid, err := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
			if sErr := ws.SendBinary(cctx, payload); sErr != nil {
				return memory.ErrVal(memory.ErrorVal("WS_SEND", sErr.Error())), nil
			}
			return memory.OkVal(memory.UnitVal()), nil
		})
		if err != nil {
			return memory.Value{}, true, err
		}
		return memory.TaskVal(tid), true, nil
	case "recv":
		tid, err := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
			msg, rErr := ws.Recv(cctx)
			if rErr != nil {
				return memory.ErrVal(memory.ErrorVal("WS_RECV", rErr.Error())), nil
			}
			if msg.Opcode == network.WSClose {
				return memory.ErrVal(memory.ErrorVal("WS_CLOSED", "websocket closed")), nil
			}
			return memory.OkVal(memory.BytesVal(msg.Data)), nil
		})
		if err != nil {
			return memory.Value{}, true, err
		}
		return memory.TaskVal(tid), true, nil
	case "close":
		return memory.UnitVal(), true, ws.Close()
	}
	return memory.Value{}, false, nil
}
