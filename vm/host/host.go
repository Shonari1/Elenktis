// Package host provides safe deterministic host capability implementations
// bound into the VM capability registry for Elenktis core and proxy primitives.
package host

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"elenktis/runtime/errors"
	"elenktis/stdlib/core"
	"elenktis/stdlib/network"
	"elenktis/vm/capabilities"
	"elenktis/vm/memory"
)

// LogRecord captures one structured log event emitted by core.logging host calls.
type LogRecord struct {
	Level   string
	Message string
}

// LogSink stores structured logs emitted during VM execution cleanly in memory
// and optionally echoes to Writer.
type LogSink struct {
	mu      sync.Mutex
	Writer  io.Writer
	Records []LogRecord
}

func (s *LogSink) write(level, msg string) {
	if s == nil {
		return
	}
	redacted := core.RedactString(msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Records = append(s.Records, LogRecord{Level: level, Message: redacted})
	if s.Writer != nil {
		_, _ = fmt.Fprintf(s.Writer, "[%s] %s\n", level, redacted)
	}
}

// Snapshot returns a copy of all logged records cleanly.
func (s *LogSink) Snapshot() []LogRecord {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]LogRecord, len(s.Records))
	copy(out, s.Records)
	return out
}

// RegisterStandard populates reg with standard safe core, concurrency, network, and proxy host capabilities.
func RegisterStandard(reg *capabilities.Registry, sink *LogSink) {
	RegisterStandardWithNetwork(reg, sink, network.DefaultConfig())
}

// RegisterStandardWithNetwork populates reg using an explicit network policy configuration.
func RegisterStandardWithNetwork(reg *capabilities.Registry, sink *LogSink, netCfg network.Config) {
	if reg == nil {
		return
	}
	for _, lvl := range []string{"debug", "info", "warn", "error"} {
		level := lvl
		_ = reg.Register("core.logging."+level, func(ctx context.Context, args []memory.Value) (memory.Value, error) {
			parts := make([]string, len(args))
			for i, a := range args {
				parts[i] = memory.Format(a)
			}
			sink.write(strings.ToUpper(level), strings.Join(parts, " "))
			return memory.UnitVal(), nil
		})
	}

	_ = reg.Register("core.result.ok", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "core.result.ok expects 1 arg")
		}
		return memory.OkVal(args[0]), nil
	})
	_ = reg.Register("core.result.err", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "core.result.err expects 1 arg")
		}
		return memory.ErrVal(args[0]), nil
	})
	_ = reg.Register("core.result.error", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		switch len(args) {
		case 1:
			return memory.ErrorVal("ERROR", memory.Format(args[0])), nil
		case 2:
			return memory.ErrorVal(memory.Format(args[0]), memory.Format(args[1])), nil
		default:
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "core.result.error expects 1 or 2 args")
		}
	})

	_ = reg.Register("proxy.allow", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		return memory.ProxyObjVal("HookDecision", map[string]memory.Value{
			"allowed": memory.BoolVal(true),
		}), nil
	})
	_ = reg.Register("proxy.deny", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		code := "ELEN_PROXY_HOOK_REJECTED"
		msg := "request rejected by hook"
		if len(args) >= 1 {
			code = memory.Format(args[0])
		}
		if len(args) >= 2 {
			msg = memory.Format(args[1])
		}
		return memory.ProxyObjVal("HookDecision", map[string]memory.Value{
			"allowed": memory.BoolVal(false),
			"code":    memory.StringVal(code),
			"message": memory.StringVal(msg),
		}), nil
	})

	registerStdlibCapabilities(reg, netCfg)
}
