package host

import (
	"context"
	"net/http"

	"elenktis/runtime/errors"
	"elenktis/stdlib/core"
	"elenktis/stdlib/network"
	eltime "elenktis/stdlib/time"
	"elenktis/vm/capabilities"
	"elenktis/vm/memory"
)

func trapErr(msg string) error {
	return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, msg)
}

func registerStdlibCapabilities(reg *capabilities.Registry, netCfg network.Config) {
	registerStringAndBytes(reg)
	registerMathTimeUUID(reg)
	registerEncodingAndCollections(reg)
	registerTestingAndSecurity(reg)
	registerConcurrencyCapabilities(reg)
	registerNetworkCapabilities(reg, netCfg)
}

func registerStringAndBytes(reg *capabilities.Registry) {
	strLen := func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.len expects String")
		}
		return memory.IntVal(int64(len(args[0].Str))), nil
	}
	_ = reg.Register("core.string.len", strLen)
	_ = reg.Register("core.string.length", strLen)
	_ = reg.Register("core.string.rune_count", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.rune_count expects String")
		}
		return memory.IntVal(int64(core.RuneCount(args[0].Str))), nil
	})
	_ = reg.Register("core.string.validate_utf8", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("core.string.validate_utf8 expects Bytes")
		}
		s, err := core.ValidateUTF8(args[0].Bytes)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("UTF8", err.Error())), nil
		}
		return memory.OkVal(memory.StringVal(s)), nil
	})
	_ = reg.Register("core.string.format", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) < 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.format expects String template")
		}
		fmtArgs := make([]string, len(args)-1)
		for i, a := range args[1:] {
			fmtArgs[i] = memory.Format(a)
		}
		return memory.StringVal(core.Format(args[0].Str, fmtArgs...)), nil
	})
	_ = reg.Register("core.string.trim", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.trim expects String")
		}
		return memory.StringVal(core.Trim(args[0].Str)), nil
	})
	_ = reg.Register("core.string.contains", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValString || args[1].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.contains expects two Strings")
		}
		return memory.BoolVal(core.Contains(args[0].Str, args[1].Str)), nil
	})
	_ = reg.Register("core.string.starts_with", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValString || args[1].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.starts_with expects two Strings")
		}
		return memory.BoolVal(core.StartsWith(args[0].Str, args[1].Str)), nil
	})
	_ = reg.Register("core.string.ends_with", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValString || args[1].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.ends_with expects two Strings")
		}
		return memory.BoolVal(core.EndsWith(args[0].Str, args[1].Str)), nil
	})
	_ = reg.Register("core.string.to_upper", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.to_upper expects String")
		}
		return memory.StringVal(core.ToUpper(args[0].Str)), nil
	})
	_ = reg.Register("core.string.to_lower", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.to_lower expects String")
		}
		return memory.StringVal(core.ToLower(args[0].Str)), nil
	})
	_ = reg.Register("core.string.split", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValString || args[1].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.split expects two Strings")
		}
		parts := core.Split(args[0].Str, args[1].Str)
		items := make([]memory.Value, len(parts))
		for i, p := range parts {
			items[i] = memory.StringVal(p)
		}
		return memory.ListVal(items), nil
	})
	_ = reg.Register("core.string.substring", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 3 || args[0].Kind != memory.ValString || args[1].Kind != memory.ValInt || args[2].Kind != memory.ValInt {
			return memory.Value{}, trapErr("core.string.substring expects (String, Int, Int)")
		}
		sub, err := core.Substring(args[0].Str, int(args[1].Int), int(args[2].Int))
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("SUBSTRING_BOUNDS", err.Error())), nil
		}
		return memory.OkVal(memory.StringVal(sub)), nil
	})
	_ = reg.Register("core.string.chars", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.string.chars expects String")
		}
		ch := core.Chars(args[0].Str)
		items := make([]memory.Value, len(ch))
		for i, c := range ch {
			items[i] = memory.StringVal(c)
		}
		return memory.ListVal(items), nil
	})

	bytesLen := func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("core.bytes.len expects Bytes")
		}
		return memory.IntVal(int64(len(args[0].Bytes))), nil
	}
	_ = reg.Register("core.bytes.len", bytesLen)
	_ = reg.Register("core.bytes.length", bytesLen)
	_ = reg.Register("core.bytes.to_string", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("core.bytes.to_string expects Bytes")
		}
		s, err := core.BytesToString(args[0].Bytes)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("UTF8", err.Error())), nil
		}
		return memory.OkVal(memory.StringVal(s)), nil
	})
	_ = reg.Register("core.bytes.slice", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 3 || args[0].Kind != memory.ValBytes || args[1].Kind != memory.ValInt || args[2].Kind != memory.ValInt {
			return memory.Value{}, trapErr("core.bytes.slice expects (Bytes, Int, Int)")
		}
		sl, err := core.BytesSlice(args[0].Bytes, int(args[1].Int), int(args[2].Int))
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("BYTES_BOUNDS", err.Error())), nil
		}
		return memory.OkVal(memory.BytesVal(sl)), nil
	})
	_ = reg.Register("core.bytes.concat", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValBytes || args[1].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("core.bytes.concat expects two Bytes")
		}
		return memory.BytesVal(core.BytesConcat(args[0].Bytes, args[1].Bytes)), nil
	})
}

func registerMathTimeUUID(reg *capabilities.Registry) {
	_ = reg.Register("core.math.abs", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValInt {
			return memory.Value{}, trapErr("core.math.abs expects Int")
		}
		v, ok := core.Abs(args[0].Int)
		if !ok {
			return memory.Value{}, trapErr("core.math.abs integer overflow on MinInt64")
		}
		return memory.IntVal(v), nil
	})
	_ = reg.Register("core.math.min", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValInt || args[1].Kind != memory.ValInt {
			return memory.Value{}, trapErr("core.math.min expects two Int args")
		}
		return memory.IntVal(core.Min(args[0].Int, args[1].Int)), nil
	})
	_ = reg.Register("core.math.max", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValInt || args[1].Kind != memory.ValInt {
			return memory.Value{}, trapErr("core.math.max expects two Int args")
		}
		return memory.IntVal(core.Max(args[0].Int, args[1].Int)), nil
	})
	_ = reg.Register("core.math.clamp", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 3 || args[0].Kind != memory.ValInt || args[1].Kind != memory.ValInt || args[2].Kind != memory.ValInt {
			return memory.Value{}, trapErr("core.math.clamp expects three Int args")
		}
		return memory.IntVal(core.Clamp(args[0].Int, args[1].Int, args[2].Int)), nil
	})

	_ = reg.Register("core.time.now", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		return memory.DurationVal(int64(eltime.Now())), nil
	})
	_ = reg.Register("core.time.from_millis", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValInt {
			return memory.Value{}, trapErr("core.time.from_millis expects Int")
		}
		return memory.DurationVal(int64(eltime.FromMillis(args[0].Int))), nil
	})
	_ = reg.Register("core.time.from_seconds", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValInt {
			return memory.Value{}, trapErr("core.time.from_seconds expects Int")
		}
		return memory.DurationVal(int64(eltime.FromSeconds(args[0].Int))), nil
	})
	_ = reg.Register("core.time.duration_millis", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValInt {
			return memory.Value{}, trapErr("core.time.duration_millis expects Int")
		}
		return memory.DurationVal(int64(eltime.DurationFromMillis(args[0].Int))), nil
	})
	_ = reg.Register("core.time.parse_rfc3339", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.time.parse_rfc3339 expects String")
		}
		ts, err := eltime.ParseRFC3339(args[0].Str)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("TIME_PARSE", err.Error())), nil
		}
		return memory.OkVal(memory.DurationVal(int64(ts))), nil
	})

	_ = reg.Register("core.uuid.new_v4", func(_ context.Context, _ []memory.Value) (memory.Value, error) {
		u, err := core.NewUUIDv4()
		if err != nil {
			return memory.Value{}, trapErr(err.Error())
		}
		return memory.UUIDVal(u), nil
	})
	_ = reg.Register("core.uuid.parse", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.uuid.parse expects String")
		}
		u, err := core.ParseUUID(args[0].Str)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("UUID_PARSE", err.Error())), nil
		}
		return memory.OkVal(memory.UUIDVal(u)), nil
	})
}
