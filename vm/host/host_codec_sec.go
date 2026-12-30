package host

import (
	"context"
	"encoding/json"
	"fmt"

	"elenktis/stdlib/collections"
	"elenktis/stdlib/core"
	elcrypto "elenktis/stdlib/crypto"
	elenc "elenktis/stdlib/encoding"
	"elenktis/vm/capabilities"
	"elenktis/vm/memory"
)

func registerEncodingAndCollections(reg *capabilities.Registry) {
	_ = reg.Register("core.encoding.hex_encode", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("core.encoding.hex_encode expects Bytes")
		}
		return memory.StringVal(elenc.HexEncode(args[0].Bytes)), nil
	})
	_ = reg.Register("core.encoding.hex_decode", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.encoding.hex_decode expects String")
		}
		b, err := elenc.HexDecode(args[0].Str)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("HEX_DECODE", err.Error())), nil
		}
		return memory.OkVal(memory.BytesVal(b)), nil
	})
	_ = reg.Register("core.encoding.base64_encode", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("core.encoding.base64_encode expects Bytes")
		}
		return memory.StringVal(elenc.Base64Encode(args[0].Bytes)), nil
	})
	_ = reg.Register("core.encoding.base64_decode", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValString {
			return memory.Value{}, trapErr("core.encoding.base64_decode expects String")
		}
		b, err := elenc.Base64Decode(args[0].Str)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("BASE64_DECODE", err.Error())), nil
		}
		return memory.OkVal(memory.BytesVal(b)), nil
	})
	_ = reg.Register("core.encoding.json_encode", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 {
			return memory.Value{}, trapErr("core.encoding.json_encode expects 1 arg")
		}
		goVal, err := vmValueToGo(args[0], 0)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("JSON_ENCODE", err.Error())), nil
		}
		encoded, err := elenc.EncodeJSONStrict(goVal)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("JSON_ENCODE", err.Error())), nil
		}
		return memory.OkVal(memory.BytesVal([]byte(encoded))), nil
	})
	_ = reg.Register("core.encoding.json_decode", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("core.encoding.json_decode expects Bytes")
		}
		parsed, err := elenc.DecodeJSONStrict(args[0].Bytes, elenc.DefaultStrictJSONLimits())
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("JSON_DECODE", err.Error())), nil
		}
		val, ok := goToVMValueDepth(parsed, 0)
		if !ok {
			return memory.ErrVal(memory.ErrorVal("JSON_DECODE", "JSON nesting depth exceeded")), nil
		}
		return memory.OkVal(val), nil
	})

	newSet := func(_ context.Context, _ []memory.Value) (memory.Value, error) {
		return memory.SetVal(nil), nil
	}
	setFrom := func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Items == nil {
			return memory.Value{}, trapErr("set_from expects Array")
		}
		var out []memory.Value
		for _, el := range *args[0].Items {
			out, _ = collections.SetInsert(out, el, memory.Equal)
		}
		return memory.SetVal(out), nil
	}
	newMap := func(_ context.Context, _ []memory.Value) (memory.Value, error) {
		return memory.MapVal(nil), nil
	}
	_ = reg.Register("core.collections.set_new", newSet)
	_ = reg.Register("core.collections.ordered_set_new", newSet)
	_ = reg.Register("core.collections.set_from", setFrom)
	_ = reg.Register("core.collections.ordered_set_from", setFrom)
	_ = reg.Register("core.collections.map_new", newMap)
	_ = reg.Register("core.collections.ordered_map_new", newMap)
}

func registerTestingAndSecurity(reg *capabilities.Registry) {
	_ = reg.Register("core.testing.assert", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) < 1 || args[0].Kind != memory.ValBool {
			return memory.Value{}, trapErr("core.testing.assert expects Bool")
		}
		msg := ""
		if len(args) >= 2 {
			msg = memory.Format(args[1])
		}
		if err := core.Assert(args[0].Bool, msg); err != nil {
			return memory.Value{}, trapErr(err.Error())
		}
		return memory.UnitVal(), nil
	})
	_ = reg.Register("core.testing.assert_eq", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 {
			return memory.Value{}, trapErr("core.testing.assert_eq expects 2 args")
		}
		if err := core.AssertEq(args[0], args[1], memory.Equal, memory.Format); err != nil {
			return memory.Value{}, trapErr(err.Error())
		}
		return memory.UnitVal(), nil
	})
	_ = reg.Register("core.testing.fail", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		msg := "explicit test failure"
		if len(args) >= 1 {
			msg = memory.Format(args[0])
		}
		return memory.Value{}, trapErr((&core.TestFailureError{Message: msg}).Error())
	})

	_ = reg.Register("security.hash.sha512", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("security.hash.sha512 expects Bytes")
		}
		return memory.BytesVal(elcrypto.SHA512(args[0].Bytes)), nil
	})
	_ = reg.Register("security.hash.sha3_256", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("security.hash.sha3_256 expects Bytes")
		}
		return memory.BytesVal(elcrypto.SHA3_256(args[0].Bytes)), nil
	})
	_ = reg.Register("security.hash.sha3_512", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("security.hash.sha3_512 expects Bytes")
		}
		return memory.BytesVal(elcrypto.SHA3_512(args[0].Bytes)), nil
	})
	_ = reg.Register("security.hash.hmac_sha512", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValBytes || args[1].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("security.hash.hmac_sha512 expects (Bytes, Bytes)")
		}
		return memory.BytesVal(elcrypto.HMACSHA512(args[0].Bytes, args[1].Bytes)), nil
	})
	_ = reg.Register("security.signature.verify", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 3 || args[0].Kind != memory.ValBytes || args[1].Kind != memory.ValBytes || args[2].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("security.signature.verify expects (Bytes pub, Bytes msg, Bytes sig)")
		}
		pub, msg, sig := args[0].Bytes, args[1].Bytes, args[2].Bytes
		if alg, rawPub, err := elcrypto.ParseMLDSAPublicKeySPKI(pub); err == nil {
			return memory.BoolVal(elcrypto.MLDSAVerify(alg, rawPub, msg, sig)), nil
		}
		return memory.BoolVal(elcrypto.MLDSA65Verify(pub, msg, sig) || elcrypto.MLDSA87Verify(pub, msg, sig)), nil
	})
	_ = reg.Register("security.signature.mldsa65_verify", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 3 || args[0].Kind != memory.ValBytes || args[1].Kind != memory.ValBytes || args[2].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("security.signature.mldsa65_verify expects (Bytes pub, Bytes msg, Bytes sig)")
		}
		return memory.BoolVal(elcrypto.MLDSA65Verify(args[0].Bytes, args[1].Bytes, args[2].Bytes)), nil
	})
	_ = reg.Register("security.signature.mldsa87_verify", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 3 || args[0].Kind != memory.ValBytes || args[1].Kind != memory.ValBytes || args[2].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("security.signature.mldsa87_verify expects (Bytes pub, Bytes msg, Bytes sig)")
		}
		return memory.BoolVal(elcrypto.MLDSA87Verify(args[0].Bytes, args[1].Bytes, args[2].Bytes)), nil
	})
	_ = reg.Register("security.kem.mlkem768_encapsulate", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("security.kem.mlkem768_encapsulate expects Bytes")
		}
		ss, ct, err := elcrypto.MLKEM768Encapsulate(args[0].Bytes)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("KEM_ERR", err.Error())), nil
		}
		return memory.OkVal(memory.ListVal([]memory.Value{memory.BytesVal(ct), memory.BytesVal(ss)})), nil
	})
	_ = reg.Register("security.random.bytes", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 1 || args[0].Kind != memory.ValInt {
			return memory.Value{}, trapErr("security.random.bytes expects Int")
		}
		if args[0].Int < 0 || args[0].Int > 65536 {
			return memory.ErrVal(memory.ErrorVal("RANDOM_ERR", "requested random byte length out of range (0..65536)")), nil
		}
		b, err := elcrypto.RandomBytes(int(args[0].Int))
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("RANDOM_ERR", err.Error())), nil
		}
		return memory.OkVal(memory.BytesVal(b)), nil
	})
	_ = reg.Register("security.message.constant_time_equal", func(_ context.Context, args []memory.Value) (memory.Value, error) {
		if len(args) != 2 || args[0].Kind != memory.ValBytes || args[1].Kind != memory.ValBytes {
			return memory.Value{}, trapErr("security.message.constant_time_equal expects (Bytes, Bytes)")
		}
		return memory.BoolVal(elcrypto.ConstantTimeEqual(args[0].Bytes, args[1].Bytes)), nil
	})
}

func vmValueToGo(v memory.Value, depth int) (any, error) {
	if depth > 64 {
		return nil, fmt.Errorf("JSON encode nesting depth exceeded")
	}
	switch v.Kind {
	case memory.ValNull:
		return nil, nil
	case memory.ValBool:
		return v.Bool, nil
	case memory.ValInt, memory.ValDuration:
		return v.Int, nil
	case memory.ValUInt:
		return v.UInt, nil
	case memory.ValFloat:
		return v.Float, nil
	case memory.ValString:
		return v.Str, nil
	case memory.ValBytes:
		return elenc.Base64Encode(v.Bytes), nil
	case memory.ValUUID:
		return core.UUID(v.UUID).String(), nil
	case memory.ValArray, memory.ValList, memory.ValSet:
		if v.Items == nil {
			return []any{}, nil
		}
		out := make([]any, len(*v.Items))
		for i, el := range *v.Items {
			gv, err := vmValueToGo(el, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = gv
		}
		return out, nil
	case memory.ValMap:
		out := make(map[string]any)
		if v.MapItems != nil {
			for _, en := range *v.MapItems {
				gv, err := vmValueToGo(en.Value, depth+1)
				if err != nil {
					return nil, err
				}
				out[memory.Format(en.Key)] = gv
			}
		}
		return out, nil
	case memory.ValStruct, memory.ValProxyObj:
		out := make(map[string]any)
		if v.Struct != nil {
			for k, fv := range v.Struct.Fields {
				gv, err := vmValueToGo(fv, depth+1)
				if err != nil {
					return nil, err
				}
				out[k] = gv
			}
		}
		return out, nil
	case memory.ValOption:
		if !v.IsSome || v.Inner == nil {
			return nil, nil
		}
		return vmValueToGo(*v.Inner, depth+1)
	default:
		return nil, fmt.Errorf("value kind %d is not JSON-serializable", v.Kind)
	}
}

func goToVMValue(v any) memory.Value {
	val, _ := goToVMValueDepth(v, 0)
	return val
}

func goToVMValueDepth(v any, depth int) (memory.Value, bool) {
	if depth > 64 {
		return memory.NullVal(), false
	}
	switch x := v.(type) {
	case nil:
		return memory.NullVal(), true
	case bool:
		return memory.BoolVal(x), true
	case int64:
		return memory.IntVal(x), true
	case float64:
		return memory.FloatVal(x), true
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return memory.IntVal(i), true
		}
		f, _ := x.Float64()
		return memory.FloatVal(f), true
	case string:
		return memory.StringVal(x), true
	case []any:
		items := make([]memory.Value, len(x))
		for i, el := range x {
			mv, ok := goToVMValueDepth(el, depth+1)
			if !ok {
				return memory.NullVal(), false
			}
			items[i] = mv
		}
		return memory.ListVal(items), true
	case map[string]any:
		fields := make(map[string]memory.Value, len(x))
		for k, mv := range x {
			cv, ok := goToVMValueDepth(mv, depth+1)
			if !ok {
				return memory.NullVal(), false
			}
			fields[k] = cv
		}
		return memory.ProxyObjVal("ValidatedBody", fields), true
	default:
		return memory.StringVal(fmt.Sprintf("%v", x)), true
	}
}
