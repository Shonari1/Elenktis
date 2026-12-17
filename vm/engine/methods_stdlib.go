package engine

import (
	"fmt"
	"net/http"

	"elenktis/runtime/errors"
	"elenktis/stdlib/collections"
	"elenktis/stdlib/core"
	eltime "elenktis/stdlib/time"
	"elenktis/vm/memory"
)

func evalStdlibMethod(recv memory.Value, method string, args []memory.Value) (memory.Value, bool, error) {
	switch method {
	case "len", "length":
		return memory.IntVal(valueLen(recv)), true, nil
	case "is_empty":
		return memory.BoolVal(valueLen(recv) == 0), true, nil
	case "rune_count":
		if recv.Kind == memory.ValString {
			return memory.IntVal(int64(core.RuneCount(recv.Str))), true, nil
		}
	case "chars":
		if recv.Kind == memory.ValString {
			ch := core.Chars(recv.Str)
			items := make([]memory.Value, len(ch))
			for i, c := range ch {
				items[i] = memory.StringVal(c)
			}
			return memory.ListVal(items), true, nil
		}
	case "bytes":
		if recv.Kind == memory.ValString {
			return memory.BytesVal([]byte(recv.Str)), true, nil
		}
	case "substring":
		if recv.Kind == memory.ValString && len(args) == 2 {
			sub, err := core.Substring(recv.Str, int(args[0].Int), int(args[1].Int))
			if err != nil {
				return memory.Value{}, true, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, err.Error())
			}
			return memory.StringVal(sub), true, nil
		}
	case "trim":
		if recv.Kind == memory.ValString {
			return memory.StringVal(core.Trim(recv.Str)), true, nil
		}
	case "starts_with":
		if recv.Kind == memory.ValString && len(args) == 1 {
			return memory.BoolVal(core.StartsWith(recv.Str, args[0].Str)), true, nil
		}
	case "ends_with":
		if recv.Kind == memory.ValString && len(args) == 1 {
			return memory.BoolVal(core.EndsWith(recv.Str, args[0].Str)), true, nil
		}
	case "to_upper":
		if recv.Kind == memory.ValString {
			return memory.StringVal(core.ToUpper(recv.Str)), true, nil
		}
	case "to_lower":
		if recv.Kind == memory.ValString {
			return memory.StringVal(core.ToLower(recv.Str)), true, nil
		}
	case "split":
		if recv.Kind == memory.ValString && len(args) == 1 {
			parts := core.Split(recv.Str, args[0].Str)
			items := make([]memory.Value, len(parts))
			for i, p := range parts {
				items[i] = memory.StringVal(p)
			}
			return memory.ListVal(items), true, nil
		}
	case "contains":
		return evalContainsMethod(recv, args)
	case "slice":
		if recv.Kind == memory.ValBytes && len(args) == 2 {
			sl, err := core.BytesSlice(recv.Bytes, int(args[0].Int), int(args[1].Int))
			if err != nil {
				return memory.ErrVal(memory.ErrorVal("BYTES_BOUNDS", err.Error())), true, nil
			}
			return memory.OkVal(memory.BytesVal(sl)), true, nil
		}
	case "concat":
		if recv.Kind == memory.ValBytes && len(args) == 1 {
			return memory.BytesVal(core.BytesConcat(recv.Bytes, args[0].Bytes)), true, nil
		}
	case "to_string":
		return evalToStringMethod(recv)
	case "millis":
		if recv.Kind == memory.ValDuration {
			return memory.IntVal(eltime.Duration(recv.Int).Millis()), true, nil
		}
	case "unix_millis":
		if recv.Kind == memory.ValDuration {
			return memory.IntVal(eltime.Timestamp(recv.Int).UnixMillis()), true, nil
		}
	case "add":
		if recv.Kind == memory.ValDuration && len(args) == 1 {
			return memory.DurationVal(int64(eltime.Timestamp(recv.Int).AddDuration(eltime.Duration(args[0].Int)))), true, nil
		}
	case "diff":
		if recv.Kind == memory.ValDuration && len(args) == 1 {
			return memory.DurationVal(int64(eltime.Timestamp(recv.Int).Diff(eltime.Timestamp(args[0].Int)))), true, nil
		}
	case "format_rfc3339":
		if recv.Kind == memory.ValDuration {
			return memory.StringVal(eltime.Timestamp(recv.Int).FormatRFC3339()), true, nil
		}
	case "push", "pop", "get", "insert", "remove", "keys", "values", "clear":
		return evalCollectionMethod(recv, method, args)
	case "is_some":
		return memory.BoolVal(recv.Kind == memory.ValOption && recv.IsSome), true, nil
	case "is_none":
		return memory.BoolVal(recv.Kind == memory.ValOption && !recv.IsSome), true, nil
	case "is_ok":
		return memory.BoolVal(recv.Kind == memory.ValResult && recv.IsOk), true, nil
	case "is_err":
		return memory.BoolVal(recv.Kind == memory.ValResult && !recv.IsOk), true, nil
	case "unwrap":
		v, err := unwrapValue(recv)
		return v, true, err
	case "unwrap_or":
		if len(args) == 1 {
			if recv.Kind == memory.ValOption {
				if recv.IsSome && recv.Inner != nil {
					return *recv.Inner, true, nil
				}
				return args[0], true, nil
			}
			if recv.Kind == memory.ValResult {
				if recv.IsOk && recv.Inner != nil {
					return *recv.Inner, true, nil
				}
				return args[0], true, nil
			}
		}
	case "unwrap_err":
		if recv.Kind == memory.ValResult {
			if !recv.IsOk && recv.Inner != nil {
				return *recv.Inner, true, nil
			}
			return memory.Value{}, true, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "attempted unwrap_err on Ok Result")
		}
	case "code":
		if recv.Kind == memory.ValError {
			return memory.StringVal(recv.ErrCode), true, nil
		}
	case "message":
		if recv.Kind == memory.ValError {
			return memory.StringVal(recv.ErrMsg), true, nil
		}
	}
	return memory.Value{}, false, nil
}

func evalContainsMethod(recv memory.Value, args []memory.Value) (memory.Value, bool, error) {
	if len(args) != 1 {
		return memory.Value{}, false, nil
	}
	switch {
	case recv.Kind == memory.ValString:
		return memory.BoolVal(core.Contains(recv.Str, args[0].Str)), true, nil
	case recv.Kind == memory.ValSet && recv.Items != nil:
		return memory.BoolVal(collections.SetContains(*recv.Items, args[0], memory.Equal)), true, nil
	case recv.Items != nil:
		for _, el := range *recv.Items {
			if memory.Equal(el, args[0]) {
				return memory.BoolVal(true), true, nil
			}
		}
		return memory.BoolVal(false), true, nil
	case recv.MapItems != nil:
		for _, en := range *recv.MapItems {
			if memory.Equal(en.Key, args[0]) {
				return memory.BoolVal(true), true, nil
			}
		}
		return memory.BoolVal(false), true, nil
	}
	return memory.Value{}, false, nil
}

func evalToStringMethod(recv memory.Value) (memory.Value, bool, error) {
	switch recv.Kind {
	case memory.ValBytes:
		s, err := core.BytesToString(recv.Bytes)
		if err != nil {
			return memory.ErrVal(memory.ErrorVal("UTF8", err.Error())), true, nil
		}
		return memory.OkVal(memory.StringVal(s)), true, nil
	case memory.ValUUID:
		return memory.StringVal(core.UUID(recv.UUID).String()), true, nil
	case memory.ValDuration:
		return memory.StringVal(eltime.Duration(recv.Int).String()), true, nil
	case memory.ValError:
		return memory.StringVal(fmt.Sprintf("%s: %s", recv.ErrCode, recv.ErrMsg)), true, nil
	}
	return memory.Value{}, false, nil
}

func evalCollectionMethod(recv memory.Value, method string, args []memory.Value) (memory.Value, bool, error) {
	switch method {
	case "push":
		if recv.Kind == memory.ValList && recv.Items != nil && len(args) == 1 {
			*recv.Items = append(*recv.Items, args[0])
			return memory.UnitVal(), true, nil
		}
	case "pop":
		if recv.Kind == memory.ValList && recv.Items != nil {
			if len(*recv.Items) == 0 {
				return memory.NoneVal(), true, nil
			}
			v := (*recv.Items)[len(*recv.Items)-1]
			*recv.Items = (*recv.Items)[:len(*recv.Items)-1]
			return memory.SomeVal(v), true, nil
		}
	case "get":
		if recv.MapItems != nil && len(args) == 1 {
			for _, en := range *recv.MapItems {
				if memory.Equal(en.Key, args[0]) {
					return memory.SomeVal(en.Value), true, nil
				}
			}
			return memory.NoneVal(), true, nil
		}
		if recv.Items != nil && len(args) == 1 {
			idx := int(args[0].Int)
			if idx < 0 || idx >= len(*recv.Items) {
				return memory.NoneVal(), true, nil
			}
			return memory.SomeVal((*recv.Items)[idx]), true, nil
		}
	case "insert":
		if recv.Kind == memory.ValSet && recv.Items != nil && len(args) == 1 {
			updated, added := collections.SetInsert(*recv.Items, args[0], memory.Equal)
			*recv.Items = updated
			return memory.BoolVal(added), true, nil
		}
		if recv.MapItems != nil && len(args) == 2 {
			for i := range *recv.MapItems {
				if memory.Equal((*recv.MapItems)[i].Key, args[0]) {
					(*recv.MapItems)[i].Value = args[1]
					return memory.UnitVal(), true, nil
				}
			}
			*recv.MapItems = append(*recv.MapItems, memory.MapEntry{Key: args[0], Value: args[1]})
			return memory.UnitVal(), true, nil
		}
	case "remove":
		if recv.Kind == memory.ValSet && recv.Items != nil && len(args) == 1 {
			updated, removed := collections.SetRemove(*recv.Items, args[0], memory.Equal)
			*recv.Items = updated
			return memory.BoolVal(removed), true, nil
		}
		if recv.MapItems != nil && len(args) == 1 {
			for i, en := range *recv.MapItems {
				if memory.Equal(en.Key, args[0]) {
					*recv.MapItems = append((*recv.MapItems)[:i], (*recv.MapItems)[i+1:]...)
					return memory.SomeVal(en.Value), true, nil
				}
			}
			return memory.NoneVal(), true, nil
		}
	case "keys":
		if recv.MapItems != nil {
			out := make([]memory.Value, len(*recv.MapItems))
			for i, en := range *recv.MapItems {
				out[i] = en.Key
			}
			return memory.ListVal(out), true, nil
		}
	case "values":
		if recv.MapItems != nil {
			out := make([]memory.Value, len(*recv.MapItems))
			for i, en := range *recv.MapItems {
				out[i] = en.Value
			}
			return memory.ListVal(out), true, nil
		}
		if recv.Kind == memory.ValSet && recv.Items != nil {
			return memory.ListVal(*recv.Items), true, nil
		}
	case "clear":
		if recv.MapItems != nil {
			*recv.MapItems = nil
			return memory.UnitVal(), true, nil
		}
		if recv.Kind == memory.ValSet && recv.Items != nil {
			*recv.Items = nil
			return memory.UnitVal(), true, nil
		}
	}
	return memory.Value{}, false, nil
}
