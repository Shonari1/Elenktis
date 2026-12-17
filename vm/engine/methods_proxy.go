package engine

import (
	"fmt"
	"net/http"
	"strings"

	"elenktis/runtime/errors"
	"elenktis/vm/memory"
)

func evalProxyObjMethod(recv memory.Value, method string, args []memory.Value) (memory.Value, bool, error) {
	if recv.Kind != memory.ValProxyObj || recv.Struct == nil {
		return memory.Value{}, false, nil
	}
	switch recv.Struct.TypeName {
	case "HookContext":
		return evalHookContextMethod(recv.Struct.Fields, method, args)
	case "ValidatedBody":
		return evalValidatedBodyMethod(recv.Struct.Fields, method, args)
	default:
		return memory.Value{}, false, nil
	}
}

func evalHookContextMethod(fields map[string]memory.Value, method string, args []memory.Value) (memory.Value, bool, error) {
	if len(args) != 1 || args[0].Kind != memory.ValString {
		switch method {
		case "has_role", "has_scope", "header", "query":
			return memory.Value{}, true, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("HookContext.%s expects 1 string argument", method))
		default:
			return memory.Value{}, false, nil
		}
	}
	key := args[0].Str
	switch method {
	case "has_role":
		if listVal, ok := fields["$roles"]; ok && listVal.Items != nil {
			for _, item := range *listVal.Items {
				if item.Kind == memory.ValString && item.Str == key {
					return memory.BoolVal(true), true, nil
				}
			}
		}
		if single, ok := fields["role"]; ok && single.Kind == memory.ValString && single.Str == key && key != "" {
			return memory.BoolVal(true), true, nil
		}
		return memory.BoolVal(false), true, nil
	case "has_scope":
		if listVal, ok := fields["$scopes"]; ok && listVal.Items != nil {
			for _, item := range *listVal.Items {
				if item.Kind == memory.ValString && item.Str == key {
					return memory.BoolVal(true), true, nil
				}
			}
		}
		return memory.BoolVal(false), true, nil
	case "header":
		target := strings.ToLower(key)
		if mv, ok := fields["$headers"]; ok && mv.MapItems != nil {
			for _, entry := range *mv.MapItems {
				if entry.Key.Kind == memory.ValString && strings.ToLower(entry.Key.Str) == target {
					if entry.Value.Kind == memory.ValString {
						return entry.Value, true, nil
					}
					return memory.StringVal(memory.Format(entry.Value)), true, nil
				}
			}
		}
		return memory.StringVal(""), true, nil
	case "query":
		if mv, ok := fields["$query"]; ok && mv.MapItems != nil {
			for _, entry := range *mv.MapItems {
				if entry.Key.Kind == memory.ValString && entry.Key.Str == key {
					if entry.Value.Kind == memory.ValString {
						return entry.Value, true, nil
					}
					return memory.StringVal(memory.Format(entry.Value)), true, nil
				}
			}
		}
		return memory.StringVal(""), true, nil
	default:
		return memory.Value{}, false, nil
	}
}

func evalValidatedBodyMethod(fields map[string]memory.Value, method string, args []memory.Value) (memory.Value, bool, error) {
	if len(args) != 1 || args[0].Kind != memory.ValString {
		switch method {
		case "has", "get_string", "get_int", "get_bool":
			return memory.Value{}, true, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("ValidatedBody.%s expects 1 string argument", method))
		default:
			return memory.Value{}, false, nil
		}
	}
	key := args[0].Str
	if strings.HasPrefix(key, "$") {
		if method == "has" {
			return memory.BoolVal(false), true, nil
		}
		return memory.NoneVal(), true, nil
	}
	val, exists := fields[key]
	switch method {
	case "has":
		return memory.BoolVal(exists && val.Kind != memory.ValNull), true, nil
	case "get_string":
		if exists && val.Kind == memory.ValString {
			return memory.SomeVal(val), true, nil
		}
		return memory.NoneVal(), true, nil
	case "get_int":
		if exists && val.Kind == memory.ValInt {
			return memory.SomeVal(val), true, nil
		}
		return memory.NoneVal(), true, nil
	case "get_bool":
		if exists && val.Kind == memory.ValBool {
			return memory.SomeVal(val), true, nil
		}
		return memory.NoneVal(), true, nil
	default:
		return memory.Value{}, false, nil
	}
}
