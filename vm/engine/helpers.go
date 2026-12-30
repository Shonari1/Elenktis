package engine

import (
	"fmt"
	"net/http"

	"elenktis/runtime/errors"
	"elenktis/vm/memory"
)

func asFloat(v memory.Value) float64 {
	if v.Kind == memory.ValFloat {
		return v.Float
	}
	if v.Kind == memory.ValUInt {
		return float64(v.UInt)
	}
	return float64(v.Int)
}

func testVariant(target memory.Value, variant string) bool {
	switch target.Kind {
	case memory.ValOption:
		if variant == "Some" {
			return target.IsSome
		}
		if variant == "None" {
			return !target.IsSome
		}
	case memory.ValResult:
		if variant == "Ok" {
			return target.IsOk
		}
		if variant == "Err" {
			return !target.IsOk
		}
	case memory.ValEnum:
		return target.Enum != nil && target.Enum.Variant == variant
	}
	return false
}

func unwrapValue(target memory.Value) (memory.Value, error) {
	switch target.Kind {
	case memory.ValOption:
		if !target.IsSome || target.Inner == nil {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "attempted unwrap on None")
		}
		return *target.Inner, nil
	case memory.ValResult:
		if !target.IsOk || target.Inner == nil {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "attempted unwrap on Err Result")
		}
		return *target.Inner, nil
	case memory.ValEnum:
		if target.Enum == nil {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "attempted unwrap on nil Enum")
		}
		if len(target.Enum.Args) == 0 {
			return memory.UnitVal(), nil
		}
		if len(target.Enum.Args) == 1 {
			return target.Enum.Args[0], nil
		}
		return memory.ArrayVal(target.Enum.Args), nil
	}
	return target, nil
}

func indexGet(col, idx memory.Value) (memory.Value, error) {
	switch col.Kind {
	case memory.ValArray, memory.ValList:
		if col.Items == nil || idx.Kind != memory.ValInt {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "index out of bounds")
		}
		if idx.Int < 0 || idx.Int >= int64(len(*col.Items)) {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("index %d out of bounds (len=%d)", idx.Int, len(*col.Items)))
		}
		return (*col.Items)[int(idx.Int)], nil
	case memory.ValBytes:
		if idx.Kind != memory.ValInt {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "bytes index must be Int")
		}
		if idx.Int < 0 || idx.Int >= int64(len(col.Bytes)) {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("bytes index %d out of bounds", idx.Int))
		}
		return memory.IntVal(int64(col.Bytes[int(idx.Int)])), nil
	case memory.ValMap:
		if col.MapItems != nil {
			for _, en := range *col.MapItems {
				if memory.Equal(en.Key, idx) {
					return en.Value, nil
				}
			}
		}
		return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "map key not found")
	}
	return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "value is not indexable")
}

func indexSet(col, idx, val memory.Value) error {
	switch col.Kind {
	case memory.ValArray, memory.ValList:
		if col.Items == nil || idx.Kind != memory.ValInt {
			return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "index out of bounds")
		}
		if idx.Int < 0 || idx.Int >= int64(len(*col.Items)) {
			return errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("index %d out of bounds (len=%d)", idx.Int, len(*col.Items)))
		}
		(*col.Items)[int(idx.Int)] = val
		return nil
	case memory.ValMap:
		if col.MapItems == nil {
			return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "uninitialized map")
		}
		for i := range *col.MapItems {
			if memory.Equal((*col.MapItems)[i].Key, idx) {
				(*col.MapItems)[i].Value = val
				return nil
			}
		}
		*col.MapItems = append(*col.MapItems, memory.MapEntry{Key: idx, Value: val})
		return nil
	}
	return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "value does not support index assignment")
}

func valueLen(v memory.Value) int64 {
	switch v.Kind {
	case memory.ValString:
		return int64(len(v.Str))
	case memory.ValBytes:
		return int64(len(v.Bytes))
	case memory.ValArray, memory.ValList, memory.ValSet:
		if v.Items != nil {
			return int64(len(*v.Items))
		}
	case memory.ValMap:
		if v.MapItems != nil {
			return int64(len(*v.MapItems))
		}
	}
	return 0
}
