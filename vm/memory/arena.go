package memory

import (
	"net/http"

	"elenktis/runtime/errors"
)

const maxArenaWalkDepth = 64

// RefValWithLife constructs a reference tied to a revocable liveness flag.
func RefValWithLife(slot *Value, mutable bool, alive *bool) Value {
	return Value{Kind: ValRef, Ref: &RefTarget{Mutable: mutable, Slot: slot, Alive: alive}}
}

// IsRefAlive reports whether a VM reference still points to a live, undropped slot.
func IsRefAlive(v Value) bool {
	if v.Kind != ValRef || v.Ref == nil || v.Ref.Slot == nil {
		return false
	}
	if v.Ref.Alive != nil && !*v.Ref.Alive {
		return false
	}
	return true
}

// MaxArenaID returns the highest non-zero arena ID referenced by v or its nested values.
func MaxArenaID(v Value) uint64 {
	return maxArenaIDDepth(v, 0)
}

func maxArenaIDDepth(v Value, depth int) uint64 {
	if depth > maxArenaWalkDepth {
		return v.ArenaID
	}
	maxID := v.ArenaID
	upd := func(id uint64) {
		if id > maxID {
			maxID = id
		}
	}
	switch v.Kind {
	case ValOption, ValResult:
		if v.Inner != nil {
			upd(maxArenaIDDepth(*v.Inner, depth+1))
		}
	case ValArray, ValList, ValSet:
		if v.Items != nil {
			for _, el := range *v.Items {
				upd(maxArenaIDDepth(el, depth+1))
			}
		}
	case ValMap:
		if v.MapItems != nil {
			for _, en := range *v.MapItems {
				upd(maxArenaIDDepth(en.Key, depth+1))
				upd(maxArenaIDDepth(en.Value, depth+1))
			}
		}
	case ValStruct, ValProxyObj:
		if v.Struct != nil {
			for _, fv := range v.Struct.Fields {
				upd(maxArenaIDDepth(fv, depth+1))
			}
		}
	case ValEnum:
		if v.Enum != nil {
			for _, av := range v.Enum.Args {
				upd(maxArenaIDDepth(av, depth+1))
			}
		}
	case ValClosure:
		if v.Closure != nil {
			for _, cv := range v.Closure.Captures {
				upd(maxArenaIDDepth(cv, depth+1))
			}
		}
	case ValRef:
		if v.Ref != nil && v.Ref.Slot != nil {
			upd(maxArenaIDDepth(*v.Ref.Slot, depth+1))
		}
	}
	return maxID
}

// CheckValueAlive traps if v or any nested value references an exited arena.
func (t *Tracker) CheckValueAlive(v Value) error {
	if t == nil {
		return nil
	}
	return t.checkAliveDepth(v, 0)
}

func (t *Tracker) checkAliveDepth(v Value, depth int) error {
	if depth > maxArenaWalkDepth {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "value nesting depth exceeded arena safety check")
	}
	if v.ArenaID != 0 && !t.IsArenaAlive(v.ArenaID) {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "use of value from exited arena")
	}
	switch v.Kind {
	case ValOption, ValResult:
		if v.Inner != nil {
			return t.checkAliveDepth(*v.Inner, depth+1)
		}
	case ValArray, ValList, ValSet:
		if v.Items != nil {
			for _, el := range *v.Items {
				if err := t.checkAliveDepth(el, depth+1); err != nil {
					return err
				}
			}
		}
	case ValMap:
		if v.MapItems != nil {
			for _, en := range *v.MapItems {
				if err := t.checkAliveDepth(en.Key, depth+1); err != nil {
					return err
				}
				if err := t.checkAliveDepth(en.Value, depth+1); err != nil {
					return err
				}
			}
		}
	case ValStruct, ValProxyObj:
		if v.Struct != nil {
			for _, fv := range v.Struct.Fields {
				if err := t.checkAliveDepth(fv, depth+1); err != nil {
					return err
				}
			}
		}
	case ValEnum:
		if v.Enum != nil {
			for _, av := range v.Enum.Args {
				if err := t.checkAliveDepth(av, depth+1); err != nil {
					return err
				}
			}
		}
	case ValClosure:
		if v.Closure != nil {
			for _, cv := range v.Closure.Captures {
				if err := t.checkAliveDepth(cv, depth+1); err != nil {
					return err
				}
			}
		}
	case ValRef:
		if v.Ref != nil && v.Ref.Slot != nil {
			return t.checkAliveDepth(*v.Ref.Slot, depth+1)
		}
	}
	return nil
}

// PromoteValue verifies v belongs to the active matching arena, clones it out of the arena
// onto persistent heap lifetime (ArenaID = 0), and transfers its scoped arena byte accounting
// while keeping total VM heap accounting charged.
func (t *Tracker) PromoteValue(localID uint16, v Value) (Value, error) {
	if err := t.CheckValueAlive(v); err != nil {
		return Value{}, err
	}
	if v.Kind == ValRef {
		return Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot promote reference out of arena")
	}
	promoted := cloneClearArena(v, 0)
	weight := EstimateValueBytes(promoted)
	if err := t.PromoteArena(localID, weight); err != nil {
		return Value{}, err
	}
	return promoted, nil
}

func cloneClearArena(v Value, depth int) Value {
	v.ArenaID = 0
	if depth > maxArenaWalkDepth {
		return v
	}
	switch v.Kind {
	case ValOption, ValResult:
		if v.Inner != nil {
			cp := cloneClearArena(*v.Inner, depth+1)
			v.Inner = &cp
		}
	case ValArray, ValList, ValSet:
		if v.Items != nil {
			cp := make([]Value, len(*v.Items))
			for i, el := range *v.Items {
				cp[i] = cloneClearArena(el, depth+1)
			}
			v.Items = &cp
		}
	case ValMap:
		if v.MapItems != nil {
			cp := make([]MapEntry, len(*v.MapItems))
			for i, en := range *v.MapItems {
				cp[i] = MapEntry{
					Key:   cloneClearArena(en.Key, depth+1),
					Value: cloneClearArena(en.Value, depth+1),
				}
			}
			v.MapItems = &cp
		}
	case ValStruct, ValProxyObj:
		if v.Struct != nil {
			cp := make(map[string]Value, len(v.Struct.Fields))
			for k, fv := range v.Struct.Fields {
				cp[k] = cloneClearArena(fv, depth+1)
			}
			v.Struct = &StructData{TypeName: v.Struct.TypeName, Fields: cp}
		}
	case ValEnum:
		if v.Enum != nil {
			cp := make([]Value, len(v.Enum.Args))
			for i, av := range v.Enum.Args {
				cp[i] = cloneClearArena(av, depth+1)
			}
			v.Enum = &EnumData{TypeName: v.Enum.TypeName, Tag: v.Enum.Tag, Variant: v.Enum.Variant, Args: cp}
		}
	case ValClosure:
		if v.Closure != nil {
			cp := make([]Value, len(v.Closure.Captures))
			for i, cv := range v.Closure.Captures {
				cp[i] = cloneClearArena(cv, depth+1)
			}
			v.Closure = &ClosureData{FuncID: v.Closure.FuncID, Captures: cp}
		}
	}
	return v
}
