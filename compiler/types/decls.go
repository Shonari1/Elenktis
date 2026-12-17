package types

import (
	"fmt"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
)

func (c *checker) makeTypeParams(gps []ast.GenericParam) ([]*TypeParam, map[string]*TypeParam) {
	if len(gps) == 0 {
		return nil, nil
	}
	tps := make([]*TypeParam, 0, len(gps))
	env := make(map[string]*TypeParam, len(gps))
	for _, gp := range gps {
		c.nextTPID++
		var bounds []Interface
		for _, b := range gp.Bounds {
			name := b.Parts[len(b.Parts)-1]
			switch Interface(name) {
			case IfaceCopy, IfaceEq, IfaceOrd, IfaceHash, IfaceClose, IfaceDisplay, IfaceSerializable:
				bounds = append(bounds, Interface(name))
			default:
				c.err("ELEN-TYP-0007", fmt.Sprintf("unknown interface bound %q on type parameter %q", strings.Join(b.Parts, "."), gp.Name), b.Span)
			}
		}
		tp := &TypeParam{
			ID:     c.nextTPID,
			Name:   gp.Name,
			Bounds: bounds,
		}
		tps = append(tps, tp)
		env[gp.Name] = tp
	}
	return tps, env
}

func (c *checker) initTypeSkeleton(td *ast.TypeDecl) {
	sym := c.prog.Resolutions[td]
	if td.Alias != nil {
		return
	}
	tps, _ := c.makeTypeParams(td.GenericParams)
	switch td.Body.(type) {
	case *ast.StructDecl:
		st := &StructType{
			Module:     c.curMod,
			Name:       td.Name,
			TypeParams: tps,
			FieldIndex: make(map[string]FieldInfo),
			Decl:       td,
		}
		c.out.TypeDefs[td] = st
		if sym != nil {
			c.declTypes[sym] = st
		}
	case *ast.EnumDecl:
		en := &EnumType{
			Module:       c.curMod,
			Name:         td.Name,
			TypeParams:   tps,
			VariantIndex: make(map[string]EnumVariantInfo),
			Decl:         td,
		}
		c.out.TypeDefs[td] = en
		if sym != nil {
			c.declTypes[sym] = en
		}
	}
}

func (c *checker) finishTypeDecl(td *ast.TypeDecl) Type {
	if c.typeState[td] == 2 {
		return c.out.TypeDefs[td]
	}
	if c.typeState[td] == 1 {
		c.err("ELEN-TYP-0002", fmt.Sprintf("cyclic type alias %q", td.Name), td.Span)
		c.out.TypeDefs[td] = TypError
		return TypError
	}
	c.typeState[td] = 1

	sym := c.prog.Resolutions[td]
	if td.Alias != nil {
		_, tpEnv := c.makeTypeParams(td.GenericParams)
		resolved := c.resolveTypeExpr(td.Alias, tpEnv, c.curScope)
		c.out.TypeDefs[td] = resolved
		if sym != nil {
			c.declTypes[sym] = resolved
		}
		c.typeState[td] = 2
		return resolved
	}

	def := c.out.TypeDefs[td]
	switch body := td.Body.(type) {
	case *ast.StructDecl:
		st := def.(*StructType)
		tpEnv := make(map[string]*TypeParam, len(st.TypeParams))
		for _, tp := range st.TypeParams {
			tpEnv[tp.Name] = tp
		}
		st.Fields = make([]FieldInfo, 0, len(body.Fields))
		for _, f := range body.Fields {
			ft := c.resolveTypeExpr(f.Type, tpEnv, c.curScope)
			fi := FieldInfo{
				Name: f.Name,
				Pub:  f.Pub,
				Type: ft,
				Span: f.Span,
			}
			st.Fields = append(st.Fields, fi)
			st.FieldIndex[f.Name] = fi
		}
	case *ast.EnumDecl:
		en := def.(*EnumType)
		tpEnv := make(map[string]*TypeParam, len(en.TypeParams))
		for _, tp := range en.TypeParams {
			tpEnv[tp.Name] = tp
		}
		en.Variants = make([]EnumVariantInfo, 0, len(body.Variants))
		for _, v := range body.Variants {
			vi := EnumVariantInfo{
				Name:        v.Name,
				VariantKind: v.VariantKind,
				Span:        v.Span,
			}
			for _, tt := range v.TupleTypes {
				vi.TupleTypes = append(vi.TupleTypes, c.resolveTypeExpr(tt, tpEnv, c.curScope))
			}
			if len(v.Fields) > 0 {
				vi.FieldIndex = make(map[string]FieldInfo, len(v.Fields))
				for _, f := range v.Fields {
					ft := c.resolveTypeExpr(f.Type, tpEnv, c.curScope)
					fi := FieldInfo{
						Name: f.Name,
						Pub:  f.Pub,
						Type: ft,
						Span: f.Span,
					}
					vi.Fields = append(vi.Fields, fi)
					vi.FieldIndex[f.Name] = fi
				}
			}
			en.Variants = append(en.Variants, vi)
			en.VariantIndex[v.Name] = vi
		}
	}

	c.typeState[td] = 2
	return def
}

func (c *checker) buildDeclHeader(d ast.Decl) {
	switch decl := d.(type) {
	case *ast.FuncDecl:
		if decl == nil {
			return
		}
		tps, tpEnv := c.makeTypeParams(decl.GenericParams)
		params := make([]Type, len(decl.Params))
		for i, p := range decl.Params {
			params[i] = c.resolveTypeExpr(p.Type, tpEnv, c.curScope)
		}
		ret := Type(TypUnit)
		if decl.ReturnType != nil {
			ret = c.resolveTypeExpr(decl.ReturnType, tpEnv, c.curScope)
		}
		sig := &FuncSignature{
			Module:     c.curMod,
			Name:       decl.Name,
			Pub:        decl.Pub,
			Async:      decl.Async,
			TypeParams: tps,
			Params:     params,
			Return:     ret,
			Decl:       decl,
		}
		c.funcState[decl] = sig
		c.out.FuncSigs[decl] = sig
		if sym := c.prog.Resolutions[decl]; sym != nil {
			ftReturn := ret
			if decl.Async {
				ftReturn = NewGenericType(KindTask, "Task", ret)
			}
			c.declTypes[sym] = &FuncType{
				Async:  decl.Async,
				Params: params,
				Return: ftReturn,
			}
		}
	case *ast.ConstDecl:
		if decl == nil {
			return
		}
		ty := c.resolveTypeExpr(decl.Type, nil, c.curScope)
		c.out.ConstTypes[decl] = ty
		if sym := c.prog.Resolutions[decl]; sym != nil {
			c.declTypes[sym] = ty
		}
	case *ast.GlobalDecl:
		if decl == nil {
			return
		}
		ty := c.resolveTypeExpr(decl.Type, nil, c.curScope)
		c.out.GlobalTypes[decl] = ty
		if sym := c.prog.Resolutions[decl]; sym != nil {
			c.declTypes[sym] = ty
		}
	}
}

func (c *checker) checkDeclBody(d ast.Decl) {
	switch decl := d.(type) {
	case *ast.FuncDecl:
		if decl == nil || decl.Body == nil {
			return
		}
		sig := c.funcState[decl]
		prevRet := c.curRetType
		prevAsync := c.curInAsync
		c.curRetType = sig.Return
		c.curInAsync = decl.Async

		fnScope := c.newChildScope(c.curScope, resolver.ScopeFunc)
		for i, p := range decl.Params {
			sym := &resolver.Symbol{
				Name:   p.Name,
				Kind:   resolver.SymParam,
				Module: c.curMod,
				Span:   p.Span,
			}
			_, _ = fnScope.Define(sym)
			c.localTypes[sym] = sig.Params[i]
		}
		c.checkBlock(decl.Body, fnScope)

		c.curRetType = prevRet
		c.curInAsync = prevAsync
	case *ast.ConstDecl:
		if decl == nil {
			return
		}
		expected := c.out.ConstTypes[decl]
		c.checkExpr(decl.Value, expected, c.curScope)
	case *ast.GlobalDecl:
		if decl == nil {
			return
		}
		expected := c.out.GlobalTypes[decl]
		c.checkExpr(decl.Value, expected, c.curScope)
	case *ast.BackendDecl:
		if decl == nil {
			return
		}
		c.checkBackendDecl(decl)
	case *ast.ProxyDecl:
		if decl == nil {
			return
		}
		c.checkProxyDecl(decl)
	}
}
