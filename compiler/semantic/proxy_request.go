package semantic

import (
	"fmt"
	"math/big"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

var allowedRequestProps = map[string]bool{
	"id":               true,
	"method":           true,
	"path":             true,
	"content_type":     true,
	"authentication":   true,
	"signature":        true,
	"unknown_fields":   true,
	"duplicate_fields": true,
	"forward_to":       true,
}

var allowedReplayProps = map[string]bool{
	"enabled":        true,
	"nonce_required": true,
	"max_age":        true,
	"clock_skew":     true,
	"window":         true,
	"store":          true,
}

var allowedSchemaScalarTypes = map[string]bool{
	"Bool": true, "I8": true, "I16": true, "I32": true, "I64": true, "Int": true,
	"U8": true, "U16": true, "U32": true, "U64": true, "UInt": true,
	"F32": true, "F64": true, "String": true, "Bytes": true,
	"UUID": true, "Timestamp": true, "Duration": true, "URL": true, "IPAddress": true,
}

func (v *validator) validateRequest(req *ast.RequestDecl, hasDefaultBackend bool) (parsedRoute, bool) {
	v.checkDuplicateProps("request "+req.Name, req.Properties)
	var reqID, method, rawPath, contentType, authMode, sigMode, dupFields string
	hasForward := false
	var idSpan, pathSpan, sigSpan source.Span
	for _, p := range req.Properties {
		v.validateExpr(p.Value)
		if !allowedRequestProps[p.Name] {
			v.err("ELEN-PRX-0001", fmt.Sprintf("unknown request property %q in request %q", p.Name, req.Name), p.Span)
			continue
		}
		switch p.Name {
		case "id":
			idSpan = p.Span
			if s, ok := extractStringLit(p.Value); ok && strings.TrimSpace(s) != "" {
				reqID = s
			} else {
				v.err("ELEN-PRX-0002", fmt.Sprintf("request %q id must be a non-empty string literal", req.Name), p.Span)
			}
		case "method":
			if id, ok := p.Value.(*ast.IdentExpr); ok {
				if !validHTTPMethod(id.Name) {
					v.err("ELEN-PRX-0012", fmt.Sprintf("invalid HTTP method %q in request %q", id.Name, req.Name), p.Span)
				}
				method = id.Name
			} else {
				v.err("ELEN-PRX-0012", fmt.Sprintf("request %q method must be a valid HTTP method identifier", req.Name), p.Span)
			}
		case "path":
			pathSpan = p.Span
			if s, ok := extractStringLit(p.Value); ok {
				rawPath = s
			} else {
				v.err("ELEN-PRX-0008", fmt.Sprintf("request %q path must be a string literal", req.Name), p.Span)
			}
		case "content_type":
			if s, ok := extractStringLit(p.Value); ok {
				contentType = s
			}
		case "authentication":
			if id, ok := p.Value.(*ast.IdentExpr); ok {
				if !validAuthMode(id.Name) {
					v.err("ELEN-PRX-0012", fmt.Sprintf("invalid authentication mode %q in request %q", id.Name, req.Name), p.Span)
				}
				authMode = id.Name
			}
		case "signature":
			sigSpan = p.Span
			if id, ok := p.Value.(*ast.IdentExpr); ok {
				if id.Name != "required" && id.Name != "disabled" {
					v.err("ELEN-PRX-0012", fmt.Sprintf("invalid signature policy %q in request %q (expected required or disabled)", id.Name, req.Name), p.Span)
				}
				sigMode = id.Name
			}
		case "unknown_fields":
			if id, ok := p.Value.(*ast.IdentExpr); ok && id.Name != "reject" && id.Name != "ignore" {
				v.err("ELEN-PRX-0012", fmt.Sprintf("invalid unknown_fields policy %q in request %q", id.Name, req.Name), p.Span)
			}
		case "duplicate_fields":
			if id, ok := p.Value.(*ast.IdentExpr); ok {
				if id.Name != "reject" && id.Name != "last" {
					v.err("ELEN-PRX-0012", fmt.Sprintf("invalid duplicate_fields policy %q in request %q", id.Name, req.Name), p.Span)
				}
				dupFields = id.Name
			}
		case "forward_to":
			hasForward = true
		}
	}
	if reqID == "" {
		v.err("ELEN-PRX-0002", fmt.Sprintf("request %q is missing required 'id' property", req.Name), req.Span)
	} else if prev, dup := v.seenReqIDs[reqID]; dup {
		v.diags.Add(source.NewDiagnostic("ELEN-PRX-0007", source.SeverityError,
			fmt.Sprintf("duplicate request id %q in request %q", reqID, req.Name), idSpan).
			WithNote(source.DiagnosticNote{Message: "previous request id declared here", File: prev.File, StartLine: prev.Start.Line, StartColumn: prev.Start.Column}))
	} else {
		v.seenReqIDs[reqID] = idSpan
	}
	if method == "" {
		v.err("ELEN-PRX-0002", fmt.Sprintf("request %q is missing required 'method'", req.Name), req.Span)
	}
	if !hasForward && !hasDefaultBackend {
		v.err("ELEN-PRX-0005", fmt.Sprintf("request %q has no 'forward_to' backend and enclosing proxy has no 'use_backend'", req.Name), req.Span)
	}
	if dupFields == "last" {
		v.err("ELEN-PRX-0012", fmt.Sprintf("request %q unsafe policy 'duplicate_fields = last' is rejected; use 'reject'", req.Name), req.Span)
	}
	if sigMode == "required" && authMode == "none" {
		v.err("ELEN-PRX-0012", fmt.Sprintf("request %q enables 'signature = required' without authentication", req.Name), sigSpan)
	}
	if req.Body != nil && contentType == "" {
		v.err("ELEN-PRX-0011", fmt.Sprintf("request %q defines a body schema without 'content_type'", req.Name), req.Body.Span)
	}
	v.validateSchemas(req)
	v.validatePolicyBlocks("request "+req.Name, req.Policies, requestPolicySchemas, nil)
	replayEnabled := v.validateReplay(req)
	if sigMode == "required" && req.Replay != nil && !replayEnabled {
		v.err("ELEN-PRX-0012", fmt.Sprintf("request %q requires signatures while replay_protection is disabled", req.Name), sigSpan)
	}
	if req.Authorize != nil && req.Authorize.Body != nil {
		if len(req.Authorize.Body.Stmts) == 0 {
			v.err("ELEN-PRX-0009", fmt.Sprintf("request %q has empty authorize block", req.Name), req.Authorize.Span)
		} else {
			prevAuth := v.inAuth
			v.inAuth = true
			v.validateBlock(req.Authorize.Body)
			v.inAuth = prevAuth
		}
	}
	if rawPath == "" {
		v.err("ELEN-PRX-0008", fmt.Sprintf("request %q is missing required 'path'", req.Name), req.Span)
		return parsedRoute{}, false
	}
	segs, canon, hasWild, err := validateRoutePath(rawPath)
	if err != nil {
		v.err("ELEN-PRX-0008", err.Error(), pathSpan)
		return parsedRoute{}, false
	}
	litCnt, paramCnt := 0, 0
	for _, s := range segs {
		if s.Kind == segLiteral {
			litCnt++
		} else if s.Kind == segParam {
			paramCnt++
		}
	}
	return parsedRoute{RequestName: req.Name, Method: method, RawPath: rawPath, Canonical: canon, Segments: segs, HasWildcard: hasWild, LiteralCnt: litCnt, ParamCnt: paramCnt, Span: req.Span}, true
}

func (v *validator) validateSchemas(req *ast.RequestDecl) {
	for _, blk := range []*ast.SchemaBlock{req.Headers, req.Query, req.Body} {
		if blk == nil {
			continue
		}
		seen := make(map[string]source.Span)
		for _, f := range blk.Fields {
			if prev, dup := seen[f.Name]; dup {
				v.diags.Add(source.NewDiagnostic("ELEN-SEM-0006", source.SeverityError,
					fmt.Sprintf("duplicate schema field %q in request %q", f.Name, req.Name), f.Span).
					WithNote(source.DiagnosticNote{Message: "previous field defined here", File: prev.File, StartLine: prev.Start.Line, StartColumn: prev.Start.Column}))
			} else {
				seen[f.Name] = f.Span
			}
			if !v.isValidSchemaType(f.Type) {
				v.err("ELEN-PRX-0011", fmt.Sprintf("schema field %q in request %q uses unsupported non-serializable type", f.Name, req.Name), f.Span)
			}
			v.validateExpr(f.Constraint)
		}
	}
}

func (v *validator) isValidSchemaType(te ast.TypeExpr) bool {
	if te == nil {
		return false
	}
	switch t := te.(type) {
	case *ast.OptionalType:
		return v.isValidSchemaType(t.Inner)
	case *ast.ArrayType:
		return v.isValidSchemaType(t.Elem)
	case *ast.NamedType:
		if len(t.Name.Parts) == 1 {
			name := t.Name.Parts[0]
			if allowedSchemaScalarTypes[name] {
				return true
			}
			if (name == "Array" || name == "List" || name == "Option") && len(t.TypeArgs) == 1 {
				return v.isValidSchemaType(t.TypeArgs[0])
			}
			if (name == "Map" || name == "OrderedMap") && len(t.TypeArgs) == 2 {
				return v.isValidSchemaType(t.TypeArgs[0]) && v.isValidSchemaType(t.TypeArgs[1])
			}
		}
		if sym, ok := v.prog.Resolutions[t]; ok && sym != nil {
			return sym.Kind == resolver.SymStruct || sym.Kind == resolver.SymEnum || sym.Kind == resolver.SymTypeAlias
		}
		return false
	default:
		return false
	}
}

func (v *validator) validateReplay(req *ast.RequestDecl) bool {
	if req.Replay == nil {
		return false
	}
	v.checkDuplicateProps("replay_protection", req.Replay.Properties)
	enabled, nonceReq := true, false
	var maxAge, clockSkew int64 = -1, 0
	for _, p := range req.Replay.Properties {
		v.validateExpr(p.Value)
		if !allowedReplayProps[p.Name] {
			v.err("ELEN-PRX-0001", fmt.Sprintf("unknown replay_protection property %q in request %q", p.Name, req.Name), p.Span)
			continue
		}
		switch p.Name {
		case "enabled":
			if b, ok := extractBoolLit(p.Value); ok {
				enabled = b
			}
		case "nonce_required":
			if b, ok := extractBoolLit(p.Value); ok {
				nonceReq = b
			}
		case "max_age", "window":
			if ns, ok := extractDurationLit(p.Value); ok {
				maxAge = ns
				if ns <= 0 {
					v.err("ELEN-PRX-0013", fmt.Sprintf("request %q replay_protection.%s must be positive", req.Name, p.Name), p.Span)
				}
			}
		case "clock_skew":
			if ns, ok := extractDurationLit(p.Value); ok {
				clockSkew = ns
				if ns < 0 {
					v.err("ELEN-PRX-0013", fmt.Sprintf("request %q replay_protection.clock_skew cannot be negative", req.Name), p.Span)
				}
			}
		case "store":
			if id, ok := p.Value.(*ast.IdentExpr); ok && id.Name != "distributed" && id.Name != "memory" {
				v.err("ELEN-PRX-0013", fmt.Sprintf("invalid replay_protection store %q in request %q (expected distributed or memory)", id.Name, req.Name), p.Span)
			}
		}
	}
	if !enabled && nonceReq {
		v.err("ELEN-PRX-0013", fmt.Sprintf("request %q cannot require nonces while replay_protection.enabled = false", req.Name), req.Replay.Span)
	}
	if enabled && maxAge == 0 {
		v.err("ELEN-PRX-0013", fmt.Sprintf("request %q replay_protection max_age must be > 0", req.Name), req.Replay.Span)
	}
	if enabled && maxAge > 0 && clockSkew >= maxAge {
		v.err("ELEN-PRX-0013", fmt.Sprintf("request %q replay_protection clock_skew must be smaller than max_age", req.Name), req.Replay.Span)
	}
	return enabled
}

func validHTTPMethod(m string) bool {
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	}
	return false
}

func validAuthMode(m string) bool {
	switch m {
	case "session", "jwt", "oidc", "mtls", "introspection", "none":
		return true
	}
	return false
}

func extractStringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.LiteralExpr)
	if !ok || lit.TokenKind != token.StringLit || len(lit.Raw) < 2 {
		return "", false
	}
	s, err := token.UnescapeString(lit.Raw[1 : len(lit.Raw)-1])
	return s, err == nil
}

func extractBoolLit(e ast.Expr) (bool, bool) {
	lit, ok := e.(*ast.LiteralExpr)
	if !ok {
		return false, false
	}
	if lit.TokenKind == token.KwTrue {
		return true, true
	}
	if lit.TokenKind == token.KwFalse {
		return false, true
	}
	return false, false
}

func extractDurationLit(e ast.Expr) (int64, bool) {
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.Minus {
		if v, ok := extractDurationLit(u.Operand); ok {
			return -v, true
		}
	}
	lit, ok := e.(*ast.LiteralExpr)
	if !ok || lit.TokenKind != token.DurationLit {
		return 0, false
	}
	ns, err := token.ParseDurationLiteral(lit.Raw)
	return ns, err == nil
}

func extractIntLit(e ast.Expr) (int64, bool) {
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.Minus {
		if v, ok := extractIntLit(u.Operand); ok {
			return -v, true
		}
	}
	lit, ok := e.(*ast.LiteralExpr)
	if !ok || lit.TokenKind != token.IntLit {
		return 0, false
	}
	clean := strings.ReplaceAll(lit.Raw, "_", "")
	bi, ok := new(big.Int).SetString(clean, 0)
	if !ok || !bi.IsInt64() {
		return 0, false
	}
	return bi.Int64(), true
}

func extractSizeOrUint(e ast.Expr) (uint64, bool) {
	lit, ok := e.(*ast.LiteralExpr)
	if !ok {
		return 0, false
	}
	if lit.TokenKind == token.SizeLit {
		sz, err := token.ParseSizeLiteral(lit.Raw)
		return sz, err == nil
	}
	if lit.TokenKind == token.IntLit {
		clean := strings.ReplaceAll(lit.Raw, "_", "")
		bi, ok := new(big.Int).SetString(clean, 0)
		if !ok || !bi.IsUint64() {
			return 0, false
		}
		return bi.Uint64(), true
	}
	return 0, false
}
