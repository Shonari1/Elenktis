package types

import (
	"fmt"
	"math/big"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/token"
)

func (c *checker) checkLiteralExpr(lit *ast.LiteralExpr, expected Type, negated bool) Type {
	switch lit.TokenKind {
	case token.KwTrue, token.KwFalse:
		t := Type(TypBool)
		if expected != nil {
			c.expectAssignable(t, expected, lit.Span)
		}
		return t
	case token.StringLit:
		t := Type(TypString)
		if expected != nil {
			c.expectAssignable(t, expected, lit.Span)
		}
		return t
	case token.BytesLit:
		t := Type(TypBytes)
		if expected != nil {
			c.expectAssignable(t, expected, lit.Span)
		}
		return t
	case token.DurationLit:
		t := Type(TypDuration)
		if expected != nil {
			c.expectAssignable(t, expected, lit.Span)
		}
		return t
	case token.SizeLit:
		if expected != nil && IsInteger(expected.Kind()) {
			return expected
		}
		t := Type(TypUInt)
		if expected != nil {
			c.expectAssignable(t, expected, lit.Span)
		}
		return t
	case token.KwNull:
		if expected == nil {
			c.err("ELEN-TYP-0005", "cannot infer optional type for 'null'; add a type annotation", lit.Span)
			return TypError
		}
		if expected.Kind() == KindError {
			return TypError
		}
		if gt, ok := expected.(*GenericType); ok && gt.kind == KindOption {
			return expected
		}
		c.err("ELEN-TYP-0003", fmt.Sprintf("'null' cannot be assigned to non-optional type %s", expected.String()), lit.Span)
		return TypError
	case token.FloatLit:
		if expected != nil && IsFloat(expected.Kind()) {
			return expected
		}
		if expected != nil && expected.Kind() != KindError {
			c.expectAssignable(TypUntypedFloat, expected, lit.Span)
			return expected
		}
		return TypUntypedFloat
	case token.IntLit:
		targetKind := KindInt
		hasExpectedInt := false
		if expected != nil && IsInteger(expected.Kind()) && expected.Kind() != KindUntypedInt {
			targetKind = expected.Kind()
			hasExpectedInt = true
		}
		if hasExpectedInt {
			if !intLiteralFits(lit.Raw, negated, targetKind) {
				c.err("ELEN-TYP-0004", fmt.Sprintf("integer literal %s out of range for %s", formatLit(lit.Raw, negated), expected.String()), lit.Span)
				return TypError
			}
			return expected
		}
		if expected != nil && expected.Kind() != KindError {
			c.expectAssignable(TypUntypedInt, expected, lit.Span)
			return expected
		}
		if !intLiteralFits(lit.Raw, negated, KindInt) {
			c.err("ELEN-TYP-0004", fmt.Sprintf("integer literal %s out of range for Int", formatLit(lit.Raw, negated)), lit.Span)
			return TypError
		}
		return TypUntypedInt
	}
	return TypError
}

func formatLit(raw string, neg bool) string {
	if neg {
		return "-" + raw
	}
	return raw
}

func intLiteralFits(raw string, negated bool, k Kind) bool {
	cleaned := strings.ReplaceAll(raw, "_", "")
	val, ok := new(big.Int).SetString(cleaned, 0)
	if !ok {
		return false
	}
	if negated {
		val.Neg(val)
	}
	var minV, maxV *big.Int
	switch k {
	case KindI8:
		minV = big.NewInt(-128)
		maxV = big.NewInt(127)
	case KindI16:
		minV = big.NewInt(-32768)
		maxV = big.NewInt(32767)
	case KindI32:
		minV = big.NewInt(-2147483648)
		maxV = big.NewInt(2147483647)
	case KindI64, KindInt:
		minV = new(big.Int).Lsh(big.NewInt(-1), 63)
		maxV = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 63), big.NewInt(1))
	case KindU8:
		minV = big.NewInt(0)
		maxV = big.NewInt(255)
	case KindU16:
		minV = big.NewInt(0)
		maxV = big.NewInt(65535)
	case KindU32:
		minV = big.NewInt(0)
		maxV = big.NewInt(4294967295)
	case KindU64, KindUInt:
		minV = big.NewInt(0)
		maxV = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(1))
	default:
		return false
	}
	return val.Cmp(minV) >= 0 && val.Cmp(maxV) <= 0
}
