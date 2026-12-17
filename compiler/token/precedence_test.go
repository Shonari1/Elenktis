package token

import "testing"

func TestSection15OperatorPrecedenceHierarchy(t *testing.T) {
	mustBinary := func(k Kind) BinaryOpSpec {
		t.Helper()
		spec, ok := BinaryOperator(k)
		if !ok {
			t.Fatalf("expected %s to be a binary operator", k)
		}
		if spec.Assoc != AssocLeft {
			t.Fatalf("expected %s to be left-associative", k)
		}
		return spec
	}

	orSpec := mustBinary(OrOr)
	andSpec := mustBinary(AndAnd)
	eqSpec := mustBinary(EqEq)
	ltSpec := mustBinary(Lt)
	addSpec := mustBinary(Plus)
	mulSpec := mustBinary(Star)

	if !(orSpec.Precedence < andSpec.Precedence &&
		andSpec.Precedence < eqSpec.Precedence &&
		eqSpec.Precedence < ltSpec.Precedence &&
		ltSpec.Precedence < addSpec.Precedence &&
		addSpec.Precedence < mulSpec.Precedence &&
		mulSpec.Precedence < PrecUnary &&
		PrecUnary < PrecPostfix) {
		t.Fatal("precedence hierarchy does not strictly increase from || up to postfix")
	}

	for _, cmp := range []Kind{Lt, LtEq, Gt, GtEq, EqEq, BangEq} {
		spec := mustBinary(cmp)
		if !spec.NonChaining {
			t.Fatalf("comparison/equality operator %s must be marked NonChaining", cmp)
		}
	}

	for _, assign := range []Kind{Assign, PlusAssign, MinusAssign, StarAssign, SlashAssign, PercentAssign} {
		if !IsAssignmentOp(assign) {
			t.Fatalf("expected %s to be an assignment operator", assign)
		}
		if _, ok := BinaryOperator(assign); ok {
			t.Fatalf("assignment operator %s must not be a binary expression operator", assign)
		}
	}

	for _, un := range []Kind{Bang, Minus, Plus, Amp, AmpMut, Star, KwAwait} {
		spec, ok := UnaryOperator(un)
		if !ok || spec.Precedence != PrecUnary {
			t.Fatalf("expected %s to have PrecUnary", un)
		}
	}

	for _, pf := range []Kind{LParen, Dot, LBracket, Question} {
		if !IsPostfixOp(pf) {
			t.Fatalf("expected %s to be a postfix operator", pf)
		}
	}
}
