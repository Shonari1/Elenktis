package token

// Precedence defines normative Section 1.5 operator binding power (lowest to highest).
type Precedence uint8

const (
	PrecNone       Precedence = iota
	PrecOr                    // || (8 in spec descending order)
	PrecAnd                   // && (7)
	PrecEquality              // == != (6)
	PrecComparison            // < <= > >= (5, non-chaining)
	PrecAdditive              // + - (4)
	PrecMult                  // * / % (3)
	PrecUnary                 // ! - + & &mut * await (2)
	PrecPostfix               // () . [] ? (1 - highest)
)

// Associativity specifies how binary operators of equal precedence group.
type Associativity uint8

const (
	AssocNone Associativity = iota
	AssocLeft
)

// BinaryOpSpec describes precedence, associativity, and chaining rules for a binary operator.
type BinaryOpSpec struct {
	Kind        Kind
	Precedence  Precedence
	Assoc       Associativity
	NonChaining bool
}

// UnaryOpSpec describes prefix unary operators.
type UnaryOpSpec struct {
	Kind       Kind
	Precedence Precedence
}

var binaryOps = map[Kind]BinaryOpSpec{
	OrOr:    {Kind: OrOr, Precedence: PrecOr, Assoc: AssocLeft},
	AndAnd:  {Kind: AndAnd, Precedence: PrecAnd, Assoc: AssocLeft},
	EqEq:    {Kind: EqEq, Precedence: PrecEquality, Assoc: AssocLeft, NonChaining: true},
	BangEq:  {Kind: BangEq, Precedence: PrecEquality, Assoc: AssocLeft, NonChaining: true},
	Lt:      {Kind: Lt, Precedence: PrecComparison, Assoc: AssocLeft, NonChaining: true},
	LtEq:    {Kind: LtEq, Precedence: PrecComparison, Assoc: AssocLeft, NonChaining: true},
	Gt:      {Kind: Gt, Precedence: PrecComparison, Assoc: AssocLeft, NonChaining: true},
	GtEq:    {Kind: GtEq, Precedence: PrecComparison, Assoc: AssocLeft, NonChaining: true},
	Plus:    {Kind: Plus, Precedence: PrecAdditive, Assoc: AssocLeft},
	Minus:   {Kind: Minus, Precedence: PrecAdditive, Assoc: AssocLeft},
	Star:    {Kind: Star, Precedence: PrecMult, Assoc: AssocLeft},
	Slash:   {Kind: Slash, Precedence: PrecMult, Assoc: AssocLeft},
	Percent: {Kind: Percent, Precedence: PrecMult, Assoc: AssocLeft},
}

var unaryOps = map[Kind]UnaryOpSpec{
	Bang:    {Kind: Bang, Precedence: PrecUnary},
	Minus:   {Kind: Minus, Precedence: PrecUnary},
	Plus:    {Kind: Plus, Precedence: PrecUnary},
	Amp:     {Kind: Amp, Precedence: PrecUnary},
	AmpMut:  {Kind: AmpMut, Precedence: PrecUnary},
	Star:    {Kind: Star, Precedence: PrecUnary},
	KwAwait: {Kind: KwAwait, Precedence: PrecUnary},
}

// BinaryOperator returns the BinaryOpSpec for k if k is an expression binary operator.
func BinaryOperator(k Kind) (BinaryOpSpec, bool) {
	spec, ok := binaryOps[k]
	return spec, ok
}

// UnaryOperator returns the UnaryOpSpec for k if k is a prefix unary operator.
func UnaryOperator(k Kind) (UnaryOpSpec, bool) {
	spec, ok := unaryOps[k]
	return spec, ok
}

// IsPostfixOp reports whether k starts a postfix expression suffix (() . [] ?).
func IsPostfixOp(k Kind) bool {
	switch k {
	case LParen, Dot, LBracket, Question:
		return true
	default:
		return false
	}
}

// IsAssignmentOp reports whether k is a statement-only assignment operator.
func IsAssignmentOp(k Kind) bool {
	switch k {
	case Assign, PlusAssign, MinusAssign, StarAssign, SlashAssign, PercentAssign:
		return true
	default:
		return false
	}
}
