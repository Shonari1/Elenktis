package token

import (
	"fmt"
	"strings"
)

// NormativeEBNF is the exact Section 1.3 EBNF grammar for Elenktis 1.0.
const NormativeEBNF = `source_file       = module_decl, { import_decl }, { declaration } ;
module_decl       = "module", qualified_name ;
import_decl       = "import", qualified_name, [ "as", identifier ] ;

declaration       = visibility, ( function_decl | type_decl | const_decl
                    | global_decl | backend_decl | proxy_decl ) ;
visibility        = [ "pub" ] ;

function_decl     = [ "async" ], "fn", identifier, [ generic_params ],
                    "(", [ parameter_list ], ")", [ "->", type_expr ],
                    block ;
parameter_list    = parameter, { ",", parameter }, [ "," ] ;
parameter         = identifier, ":", type_expr ;
generic_params    = "<", type_param, { ",", type_param }, ">" ;
type_param        = identifier, [ ":", type_bound, { "+", type_bound } ] ;
type_bound        = qualified_name ;

type_decl         = "type", identifier, [ generic_params ],
                    ( struct_decl | enum_decl | "=", type_expr ) ;
struct_decl       = "struct", "{", { struct_field }, "}" ;
struct_field      = [ "pub" ], identifier, ":", type_expr, [ "," ] ;
enum_decl         = "enum", "{", enum_variant, { ",", enum_variant }, [ "," ] ;
enum_variant      = identifier, [ "(", [ type_list ], ")" ]
                    | identifier, "{", { struct_field }, "}" ;

const_decl        = "const", identifier, ":", type_expr, "=", expression ;
global_decl       = "let", identifier, ":", type_expr, "=", expression
                    | "var", identifier, ":", type_expr, "=", expression ;

block             = "{", { statement }, "}" ;
statement         = let_stmt | var_stmt | assignment | expression_stmt
                    | return_stmt | if_stmt | for_stmt | while_stmt
                    | match_stmt | break_stmt | continue_stmt
                    | defer_stmt ;
let_stmt          = "let", identifier, [ ":", type_expr ], "=", expression ;
var_stmt          = "var", identifier, [ ":", type_expr ], "=", expression ;
assignment        = expression, assignment_op, expression ;
assignment_op     = "=" | "+=" | "-=" | "*=" | "/=" | "%=" ;
expression_stmt   = expression ;
return_stmt       = "return", [ expression ] ;
if_stmt           = "if", expression, block, [ "else", ( block | if_stmt ) ] ;
while_stmt        = "while", expression, block ;
for_stmt          = "for", identifier, "in", expression, block ;
match_stmt        = "match", expression, "{", { match_arm }, "}" ;
match_arm         = pattern, [ "if", expression ], "=>", ( expression | block ), [ "," ] ;
pattern           = "_" | literal | identifier | qualified_name
                    | pattern, "|", pattern ;
break_stmt        = "break" ;
continue_stmt     = "continue" ;
defer_stmt        = "defer", expression ;

expression        = logical_or ;
logical_or        = logical_and, { "||", logical_and } ;
logical_and       = equality, { "&&", equality } ;
equality          = comparison, { ( "==" | "!=" ), comparison } ;
comparison        = additive, { ( "<" | "<=" | ">" | ">=" ), additive } ;
additive          = multiplicative, { ( "+" | "-" ), multiplicative } ;
multiplicative    = unary, { ( "*" | "/" | "%" ), unary } ;
unary             = [ "!" | "-" | "+" | "&" | "&mut" | "*" ], postfix ;
postfix           = primary, { call_suffix | member_suffix | index_suffix | try_suffix } ;
call_suffix       = "(", [ argument_list ], ")" ;
argument_list     = expression, { ",", expression }, [ "," ] ;
member_suffix     = ".", identifier ;
index_suffix      = "[", expression, "]" ;
try_suffix        = "?" ;
primary           = literal | identifier | qualified_name | "(", expression, ")"
                    | array_literal | map_literal | struct_literal
                    | lambda_expr | await_expr | match_expr ;
array_literal     = "[", [ argument_list ], "]" ;
map_literal       = "{", [ map_entry, { ",", map_entry }, [ "," ] ], "}" ;
map_entry         = expression, ":", expression ;
struct_literal    = qualified_name, "{", [ field_init, { ",", field_init }, [ "," ] ], "}" ;
field_init        = identifier, ":", expression ;
lambda_expr       = "|", [ parameter_list ], "|", [ "->", type_expr ], block ;
await_expr        = "await", expression ;
match_expr        = "match", expression, "{", { match_arm }, "}" ;

type_expr         = union_type ;
union_type        = postfix_type, { "|", postfix_type } ;
postfix_type      = primary_type, [ "?" ] ;
primary_type      = qualified_name, [ "<", type_list, ">" ]
                    | "[", type_expr, "]"
                    | "(", [ type_list ], ")" ;
type_list         = type_expr, { ",", type_expr } ;
qualified_name    = identifier, { ".", identifier } ;

backend_decl      = "backend", identifier, "{", { backend_property }, "}" ;
backend_property  = identifier, "=", expression ;
proxy_decl        = "proxy", identifier, "{", { proxy_member }, "}" ;
proxy_member      = proxy_property | limits_decl | request_decl | hook_decl ;
proxy_property    = identifier, "=", expression ;
limits_decl       = "limits", "{", { identifier, "=", expression }, "}" ;
request_decl      = "request", identifier, "{", { request_member }, "}" ;
request_member    = request_property | body_schema | query_schema
                    | header_schema | authorization_decl | replay_decl ;
request_property  = identifier, "=", expression ;
body_schema       = "body", "{", { schema_field }, "}" ;
query_schema      = "query", "{", { schema_field }, "}" ;
header_schema     = "headers", "{", { schema_field }, "}" ;
schema_field      = identifier, ":", type_expr, [ schema_constraint ], [ "," ] ;
schema_constraint = "where", expression ;
authorization_decl= "authorize", block ;
replay_decl       = "replay_protection", "{", { identifier, "=", expression }, "}" ;
hook_decl         = "hook", identifier, "=", expression ;
`

// LexicalTerminals are non-terminals defined by lexical rules (Section 1.4).
var LexicalNonTerminals = map[string]bool{
	"identifier": true,
	"literal":    true,
}

// SpecialPatternTerminals are valid grammar terminals handled as identifiers/patterns.
var SpecialGrammarTerminals = map[string]bool{
	"_": true,
}

// Production represents a single parsed EBNF production rule.
type Production struct {
	Name        string
	RawRHS      string
	Terminals   []string
	NonTerminal []string
}

// ParseEBNF parses an EBNF grammar specification into ordered productions.
func ParseEBNF(ebnf string) ([]Production, error) {
	var prods []Production
	seen := make(map[string]bool)

	var current strings.Builder
	flushRule := func() error {
		rule := strings.TrimSpace(current.String())
		current.Reset()
		if rule == "" {
			return nil
		}
		eqIdx := strings.IndexByte(rule, '=')
		if eqIdx <= 0 {
			return fmt.Errorf("malformed EBNF production %q: missing '='", rule)
		}
		name := strings.TrimSpace(rule[:eqIdx])
		if !IsValidIdentifier(name) {
			return fmt.Errorf("invalid EBNF production name %q", name)
		}
		if seen[name] {
			return fmt.Errorf("duplicate EBNF production %q", name)
		}
		seen[name] = true

		rhs := strings.TrimSpace(rule[eqIdx+1:])
		if !strings.HasSuffix(rhs, ";") {
			return fmt.Errorf("EBNF production %q missing trailing ';'", name)
		}
		rhs = strings.TrimSpace(strings.TrimSuffix(rhs, ";"))
		terms, nonTerms, err := scanEBNFRHS(rhs)
		if err != nil {
			return fmt.Errorf("in production %q: %w", name, err)
		}
		prods = append(prods, Production{
			Name:        name,
			RawRHS:      rhs,
			Terminals:   terms,
			NonTerminal: nonTerms,
		})
		return nil
	}

	for _, line := range strings.Split(ebnf, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if current.Len() > 0 {
			current.WriteByte(' ')
		}
		current.WriteString(trimmed)
		if strings.HasSuffix(trimmed, ";") {
			if err := flushRule(); err != nil {
				return nil, err
			}
		}
	}
	if strings.TrimSpace(current.String()) != "" {
		return nil, fmt.Errorf("unterminated EBNF production %q", current.String())
	}
	return prods, nil
}

func scanEBNFRHS(rhs string) (terminals []string, nonTerminals []string, err error) {
	termSeen := make(map[string]bool)
	ntSeen := make(map[string]bool)
	var groupStack []byte

	for i := 0; i < len(rhs); {
		c := rhs[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == '|' {
			i++
			continue
		}
		switch c {
		case '(', '[', '{':
			groupStack = append(groupStack, c)
			i++
		case ')', ']', '}':
			if len(groupStack) == 0 {
				return nil, nil, fmt.Errorf("unmatched closing delimiter %q", c)
			}
			open := groupStack[len(groupStack)-1]
			groupStack = groupStack[:len(groupStack)-1]
			if (open == '(' && c != ')') || (open == '[' && c != ']') || (open == '{' && c != '}') {
				return nil, nil, fmt.Errorf("mismatched EBNF delimiter %q and %q", open, c)
			}
			i++
		case '"':
			end := i + 1
			for end < len(rhs) && rhs[end] != '"' {
				end++
			}
			if end >= len(rhs) {
				return nil, nil, fmt.Errorf("unterminated EBNF terminal string")
			}
			lit := rhs[i+1 : end]
			if lit == "" {
				return nil, nil, fmt.Errorf("empty EBNF terminal string")
			}
			if !termSeen[lit] {
				termSeen[lit] = true
				terminals = append(terminals, lit)
			}
			i = end + 1
		default:
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' {
				end := i + 1
				for end < len(rhs) && ((rhs[end] >= 'A' && rhs[end] <= 'Z') || (rhs[end] >= 'a' && rhs[end] <= 'z') || (rhs[end] >= '0' && rhs[end] <= '9') || rhs[end] == '_') {
					end++
				}
				name := rhs[i:end]
				if !ntSeen[name] {
					ntSeen[name] = true
					nonTerminals = append(nonTerminals, name)
				}
				i = end
			} else {
				return nil, nil, fmt.Errorf("unexpected character %q in EBNF", c)
			}
		}
	}
	if len(groupStack) > 0 {
		return nil, nil, fmt.Errorf("unclosed EBNF delimiter %q", groupStack[len(groupStack)-1])
	}
	return terminals, nonTerminals, nil
}

// ValidateNormativeGrammar parses NormativeEBNF and enforces structural integrity:
// - Every non-terminal is defined or lexical.
// - Every production is reachable from source_file.
// - Every quoted terminal maps to a defined token Kind (or SpecialGrammarTerminals).
func ValidateNormativeGrammar() ([]Production, error) {
	prods, err := ParseEBNF(NormativeEBNF)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]Production, len(prods))
	for _, p := range prods {
		byName[p.Name] = p
	}
	if _, ok := byName["source_file"]; !ok {
		return nil, fmt.Errorf("missing root production 'source_file'")
	}

	for _, p := range prods {
		for _, nt := range p.NonTerminal {
			if LexicalNonTerminals[nt] {
				continue
			}
			if _, ok := byName[nt]; !ok {
				return nil, fmt.Errorf("production %q references undefined non-terminal %q", p.Name, nt)
			}
		}
		for _, term := range p.Terminals {
			if SpecialGrammarTerminals[term] {
				continue
			}
			if _, ok := LookupTerminal(term); !ok {
				return nil, fmt.Errorf("production %q references terminal %q not registered in token table", p.Name, term)
			}
		}
	}

	// Verify full reachability from source_file.
	visited := map[string]bool{"source_file": true}
	queue := []string{"source_file"}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		p := byName[cur]
		for _, nt := range p.NonTerminal {
			if LexicalNonTerminals[nt] || visited[nt] {
				continue
			}
			visited[nt] = true
			queue = append(queue, nt)
		}
	}
	for _, p := range prods {
		if !visited[p.Name] {
			return nil, fmt.Errorf("production %q is unreachable from source_file", p.Name)
		}
	}

	return prods, nil
}
