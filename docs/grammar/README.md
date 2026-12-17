# Elenktis 1.0 Grammar and Lexical Specification

This directory contains the normative EBNF grammar for Elenktis 1.0 (`elenktis.ebnf`), matching Section 1.3 of the Elenktis Specification.

## Source File Rules

- UTF-8 source encoding; invalid UTF-8 is rejected.
- Exactly one `module <qualified_name>` declaration as the first non-comment declaration.
- Newlines terminate simple statements unless continued inside `()`, `[]`, `{}` or after a trailing continuation operator.
- Optional `;` statement terminators are accepted.
- Identifiers match `[A-Za-z_][A-Za-z0-9_]*`.

## Operator Precedence (Highest to Lowest)

1. Postfix: `()`, `.`, `[]`, `?`
2. Unary: `!`, `-`, `+`, `&`, `&mut`, `*`, `await`
3. Multiplicative: `*`, `/`, `%`
4. Additive: `+`, `-`
5. Comparison: `<`, `<=`, `>`, `>=` (non-chaining)
6. Equality: `==`, `!=` (non-chaining)
7. Logical AND: `&&`
8. Logical OR: `||`

Assignment (`=`, `+=`, `-=`, `*=`, `/=`, `%=`) is a statement, not an expression.
