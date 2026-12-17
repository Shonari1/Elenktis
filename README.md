# Elenktis

Elenktis is a general-purpose, statically typed programming language and programmable Request Proxy (RP) platform implemented in Go.

## Layout

- `cmd/elen/` — `elen` CLI entrypoint
- `compiler/` — lexer, parser, AST, resolver, type checker, ownership checker, HIR/MIR, bytecode compiler, verifier, and `.elbc`/`.elrp` artifact builder
- `vm/` — typed bytecode VM, frames, memory/arenas, bounded scheduler, capabilities, host interface, limits, and debug support
- `runtime/` — execution context, error model, resource management, concurrency runtime, and telemetry
- `stdlib/` — Elenktis standard library implementations
- `proxy/` — Request Proxy server runtime (normalization, routing, auth, RFC 9421 signatures, replay store, validation, authorization, rate limits, hook sandbox, egress safety)
- `frontman/` — TypeScript/JavaScript Frontman SDK and generator
- `tools/` — formatter, linter, test runner, and doc generator
- `tests/` — conformance, security, fuzz, and integration test suites

## Baseline Commands

```bash
make check       # format check, go vet, dependency boundary check, race tests, CLI build
make build       # build bin/elen
make test-race   # run Go test suite with -race
make fmt-check   # verify canonical gofmt formatting
```
