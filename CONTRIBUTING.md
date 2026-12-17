# Contributing to Elenktis

## Engineering Conventions

- **Formatting:** Run `make fmt` (`gofmt`) before committing. CI enforces `make fmt-check`.
- **Static Checks & Tests:** Run `make check` (`go vet ./...`, package dependency boundary verification, `go test -race ./...`, and `go build ./cmd/elen`).
- **Package Boundaries:**
  - `compiler/*` must never import `proxy/*`.
  - `proxy/*` may import `vm/*` interfaces and `runtime/*`, but must never import `compiler/*` internals.
  - Security-critical code must fail closed and avoid mocks, TODOs, or permissive fallbacks.
- **Stage Discipline:** Follow the 16-stage implementation sequence (`docs/PROGRESS.md`), completing unit, negative, and race/fuzz tests at each gate.
