# Elenktis Compiler Architecture

The compiler (`compiler/`) compiles `.elen` source files deterministically into verified `.elbc` (application bytecode) or `.elrp` (Request Proxy + hook bytecode) artifacts. It has **zero external dependencies** and never imports `proxy/`.

---

## 1. Pipeline Stages

1. **`source/`** — File registry, line/column spans, bounded `DiagnosticBag`, structured notes and help hints.
2. **`token/`** — Token kinds, keywords (including Request Proxy DSL keywords), and lexer limits.
3. **`lexer/`** — Strict UTF-8 tokenizer with duration (`500ms`, `60s`) and byte-size (`16KB`, `2MB`) literals.
4. **`ast/`** — Typed syntax tree covering declarations, expressions, statements, types, and proxy/policy blocks.
5. **`parser/`** — Recursive-descent parser (`parser/proxy.go` handles `backend`, `proxy`, `limits`, `request`, `replay_protection`, `authorize`, `hook`, and all 17 policy blocks).
6. **`resolver/`** — Loads `.elen` units, resolves module imports, checks symbol visibility (`pub`) and duplicate declarations.
7. **`semantic/`** — Validates language rules plus proxy invariants (`proxy.go`, `proxy_request.go`, `proxy_policies.go`, `proxy_policy_rules.go`).
8. **`types/`** — Static type inference and checking (strict integer widths, optionals, unions, generics, `where` & `authorize` purity).
9. **`ownership/`** — Move tracking, shared/exclusive borrow checking, and async/spawn escape analysis.
10. **`hir/`** — High-level IR lowering.
11. **`mir/`** — Mid-level CFG IR lowering.
12. **`optimize/`** — Deterministic optimization passes.
13. **`bytecode/`** — Emits typed bytecode modules (`opcodes.go`, `encode_stmt.go`, `proxy_manifest.go`, `proxy_policies.go`).
14. **`verifier/`** — Verifies bytecode stack safety, jump targets, types, and module integrity before emission.
15. **`artifact/`** — Encodes/decodes `.elbc` and `.elrp` binary artifacts with SHA-512 digests and optional ML-DSA-65 publisher signatures.

---

## 2. Package Boundary Rule

`tests/integration/architecture_test.go` enforces strict layering:
- `compiler/` must **never** import `proxy/`.
- All proxy blueprint validation and runtime execution happen inside `proxy/`, consuming only serialized manifest JSON from `.elrp` artifacts.

---

## 3. VM Execution Quotas (`vm/limits/limits.go`)

| Limit | `DefaultQuotas()` | `HookSandboxQuotas()` |
| :--- | :--- | :--- |
| `MaxFuel` | `1,000,000` | `50,000` |
| `MaxCallDepth` | `256` | `32` |
| `MaxStackSlots` | `4,096` | `512` |
| `MaxHeapObjects` | `65,536` | `2,048` |
| `MaxHeapBytes` | `32 MiB` | `2 MiB` |
| `MaxArenaBytes` | `16 MiB` | `1 MiB` |
| `MaxOpenArenas` | `64` | `8` |
| `MaxTasks` | `256` | `8` |
| `MaxWorkers` | `32` | `4` |
| `MaxTimers` | `4,096` | `64` |
| `MaxChannelCapacity` | `4,096` | `64` |
| `YieldInterval` | `256` | `128` |
| `Deadline` | `5s` | `50ms` |
