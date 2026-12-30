# Security Policy

Elenktis enforces fail-closed server-side security across the compiler, bytecode verifier, sandboxed VM, and Request Proxy runtime.

## Core Security Invariants

1. The Request Proxy independently validates every inbound request; Frontman is never trusted as a security authority.
2. No request reaches a backend service before normalization, authentication, signature verification, replay consumption, schema validation, authorization, limits, and hooks succeed.
3. Custom Elenktis hooks execute in a restricted VM sandbox with zero default capabilities and strict fuel, memory, stack, task, and deadline limits.
4. Backend destinations are statically registered; client input cannot select backend URLs, hosts, IPs, or ports.
5. Logs and public error envelopes redact secrets, bearer tokens, cookies, signatures, private keys, stack traces, and internal paths.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities. Use GitHub **Private Vulnerability Reporting** (under the repository's **Security** tab) and include a minimal reproduction, affected file/version, and impact. Allow maintainers time to investigate and release a fix before public disclosure.
