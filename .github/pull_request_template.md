## Summary
-

## Verification
- [ ] `make fmt-check` and `make vet` pass
- [ ] `make boundary-check` passes
- [ ] Relevant Go tests pass with `-race`
- [ ] `bun run lint` and `node --test tests/frontman/*.test.ts` pass (if JS/TS changed)
- [ ] No secrets, keys, `.env`, or compiled binaries (`.elrp`, `.elbc`, `bin/`) included

## Security Impact
- [ ] Does this change auth, signatures, SSRF, normalization, sandbox limits, or crypto? (If yes, explain briefly below.)
