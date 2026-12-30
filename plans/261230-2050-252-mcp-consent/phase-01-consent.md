# Recover use access without a reconnect loop

1. Reproduce the discovery challenge and read-only refusal in the Worker tests.
2. Update [MCP authentication](../../worker/src/mcp/mcp-auth.ts) and the response
   for a refused tool call. Preserve verification before body parsing, keep write
   out of default consent, and never authorize by client identity.
3. Align [the contract](../../docs/protocol/v1/spec.md#98-mcp-endpoint), the
   [runbook](../../docs/operations/runbooks.md#cloud-relay-sign-in-and-scope-recovery)
   and the staging metadata check. Run focused tests, type checks, vectors and
   both language suites. Obtain an isolated review.
4. Merge through green CI. Check staging, then the owner-gated production
   deployment and repeat the synthetic connector probe. An existing grant may
   need fresh consent. For a regression follow the
   [Worker rollback procedure](../../docs/operations/runbooks.md#worker-rollback).
