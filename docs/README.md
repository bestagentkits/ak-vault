# ak-vault documentation

Start with the root [README](../README.md) and [AGENTS.md](../AGENTS.md). Use this
page to find the owner of a question.

| Question | Owner |
|---|---|
| Why opt-in zero-knowledge sync, and what was rejected? | [ADR 0001](./adr/0001-opt-in-zero-knowledge-sync.md) |
| Why a browser device, device relay and remote MCP, and what they cost the zero-knowledge boundary? | [ADR 0002](./adr/0002-browser-device-relay-and-remote-mcp.md) |
| How does an owner invite a new account to a shared vault (accepted; protocol in spec §3.15, Worker not built)? | [ADR 0003](./adr/0003-owner-signed-member-invitations.md) |
| How would a user without a browser device enter a secret for an AI (accepted; implementation in progress)? | [ADR 0004](./adr/0004-device-sealed-input-requests.md) |
| How can a user opt in to an emailed, client-encrypted recovery kit backup? | [ADR 0005](./adr/0005-client-encrypted-recovery-kit-email-backup.md) |
| How does a person answer a waiting agent's secret request from another device (proposed)? | [ADR 0006](./adr/0006-remote-access-approvals.md) |
| How does a cloud sandbox that is not a vault member get pre-approved secrets? | [ADR 0007](./adr/0007-sandbox-secret-leases.md) |
| Who issues tokens for a self-hosted vault, and how does a client pin it? | [ADR 0008](./adr/0008-self-hosted-vault.md) |
| Exact wire format, primitives, encodings, errors | [Protocol v1 spec](./protocol/v1/spec.md) (normative) |
| Who can attack what, and which test proves the defense? | [Threat model](./security/threat-model.md) |
| What the server can see; logging and retention rules | [Data classification](./security/data-classification.md) |
| How can a protected CI job use selected secrets without cloud access (CI bundle: format, threat model, rotation)? | [CI bundle](./ci-bundle.md) |
| Devices, rekey, recovery, compromise response | [Key lifecycle and recovery](./security/key-lifecycle-and-recovery.md) |
| What is live, preview and gated today, and the remote MCP plaintext boundary | [Status](./status.md) |
| What must be true before GA | [Release gates](./security/release-gates.md) |
| Which tests exercised each red-team scenario, and what they found | [Red-team evidence](./security/red-team-evidence.md) |
| How to run the real CLI on two devices against a local Worker (soak, latency, disclosure) | [Docker two-device e2e](../e2e/docker/README.md) |
| Incidents, kill switch, rollback, restore, key rotation | [Runbooks](./operations/runbooks.md) |
| How to run your own Worker with your own token issuer (JWKS URL or inline keys), or as its own issuer in standalone mode (preview; standalone needs an unreleased CLI) | [Self-host guide](./operations/self-host.md) |
| What it costs on Cloudflare | [Cost model](./operations/cost-model.md) |
| What the rollback, restore and kill-switch rehearsals and the cost run showed | [Rehearsal log](./operations/rehearsal-2026-10.md) |
| Landing page visual design | [Design guidelines](./design-guidelines.md) |
| How to review a change | [REVIEW.md](../REVIEW.md) |

Executable owners:

- Deterministic vectors: `protocol/v1/vectors/`
- TypeScript reference implementation: `packages/protocol/`
- Go implementation: `go/`
- Worker, Durable Object, limits and tests: `worker/src/`, `worker/test/`
- Two-device Docker e2e (real `ak`, fake ak-web, local Worker): `e2e/docker/`
- Platform log disclosure scan on a throwaway lab Worker: `worker/scripts/platform-log-scan/`
- Cost measurement on a lab Worker with the staging configuration: `worker/scripts/cost-measurement/`
- Landing page: `worker/public/`
- CI/CD: `.github/workflows/`

Work in progress and audit reports live under `plans/`; they are records, not
current authority.
