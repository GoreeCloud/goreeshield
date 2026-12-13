# Instance-bound consent fixture

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| Last edited | 2026-12-09T09:39:32-06:00 |
| Status | Synthetic Linux development only |

Reuse the existing Choices store, trusted-verifier boundary and locked revision checks. Independent instance/tenant/subject namespaces derive distinct local file paths. A fixed host-selected instance and exact trusted Identity claim are mandatory. Legacy tenant/subject-only consent is never imported or accepted, and instance-bound claims cannot be downgraded to legacy authorization. The demonstration local-metrics purpose is the only allowed purpose; no processing is performed. Missing, stale, withdrawn or foreign consent denies. No live data, network, new credential store, or real token verifier.

The namespace digest is not encryption, authenticated provenance or OS isolation. A same-owner copy of stored records, stale backup, or dishonest verifier cannot be detected solely by this fixture. Real integration requires independently authenticated instance enrollment, owner-side state integrity and freshness, source-side atomic consent enforcement, recovery fences, purpose/recipient/retention notice binding, and explicit fresh opt-in. Never infer consent for a different deployment or automatically migrate a legacy record. The old development gates remain synthetic and must not be exposed as real authorization.

Run `go test -race ./internal/scoped ./internal/authz` or existing Linux Go CI. Tests use disposable private directories, identical tenant/subject identifiers across two fictional instances, legacy refusal, independent withdrawal, cancellation and downgrade rejection.
