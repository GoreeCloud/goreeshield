# GoreeShield

**Know what you share. Choose what stays private.**

**GoreeCloud's privacy controls, privacy protection, and data-governance platform.**

> **Status:** Founder-designated privacy platform and one of the six Mandatory Integrated Platform Systems (MIPS). This repository contains a synthetic Linux prototype and a local Privacy Center preview. Neither controls real applications or personal data. No integration, installation or production deployment has been verified.

## Purpose

GoreeShield is intended to help people understand, limit, and control how their personal information is collected, processed, stored, retained, accessed, and shared across GoreeCloud applications and authorized integrations.

Its focus is **privacy**, not cybersecurity. Privacy-by-default practices and meaningful user choice should guide its design. A service must continue to meet applicable privacy requirements even if GoreeShield is unavailable or has not yet been integrated.

## Intended capabilities

The following are **areas for product design and validation**, not claims of completed functionality or final API contracts:

- **Privacy preferences and controls:** Clear, granular choices about optional data collection, processing, visibility, and sharing.
- **Consent and transparency:** Understandable privacy notices, consent records where appropriate, withdrawal controls, and explainable privacy decisions.
- **Data minimization and purpose limitation:** Collect and use only data needed for a specified, authorized purpose.
- **Tracking and third-party data controls:** Give users appropriate visibility and choices concerning analytics, trackers, third-party disclosures, and connected services.
- **Retention and lifecycle controls:** Support defined retention periods and governed deletion, export, and portability workflows through data-owning services.
- **Sharing and disclosure management:** Control which recipients, services, or integrations can receive particular categories of personal information.
- **Privacy policy coordination:** Provide well-defined privacy rules and decision interfaces for participating products, while those products remain responsible for enforcing their own data handling.
- **Privacy accountability:** Provide proportionate, privacy-preserving records of consent, processing purposes, data flows, and policy decisions without excessive logging of sensitive content.

These capabilities require individual requirements, ownership decisions, accessible user experiences, tests, and evidence before being described as implemented.

## Responsibility boundaries

| Platform | Distinct responsibility |
| --- | --- |
| **GoreeShield** | Privacy controls, privacy preferences, consent, data minimization, retention, disclosure, and personal-data governance |
| **Wardveil** | Cybersecurity, threat detection, malware and vulnerability scanning, network/application defense, security monitoring, and incident response |
| **GoreeCloud Identity** | Identity, authentication, and identity-related integration |
| **GoreeCloud Mesh** | Authorized interoperability, API/MCP connections, data exchange, and orchestration; it must respect applicable privacy controls |
| **GoreeCloud UI** | Shared design system and accessible interaction patterns |

GoreeShield **does not own general cybersecurity or protective threat-defense functions**. Those belong to Wardveil. Security safeguards remain important to privacy, but that overlap does not make GoreeShield a malware scanner, firewall, intrusion detection system, or incident-response service.

GoreeShield also does not replace each application's duty to protect data, implement its own authorized operations, or honor user preferences. It may coordinate privacy decisions through approved interfaces when those are specified and verified.

## Current engineering status and release boundary

This source tree includes the Linux-local synthetic Choices prototype: a read-only same-user Unix socket service, explicit consent decisions, scoped instance/tenant/subject fixtures, source-owned synthetic outcome reconciliation and Privacy Decision Receipts. It is not a production service or authenticated real-product integration. The source ancestry retains the existing draft-chain work through [#55](https://github.com/GoreeCloud/goreeshield/pull/55); separate feature branches retain their own review boundaries.

Promotion must preserve **GoreeShield's privacy responsibility**, distinct from Wardveil cybersecurity. Review each dependent draft and its exact-head CI before merging. Verify, on an authorized target, authenticated tenant/subject binding, default-deny purpose-specific consent, withdrawal reaching each source-owning processor, privacy-minimized outcome receipts, strict file ownership and path-race controls, corruption and rollback detection, operational recovery, and controlled integration with GoreeCloud Identity and Mesh. Maintain the [privacy architecture issue #3](https://github.com/GoreeCloud/goreeshield/issues/3), [native MVP issue #4](https://github.com/GoreeCloud/goreeshield/issues/4), and [Choices issue #5](https://github.com/GoreeCloud/goreeshield/issues/5) until their individual acceptance criteria are independently verified.

A unit test, a reviewable draft, a README, or a passing CI check does not establish real personal-information processing, production protection, an installed native application, a released service, or completed user privacy rights.

## Governance and integration

GoreeShield is one of GoreeCloud's six Mandatory Integrated Platform Systems (MIPS): GoreeCloud UI, GoreeCloud Mesh, GoreeCloud Identity, Open Sync, Wardveil and GoreeShield. Open Sync joined the mandatory roster on December 8, 2026. Its applicable application-state synchronization must respect consent, minimization, revocation and retention boundaries; it does not replace GoreeShield's privacy authority. Applicable GoreeCloud products must assess and verify their GoreeShield integration, or document a defensible non-applicability rationale, before satisfying the MIPS prerequisite for **Anchor** release eligibility.

The governing requirements and documentation authority reside in the authorized GoreeCloud OpenCloud records. This repository is the GoreeShield product source; proposals here are not proof of deployed capabilities or automatically approved platform contracts.

## Development planning documents

The [original foundation vision](docs/vision.md), [feature-family exploration](docs/feature-families.md), [architecture](docs/architecture.md), [privacy requirements](docs/privacy-model.md), and [roadmap](docs/roadmap.md) are historical October 25 design drafts. They are retained as provenance, not current approval or evidence of implemented capabilities. Current governance, licensing, the six-platform MIPS roster, and the [promotion gates](docs/promotion-gates.md) take precedence. The current planned modules are Privacy Center, Choices, Exposure, Tracker Defense, Footprint, Disclosure, Receipts, Lifecycle, and Privacy Intelligence. These are development areas, not separate products or deployed features. Keep the existing implementation chain under dependency-ordered review.

## Linux development prototype

See [local service](docs/local-service.md), [threat model](docs/threat-model.md), [instance-bound consent](docs/instance-bound-consent.md), and [Privacy Decision Receipt](docs/privacy-decision-receipt.md). The service has no remote listener or real-data processing endpoint. An approved operator must independently configure any future deployment; no bundled owner endpoint or credential.

The [Privacy Center preview](docs/privacy-center-preview.md) is a browser page for trying the choices with made-up purposes. It explains each change before recording it, withdraws in one step, and keeps a session history. It listens only on `127.0.0.1` and forgets everything when it stops.

The [connection to GoreeCloud Identity](docs/identity-connection.md) verifies a signed-in person and limits them to their own choices. It is tested code with no real issuer or account configured.

The [signed-in Privacy Center](docs/signed-in-privacy-center.md) puts the page behind **Sign in with Identity**. It is in development, uses made-up purposes and is not deployed. The [server package](deploy/README.md) installs and looks after it on one machine.

[Connections](docs/connections.md) let a person see, allow and withdraw what their apps may send through [GoreeCloud Relay](https://github.com/GoreeCloud/relay). They are off unless configured and have only been used with made-up people.

Run the development checks with Go 1.27.5: `go test -race ./...`, `go vet ./...`, and `GOOS=linux GOARCH=amd64 go build ./cmd/...`. The preview guide covers the browser tests. These checks do not establish installation, runtime integration or release acceptance.

## Verification standard

Before claiming a privacy capability is functional, verify its implementation and representative behavior, including correct allowed/denied data flows, consent and preference changes, service-side enforcement, failure handling, accessibility, and appropriate privacy-preserving audit evidence.

Do not treat a README, mock UI, placeholder API, or future integration plan as an operational privacy feature.

## License

The GoreeCloud-controlled source and documentation currently contained in this repository are provided under the [Apache License, Version 2.0](LICENSE). The experimental Choices code remains subject to dependency, provenance, contributor-rights and acceptance review before release. Any future third-party code, licensed content, data, icons, fonts or dependencies retain their separate applicable licenses and notices.
