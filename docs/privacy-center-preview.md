# Privacy Center development preview

A Linux loopback demonstration of the Privacy Center. It is not a production service and has no sign-in. It uses the existing `choices.State` rules with the synthetic purposes in the registry. Each process starts with everything off, never opens the persistent choice store, and forgets everything on exit. It never starts real processing.

## Build and run

Requires Go 1.27.5 and Node 24.

```sh
cd web
npm ci --ignore-scripts
npm run build
cd ..
go run ./cmd/goreeshield-preview --assets web/dist
```

The command prints its address. The port is ephemeral unless `--port` is given. There is no option to listen beyond `127.0.0.1`.

## What it does

| View | Behavior |
| --- | --- |
| Choices | Shows each purpose, its notice and its terms. Allowing one requires a review; withdrawing takes one step. **Withdraw all** turns off every allowed purpose, or changes nothing if it cannot turn off all of them. |
| Activity | Lists the latest 50 decisions, newest first, and says how many were recorded in total. It is history only and cannot restore a permission. |
| About | Version, license, limits and support information. |

### Privacy Impact Preview

Before a purpose can be allowed, the server explains the change: the state before and after, the notice and its terms, which other purposes stay the same, and what does *not* happen. `internal/impact` produces the explanation by applying the real `Grant` or `Withdraw` transition to a private copy, so the explanation cannot differ from what would be recorded.

Each explanation has a SHA-256 digest. A grant must include the digest of the explanation that was reviewed, and the server recomputes it. If another choice was recorded in between, or the notice text differs, the grant is refused with `409` and must be reviewed again.

The digest is a change check. It is not a signature, an identity proof, or evidence that a person understood the notice. A withdrawal never needs an explanation.

## Local HTTP interface

All `POST` requests need the exact same-origin `Origin`, the session's `X-GoreeShield-Token` and `Content-Type: application/json`. Bodies are limited to 4 KiB; unknown, duplicate or case-variant fields and trailing data are refused. Every change names the revision it is based on.

| Request | Result |
| --- | --- |
| `GET /api/v1/session` | Says that this is the preview, so the page skips sign-in |
| `GET /api/v1/choices` | Current purposes, revision, token and activity |
| `POST /api/v1/impact` | An explanation and its digest. Records nothing |
| `POST /api/v1/choices` | Records one grant or withdrawal |
| `POST /api/v1/withdraw-all` | Withdraws every allowed purpose atomically |

This interface exists for the preview only and may change without notice.

## Security boundary

The server refuses other hosts, foreign origins, cross-site requests, non-loopback peers, query strings and unknown paths. Its Content Security Policy allows only its own scripts and styles.

The token protects against other websites. It is **not authentication**: another process or user on the same machine can read it, and so can a malicious browser extension. The asset directory is a trusted build input. Real use still requires verified Identity, enforcement by the application that owns the data, and separate review.

## Dependencies

React, Vite, Playwright and axe are pinned in `web/package-lock.json`. The published GoreeCloud UI 1.2.0 package (MIT) is stored in `web/vendor` with its release checksum. Only React, React DOM and GoreeCloud UI reach the built page. There are no remote fonts, scripts or telemetry.

The `moss` accent comes from GoreeCloud UI. The founder approved the green as part of GoreeShield's look on December 22, 2026.

The browser icon and the icon in the page header are the official app icon, “Cover the lens”, which the founder approved on December 23, 2026. `web/src/icon.svg` is a byte-for-byte copy of [`products/goreeshield/app-icon.svg`](https://github.com/GoreeCloud/brand-assets/tree/main/products/goreeshield) in brand-assets, and a test checks its SHA-256.

## Verification boundary

CI runs the Go race, vet and build checks, and runs the page against the real server in Chromium, Firefox and a phone-sized viewport. Those runs include automated accessibility rules in light and dark appearance.

Not covered: screen readers and other assistive technology, physical devices, Safari, packaging, an installed service, and any connection to a real application.
