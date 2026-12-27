# Connections

**Internal document revision:** rev.1

**Last edited:** 2026-12-27T05:43:48+00:00

Status: development. The Privacy Center can show what a person's apps may send to
other places through [GoreeCloud Relay](https://github.com/GoreeCloud/relay), and
let them allow or withdraw it. It is **off unless configured**. It is not deployed,
it is not registered at a real Identity, and it has only been used with made-up
people and places.

## What a person can do

| Place | What it does |
| --- | --- |
| **Connections** | Lists each connection: the app, the place, what is sent and whether it is allowed |
| **Review** | Shows what, where, when and how long it is kept, before anything can be allowed |
| **Withdraw** | One step. **Withdraw all** ends everything at once |
| **Activity** | Shows choices and connections together, newest first |

- **Nothing is sent until the person allows it.** An operator can suggest or pause a connection, and never allow one here.
- **If the place, the content or the description changes, the permission ends** and the person is asked again.
- A connection without a description can be withdrawn, not allowed.
- The line between app and place moves once when a permission takes effect. It does not move for people who ask for less movement.
- "Allowed on the server, not by you" in Activity means that someone changed the database directly. Ask the person who runs the server.

## Who decides

Relay keeps the permission and enforces it. GoreeShield stores nothing about
connections: each page asks Relay for its current state. If Relay does not answer,
the page says so, and what was allowed earlier may still be sent. Purposes under
**Choices** keep working. Only Identity can end a session: if Relay refuses a person,
GoreeShield asks Identity before it signs them out.

The contract is Relay's
[management guide](https://github.com/GoreeCloud/relay/blob/main/docs/MANAGEMENT.md).
Allowing sends the exact version that the person read. If it changed meanwhile,
Relay refuses and the page shows the new version.

## Tokens

The person signs in once. GoreeShield then asks Identity for two separate access
tokens with the same refresh token:

| Token | Accepted by | Scopes |
| --- | --- | --- |
| Choices | `shield-api` | `shield.choices.read`, `shield.choices.write` |
| Connections | `relay-api` | `relay.consents.read`, `relay.consents.write` |

Neither service receives a token that the other would accept. The founder approved
the Relay names on December 26, 2026. Relay checks each token with Identity itself.
Tokens never reach the browser.

## Turn it on

Two settings of [`goreeshield-web`](signed-in-privacy-center.md#settings):

| Setting | Meaning |
| --- | --- |
| `relay_url` | Exact HTTPS address of Relay's consent API, with no path |
| `relay_ca` | Optional certificate authority for that address |

At Identity, the web app's client also needs both `relay.consents.*` scopes as
optional scopes. In Relay, list that client under `consent_api.identity.apps`.
Relay needs schema version 4. The [server package](../deploy/README.md) does not
offer these settings yet.

With `relay_url` set, sign-in asks for the Relay scopes, so register them first.
Without it, the page has no Connections tab and asks for nothing more. To turn it
off again, remove the settings and restart; permissions stay in Relay.

## Tests

`internal/relay/relaytest` is a made-up Relay for the page tests and the demo:

```sh
go run ./internal/web/demo "$PWD/web/dist" relay
```

`TestWithTheRealRelay` runs Relay's own program with a disposable PostgreSQL and a
made-up Identity. It is skipped unless `GOREESHIELD_RELAY_SOURCE` (a checkout),
`GOREESHIELD_RELAY_PROGRAM` (built from it) and `GOREESHIELD_RELAY_POSTGRES` (a
pinned `postgres@sha256:` image) are set. `TestWithTheRealRelayAndIdentity` adds the
engine behind GoreeCloud Identity from `GOREESHIELD_IDENTITY_IMAGE`, with real
sign-ins and the records that Identity's own generator prints. GitHub runs both for
every change.

## Limits

- One Relay and one tenant for each GoreeShield.
- Up to 500 connections for each person. With more, the page shows none of them rather than a part.
- Activity shows the latest 100 connection events. Relay keeps them for one year.
- App icons are shown for Photos, Clock, Memos and Contacts. Others get a plain sign.
