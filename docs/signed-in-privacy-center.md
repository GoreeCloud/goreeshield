# Signed-in Privacy Center

Status: development. `goreeshield-web` puts the Privacy Center behind
GoreeCloud Identity sign-in, so each person sees and changes only their own
choices. The purposes are still made-up examples and no application follows
them. It is not deployed, and it has only been used with synthetic accounts.

## How sign-in works

1. The page offers **Sign in with Identity** and **Use another account**.
2. The server starts an authorization code request with PKCE, `state` and
   `nonce`, tied to this browser by a short-lived cookie. It asks for `openid`,
   `shield.choices.read` and `shield.choices.write`, and nothing about the
   person's name or email.
3. Identity returns the browser to `/callback`. An attempt works once and only
   for ten minutes.
4. The server checks the ID token, then uses the access token for that person's
   own choices. If any check fails, nobody is signed in.

"Use another account" makes Identity ask again, and the server refuses an older
sign-in.

## What the browser gets

One random cookie: `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`. Tokens stay
in the server's memory and are never sent to the page, written to disk or
logged. The page stores nothing.

Each session also has a page token, which every change must send. If another tab
signs in as someone else, a page left open for the first person is refused
instead of changing the second person's choices.

## When a session ends

- **Sign out** ends it here and revokes its refresh token at Identity. The
  person may still be signed in to Identity, so the page links to Identity's own
  sign-out for shared devices.
- 15 minutes without use, 8 hours in total, or a server restart.
- Identity no longer accepts the account or its session.

If Identity cannot be reached, choices are shown as unavailable. The session is
kept, and nothing is assumed to be allowed.

## Settings

There are no defaults. The service stops if a setting is missing, unknown,
repeated or unsafe. Run it with `goreeshield-web --config /absolute/settings.json`:

| Setting | Meaning |
| --- | --- |
| `public_url` | Exact HTTPS address people open, with no trailing slash |
| `listen` | One IP address and port; never every address |
| `tls_certificate`, `tls_key` | TLS is always on; the key must be private to this account |
| `issuer` | Exact issuer of one Identity Space |
| `issuer_ca` | Optional certificate authority for Identity |
| `client_id`, `client_secret_file` | This web app's confidential Identity client |
| `api_secret_file` | The `shield-api` client's secret, used to check tokens |
| `instance` | Name of this GoreeShield installation |
| `data_directory` | Private folder for choices |
| `assets` | Folder of the built page (`web/dist`) |

Secrets are read from files that only the service's account can read. Register
`<public_url>/callback` as the client's only redirect address. See
[GoreeCloud Identity connection](identity-connection.md) for the token rules.

## Limits on requests

Each session may make 5 requests a second with short bursts of 20. Everyone who
is not signed in shares 20 a second with bursts of 100. At most 2,048 sessions
and 2,048 unfinished sign-ins are held.

## See it with made-up people

```sh
npm --prefix web ci --ignore-scripts && npm --prefix web run build
go run ./internal/web/demo "$PWD/web/dist"
```

This starts a made-up Identity server on this computer that lets you pick
`alex` or `blair`. The browser warns about its temporary certificate. Never use
the demo as a real service.

## Before real use

- Run it against GoreeCloud Identity's real engine, not only the test issuer.
- Test backup and restore. **Do not put back an old copy of the data folder**:
  that would bring back a permission withdrawn after the copy was made.
- Replace the shared client secret with a signed client assertion.
- Show whose account is signed in. That needs the person's name from Identity,
  which this service does not ask for today.
- Approved app icon, and the founder's approval of a deployment.

One server process keeps all sessions, so running two copies is not supported.
