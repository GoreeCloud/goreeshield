# Signed-in Privacy Center

**Internal document revision:** rev.4

**Last edited:** 2026-12-27T05:43:48+00:00

Status: development. `goreeshield-web` puts the Privacy Center behind
GoreeCloud Identity sign-in, so each person sees and changes only their own
choices. The purposes are still made-up examples and no application follows
them. It is not deployed, and it has only been used with synthetic accounts.
It can also show [connections](connections.md) from GoreeCloud Relay, which is off
unless configured.

## How sign-in works

1. GoreeShield's own page offers **Sign in with Identity** and, below it, **Use
   another account**. It never asks for a password.
2. The server starts an authorization code request with PKCE, `state` and
   `nonce`, tied to this browser by a short-lived cookie. It asks for `openid`,
   `shield.choices.read` and `shield.choices.write`, and with Relay also for
   `relay.consents.read` and `relay.consents.write`. It does not ask for the
   person's profile or email.
3. Identity returns the browser to `/callback`. An attempt works once and only
   for ten minutes.
4. The server checks the ID token, then uses the access token for that person's
   own choices. If any check fails, nobody is signed in.

"Use another account" makes Identity ask again, and the server refuses an older
sign-in.

## The sign-in page

A lens lights the page and the shield blocks it. The words stand in the shield's
shadow, beside a photo, a message and a place that it hides. The light comes from
the right on a wide window and from above on a phone. The artwork is original,
uses the shapes and colors of the approved app icon, and is part of the page
(`web/src/welcome.jsx`), so nothing extra loads and nothing comes from another
site.

The same page covers a first visit, a sign-in that did not finish, signing out
and a service that does not answer. Someone who is already signed in goes
straight to their choices.

## What the browser gets

One random cookie: `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`. Tokens stay
in the server's memory and are never sent to the page, written to disk or
logged. The page stores nothing.

Each session also has a page token, which every change must send. If another tab
signs in as someone else, a page left open for the first person is refused
instead of changing the second person's choices.

The page shows the account name, so people who share a device can see whose
choices are open. Identity sends that name only if this app's registration
includes it, and it is kept in memory until the session ends. It never decides
anything: choices belong to Identity's permanent account ID.

## When a session ends

- **Sign out** ends it here and revokes its refresh token at Identity. The
  person may still be signed in to Identity, so the page links to Identity's own
  sign-out for shared devices.
- 15 minutes without use, 8 hours in total, or a server restart.
- Identity no longer accepts the account or its session.

If Identity cannot be reached, choices are shown as unavailable. The session is
kept, and nothing is assumed to be allowed.

## Settings

There are no defaults. The service stops if a required setting is missing, or if
any setting is unknown, repeated or unsafe. Run it with `goreeshield-web --config /absolute/settings.json`:

| Setting | Meaning |
| --- | --- |
| `public_url` | Exact HTTPS address people open, with no trailing slash |
| `listen` | One IP address and port, or a plain name that leads to exactly one address; never every address |
| `tls_certificate`, `tls_key` | TLS is always on; the key must be private to this account |
| `issuer` | Exact issuer of one Identity Space |
| `issuer_ca` | Optional certificate authority for Identity |
| `client_id`, `client_key_file` | This web app's Identity client and its private key |
| `api_key_file` | The `shield-api` client's private key, used to check tokens |
| `instance` | Name of this GoreeShield installation |
| `data_directory` | Private folder for choices |
| `assets` | Folder of the built page (`web/dist`) |
| `services` | Optional. Services that may [ask about a purpose](identity-connection.md#how-a-service-asks), for example `{"opensync-api": ["demo-app-sync"]}` |
| `deleters` | Optional. Programs that may ask [since when a purpose is off](identity-connection.md#how-a-program-learns-that-it-must-delete), for example `{"opensync-cleanup": ["demo-app-sync"]}` |
| `relay_url`, `relay_ca` | Optional. Where [GoreeCloud Relay](connections.md#turn-it-on) answers, and its certificate authority |

The two keys must be different, in files that only the service's account can read. Register
`<public_url>/callback` as the client's only redirect address, and include the
account name (`service_access.py person-client --account-name`). See
[GoreeCloud Identity connection](identity-connection.md) for the token rules.

## Keys

GoreeShield has no shared secret with Identity. It proves who it is with two
private keys, one for each of its Identity clients, following Identity's
[signing in with a key](https://github.com/GoreeCloud/identity/blob/main/docs/SERVICE-ACCESS-TOKENS.md#signing-in-with-a-key).
Make them on the machine that runs the service. The command prints only the
public half, which Identity needs:

```sh
go run github.com/GoreeCloud/identity/integrations/oidc/accesstoken/cmd/client-key new --out /etc/goreeshield/client.key
go run github.com/GoreeCloud/identity/integrations/oidc/accesstoken/cmd/client-key new --out /etc/goreeshield/api.key
```

**To replace a key:** make the new one, register old and new together, put the
new file in place and restart, then register only the new one. A restart signs
everyone out. If Identity no longer accepts a key, choices show as unavailable.

Leave the key files out of ordinary backups. If they are lost, make new ones.

## Running it on a server

The [server package](../deploy/README.md) runs it in a container beside Identity
and a web server, and is the way meant for GoreeCloud. The rest of this section is
for a machine without containers.

[`goreeshield-web.service`](../packaging/systemd/goreeshield-web.service) runs it
under its own `goreeshield` account with no other rights. It expects:

| Item | Place |
| --- | --- |
| Program | `/usr/local/bin/goreeshield-web`, built with `CGO_ENABLED=0` |
| Settings and keys | `/etc/goreeshield`, owned by `goreeshield`, mode `0700` |
| Choices | A folder inside `/var/lib/goreeshield` |

It tries again if Identity or its own address is unavailable. It stops, and does
not retry, if the settings or the choices folder need a person: exit code 78.

**Upgrade:** back up, stop, replace the program and the page, start. A restart
signs everyone out. To go back, put the previous program and page in place; the
stored choices are the same in both, with one exception: a version that does not
know a purpose cannot read the choices of someone who already decided about it. Restart it after renewing its certificate.

Every change is rehearsed on a disposable GitHub machine with made-up people:
install, backup while running, upgrade, new keys, a lost folder, a rolled-back disk,
restore, return to the previous version, and removal. That is not a rehearsal on
the real server.

## Backup and restore

Any tool can copy `data_directory` while the service runs. Keep the copy as
private as the original.

An old copy may hold a permission that was withdrawn later, so never put one
back by hand. Point `data_directory` at a new, empty folder and run:

```sh
goreeshield-web --config /absolute/settings.json --restore /absolute/backup
```

This keeps each person's history but turns every permission **off** until they
allow it again. This is not a withdrawal, so nothing is deleted because of it. For
someone who had already withdrawn, any [waiting time before deletion](identity-connection.md#how-a-program-learns-that-it-must-delete)
starts again, because they may have agreed after the backup was made. Tell everyone after a
restore, so that they can decide again. If any choices file in the backup is damaged, nothing is
restored. `instance` and `issuer` must be the same as before.

The service refuses to start on a folder that was copied or put back. It cannot
notice single files copied into the live folder, or a whole disk or virtual
machine rolled back to an earlier point. After either, stop the service, move the
folder aside and restore from it.

## Limits on requests

Each session may make 5 requests a second with short bursts of 20. Everyone who
is not signed in shares 20 a second with bursts of 100. At most 2,048 sessions
and 2,048 unfinished sign-ins are held.

## See it with made-up people

```sh
npm --prefix web ci --ignore-scripts && npm --prefix web run build
go run ./internal/web/demo "$PWD/web/dist"
```

Add `relay` at the end to see [connections](connections.md) too; `alex` has four.

This starts a made-up Identity server on this computer that lets you pick
`alex` or `blair`. The browser warns about its temporary certificate. Never use
the demo as a real service.

## Before real use

- Rehearse backup and restore on the real server.
- The founder's approval of a deployment. The app icon was approved on December 23, 2026.

One server process keeps all sessions, so running two copies is not supported.
