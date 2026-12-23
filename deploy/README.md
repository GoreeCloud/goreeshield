# Run GoreeShield on your own server

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-23T21:53:18+00:00 |
| Status | Rehearsed only with made-up people and a made-up Identity; not deployed; not a release |
| Owning source | GoreeCloud/goreeshield/deploy/README.md |

This package runs the [signed-in Privacy Center](../docs/signed-in-privacy-center.md) for a family on one Linux machine, next to GoreeCloud Identity and a Caddy web server.

**The privacy choices are still made-up examples, and no app follows them yet.** Deploying it needs its own approval. Use your own server, host name and Identity; nothing here leads to anyone else's.

## What runs where

| Part | How it runs |
| --- | --- |
| GoreeShield | One container with the program and its page, and nothing else. Read-only, without extra rights, a published port or a way to the internet |
| Your web server | Yours already. It holds the public certificate and passes visitors on over a private network, encrypted |
| Identity | Yours already. GoreeShield reaches it over Identity's private network for services, under its normal name |

- **People need no VPN or extra app.** They open the host name and sign in with Identity.
- **GoreeShield listens only toward the web server.** Other services on Identity's network cannot reach it.
- **It has no password and no shared secret.** It proves who it is to Identity with two keys that it made itself. They never leave the machine.
- **The service address for apps is closed** in the web server's part, until a first app is connected.
- Whoever controls the server's account can read everyone's choices. Protect that login accordingly.

## Install

You need Linux with Python 3.11 or newer, OpenSSL, Docker Compose, Identity's own [server package](https://github.com/GoreeCloud/identity/blob/main/deploy/README.md) with its services network connected, and two things built from this repository:

```sh
npm --prefix web ci --ignore-scripts && npm --prefix web run build
CGO_ENABLED=0 go build -trimpath -o goreeshield-web ./cmd/goreeshield-web
```

```sh
python3 deploy/goreeshield.py install --host shield.example.org \
  --issuer https://identity.example.org/realms/personal \
  --program goreeshield-web --page web/dist
```

`install` starts nothing. Everything is in `~/.local/share/goreecloud/goreeshield`, readable only by your account. Then, in this order:

1. **Tell Identity about GoreeShield.** This is a reviewed step of its own. Identity's `integrations/oidc/service_access.py` writes the records, with the two files in `for-identity`:

   ```sh
   python3 service_access.py scope --scope shield.choices.read
   python3 service_access.py scope --scope shield.choices.write
   python3 service_access.py api --service shield --public-keys shield-api.json
   python3 service_access.py person-client --client-id shield-web --kind web --account-name \
     --redirect-uri https://shield.example.org/callback \
     --scope shield.choices.read --scope shield.choices.write --public-keys shield-web.json
   ```

2. Run `python3 ~/.local/share/goreecloud/goreeshield/goreeshield.py start`. All later commands use this copy too.
3. Connect the web server: `docker network connect goreecloud-goreeshield-ingress WEB-SERVER`
4. Run `check`.
5. Make the host name lead to the server's public address.
6. Add `for-web-server.caddy` to the web server's Caddyfile, check the file, and reload it. **This opens GoreeShield to the internet.**
7. Sign in once yourself. Only that shows that Identity accepts both keys.

## Commands

| Command | What it does |
| --- | --- |
| `check` | Looks for problems, and shows the version, the last backup and how many people made choices |
| `backup` | Saves everyone's choices while it runs. Keeps the last 14 |
| `restore FOLDER` | Brings a backup back **with every permission off** |
| `upgrade` | Backs up and changes to another version. If the new one does not start, the version from before comes back by itself |
| `go-back` | Returns to the version before the last upgrade. Run it again to undo that |
| `new-keys`, then `use-new-keys` | Replaces both keys. Identity must know the new ones in between |
| `stop` / `start` | Stops and starts without losing anything. Everyone signs in again |
| `remove --confirm HOST` | Makes a last backup, then deletes everything except the backups |

Run `upgrade` from the `deploy` folder of the new version, with `--program` and `--page`. It says when the web server needs a new part.

## Back up and restore

`backup` writes to `~/.local/share/goreecloud/goreeshield-backups`. The files say who allowed what, by Identity's account numbers. Copy them only into encrypted backups. Nothing schedules or copies them yet. The keys are left out on purpose: if they are lost, `install` makes new ones.

**Never put choices back by hand.** An old copy can hold a permission that somebody withdrew later, so GoreeShield refuses to start on one. `restore` turns everything off and keeps the history. The choices from before stay on the machine until you delete them.

After a total loss, install again with the same host name and issuer, tell Identity about the new keys, start, and restore.

## Rehearse

`rehearse.py` walks through all of this with made-up people, a made-up Identity and the Caddy version that GoreeCloud runs. It includes wrong input, a crash, a restart of Docker, Identity being away, a broken version, a copy put back by hand, a damaged backup and a total loss. GitHub runs it for every change. It also runs on a machine with Docker and no GoreeShield; only the restart of Docker is left out there.

## Not covered yet

- **The real Identity server and a public certificate.** Sign-in with the real engine is tested separately, without this package.
- **Real devices, and a restart of a whole machine.**
- **Connecting an app that asks about a choice.** The web server's part and Identity's records need a reviewed change for that.
- **Encrypted storage.** Choices are plain files that only the server's account can read.
- **An upgrade between two different programs.** The rehearsal changes the page and the package files, because this is the first version that the package can run.
- A whole machine rolled back to an earlier day is not noticed. Restore from a backup after that.
