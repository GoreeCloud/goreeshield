#!/usr/bin/env python3
"""Rehearse the package with made-up people and a made-up Identity.

It installs into a throwaway home folder and removes everything again. Its
container names are the real ones, so it refuses to run beside a real installation.
"""
import argparse
from html.parser import HTMLParser
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

HERE = Path(__file__).resolve().parent
# The web server in the version that GoreeCloud runs.
CADDY = "docker.io/library/caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b"
HOST, PEER = "shield.example.org", "example.com"
ISSUER = f"https://{PEER}:8443/realms/personal"
SHIELD, INGRESS = "goreecloud-goreeshield-web-1", "goreecloud-goreeshield-ingress"
WEB, IDENTITY, FAMILY, TOKENS = "shield-rehearsal-web", "shield-rehearsal-identity", "shield-rehearsal-family", "shield-rehearsal-tokens"
LOCAL, REMOTE = "demo-local-metrics", "demo-remote-assistance"
PEOPLE = {"alex": "11111111-aaaa-4aaa-8aaa-111111111111", "blair": "22222222-bbbb-4bbb-8bbb-222222222222"}


def passed(text):
    print("PASS " + text, flush=True)


def docker(*args, check=True):
    done = subprocess.run(["docker", *map(str, args)], capture_output=True, text=True, timeout=300)
    assert not check or done.returncode == 0, (args, done.stderr[-900:])
    return done.stdout.strip()


def everything(name):
    done = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
    return done.stdout + done.stderr


def address(name, network):
    return docker("inspect", name, "--format", '{{(index .NetworkSettings.Networks "' + network + '").IPAddress}}')


def surroundings():
    return {"containers": sorted(docker("ps", "-a", "--format", "{{.Names}}").split()), "networks": sorted(docker("network", "ls", "--format", "{{.Name}}").split()),
            "images": sorted(set(docker("images", "--format", "{{.Repository}}:{{.Tag}}", "--filter", "reference=goreecloud-goreeshield").split()))}


class Links(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.found, self.here = {}, None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.here = dict(attrs).get("href") if tag == "a" else self.here

    def handle_data(self, data):
        if self.here:
            self.found[data.strip()] = self.here
            self.here = None


class Browser:
    """One person's browser, as far as cookies and redirects go."""

    def __init__(self, rehearsal):
        self.r, self.cookies, self.token = rehearsal, {HOST: {}, PEER: {}}, ""

    def ask(self, url, method="GET", body=None):
        at = urllib.parse.urlsplit(url)
        there, trust, port = (self.r.web, self.r.trust, 443) if at.hostname == HOST else (self.r.identity, self.r.identity_trust, 8443)
        line = http.client.HTTPSConnection(at.hostname, port, context=trust, timeout=60)
        line._create_connection = lambda *_, **__: socket.create_connection((there, port), 60)
        jar = self.cookies[at.hostname]
        headers = {"Host": at.netloc}
        if jar:
            headers["Cookie"] = "; ".join(f"{n}={v}" for n, v in jar.items())
        if body is not None:
            headers |= {"Content-Type": "application/json", "Origin": "https://" + HOST, "X-GoreeShield-Token": self.token}
        try:
            line.request(method, at.path + ("?" + at.query if at.query else ""), body=None if body is None else json.dumps(body), headers=headers)
            answer = line.getresponse()
            text = answer.read().decode()
        finally:
            line.close()
        for given in answer.headers.get_all("Set-Cookie") or []:
            name, _, value = given.split(";")[0].partition("=")
            jar.pop(name, None)
            if value:
                jar[name] = value
        return answer.status, answer.headers, text

    def page(self, path="/"):
        return self.ask(f"https://{HOST}{path}")

    def api(self, path, body=None, expected=200):
        status, _, text = self.ask(f"https://{HOST}/api/v1/{path}", "GET" if body is None else "POST", body)
        assert status == expected, (path, status, text)
        return json.loads(text) if status == 200 else text

    def try_to_sign_in(self, name):
        """Go through the made-up Identity and back. Returns where GoreeShield leads then."""
        self.token = self.api("session")["token"]
        status, headers, text = self.ask(self.api("sign-in", {"another_account": False})["next"])
        if status == 200:  # Identity asks who it is, unless this browser is still signed in there.
            status, headers, _ = self.ask(f"{ISSUER}/auth{Links(text).found['Continue as ' + name]}")
        assert status == 302 and headers["Location"].startswith(f"https://{HOST}/callback?"), (status, headers["Location"])
        self.back = headers["Location"]
        status, headers, _ = self.ask(self.back)
        assert status == 303, status
        return headers["Location"]

    def sign_in(self, name):
        where = self.try_to_sign_in(name)
        session = self.api("session")
        assert (where, session["mode"], session.get("account")) == ("/", "signed-in", name), (where, session)
        self.token = session["token"]
        return self

    def choices(self):
        return self.api("choices")

    def allowed(self):
        return sorted(p["id"] for p in self.choices()["purposes"] if p["allowed"])

    def choose(self, purpose, grant):
        now = self.choices()
        notice = next(p["notice_version"] for p in now["purposes"] if p["id"] == purpose)
        wish = {"purpose": purpose, "notice_version": notice, "grant": grant, "acknowledged": grant, "revision": now["revision"]}
        if grant:
            wish["impact"] = self.api("impact", {"purpose": purpose, "grant": True, "revision": now["revision"]})["digest"]
        self.api("choices", wish)


class Rehearsal:
    def __init__(self, args, folder):
        self.args, self.folder, self.home, self.registered = args, folder, folder / "home", folder / "registered"
        self.home.mkdir()
        self.registered.mkdir()
        self.root = self.home / ".local/share/goreecloud/goreeshield"
        self.backups = self.root.with_name("goreeshield-backups")

    def tool(self, *args, refused=None, source=None):
        """Run one command as the owner would: from the installed copy, once there is one."""
        script = (source or (self.root if (self.root / "goreeshield.py").exists() else HERE)) / "goreeshield.py"
        done = subprocess.run([sys.executable, "-I", "-B", str(script), *map(str, args)], capture_output=True, text=True, timeout=600, env={**os.environ, "HOME": str(self.home)})
        if refused is None:
            assert done.returncode == 0, (args[0], done.stdout[-900:], done.stderr[-2500:])
        else:
            assert done.returncode and refused in done.stderr and "Traceback" not in done.stderr, (args[0], refused, done.stdout[-600:], done.stderr[-1500:])
        for private in ("PRIVATE KEY", *PEOPLE.values()):
            assert private not in done.stdout + done.stderr
        return done.stdout

    def installing(self, host=HOST, network=TOKENS, issuer=ISSUER):
        return ["install", "--host", host, "--issuer", issuer, "--identity-network", network, "--identity-ca", self.folder / "identity.crt",
                "--program", self.args.program, "--page", self.args.page]

    # --- what a real server already has ---

    def start_identity(self):
        docker("network", "create", FAMILY)
        docker("network", "create", "--internal", TOKENS)
        docker("run", "--detach", "--name", IDENTITY, "--network", FAMILY, "--user", f"{os.getuid()}:{os.getgid()}", "--volume", f"{self.args.identity}:/identity:ro",
               "--volume", f"{self.registered}:/registered:ro", "--entrypoint", "/identity", CADDY, "/registered")
        docker("network", "connect", "--alias", PEER, TOKENS, IDENTITY)
        for _ in range(60):
            if "END CERTIFICATE" in (text := everything(IDENTITY)):
                break
            time.sleep(0.5)
        (self.folder / "identity.crt").write_text(text)
        self.identity_trust, self.identity = ssl.create_default_context(cadata=text), address(IDENTITY, FAMILY)

    def register(self):
        """What the owner does at Identity, with public keys only."""
        for path in (self.root / "for-identity").glob("*.json"):
            assert '"d"' not in path.read_text()
            shutil.copyfile(path, self.registered / path.name)
        self.identity_does("HUP", "registered")

    def identity_does(self, signal_name, word):
        before = everything(IDENTITY).count(word)
        docker("kill", "--signal", signal_name, IDENTITY)
        for _ in range(60):
            if everything(IDENTITY).count(word) > before:
                return
            time.sleep(0.2)
        raise AssertionError(everything(IDENTITY)[-900:])

    def start_web_server(self):
        caddyfile = self.folder / "Caddyfile"
        caddyfile.write_text("{\n\tlocal_certs\n\tskip_install_trust\n\tadmin off\n}\n" + (self.root / "for-web-server.caddy").read_text())
        caddyfile.chmod(0o644)
        docker("run", "--detach", "--name", WEB, "--network", FAMILY, "--volume", f"{caddyfile}:/etc/caddy/Caddyfile:ro", CADDY)
        docker("network", "connect", INGRESS, WEB)
        self.web = address(WEB, FAMILY)
        for _ in range(60):
            root = docker("exec", WEB, "cat", "/data/caddy/pki/authorities/local/root.crt", check=False)
            try:
                self.trust = ssl.create_default_context(cadata=root)
                with self.trust.wrap_socket(socket.create_connection((self.web, 443), 5), server_hostname=HOST):
                    return
            except (OSError, ValueError):
                time.sleep(0.5)
        raise AssertionError(everything(WEB)[-1500:])

    @staticmethod
    def clean():
        docker("rm", "--force", "--volumes", SHIELD, WEB, IDENTITY, check=False)
        for name in (FAMILY, TOKENS, INGRESS):
            docker("network", "rm", name, check=False)
        for tag in ("local", "previous", "next"):
            docker("image", "rm", "goreecloud-goreeshield:" + tag, check=False)

    # --- the story ---

    def run(self):
        self.start_identity()
        self.installs()
        self.waits_for_identity()
        alex = self.keeps_people_apart()
        self.shows_little()
        self.recovers(alex)
        made = self.goes_down()
        self.changes_versions()
        self.changes_keys()
        alex = self.loses_the_choices(made)
        self.leaves(alex)
        self.starts_over()

    def installs(self):
        self.tool("check", refused="not installed")
        self.tool(*self.installing(host="https://shield.example.org"), refused="--host is a full host name")
        self.tool(*self.installing(issuer="http://example.com/realms/personal"), refused="--issuer is the address")
        self.tool(*self.installing(network="no-such-network"), refused="no private network")
        self.tool(*self.installing(network=FAMILY), refused="no private network")
        assert not self.root.exists()
        assert "Nothing is running yet" in self.tool(*self.installing()) and not docker("ps", "-aq", "--filter", "name=" + SHIELD)
        self.tool(*self.installing(), refused="already exists")
        assert all(not path.stat().st_mode & 0o077 for path in self.root.rglob("*"))
        passed("installed without starting; wrong input changes nothing; only the owner can read its files")

    def waits_for_identity(self):
        docker("network", "disconnect", TOKENS, IDENTITY)
        self.tool("start", refused="so it is stopped again")
        assert docker("inspect", SHIELD, "--format", "{{.State.Running}}") == "false"
        docker("network", "connect", "--alias", PEER, TOKENS, IDENTITY)
        self.tool("start")
        assert "not connected" in self.tool("check")
        self.start_web_server()
        assert WEB in self.tool("check")
        assert Browser(self).try_to_sign_in("alex") == "/#sign-in-failed"
        self.register()
        passed("does not start without Identity; nobody gets in before Identity knows its keys")

    def keeps_people_apart(self):
        alex, blair = Browser(self).sign_in("alex"), Browser(self).sign_in("blair")
        for person, purpose in ((alex, LOCAL), (alex, REMOTE), (blair, LOCAL)):
            person.choose(purpose, True)
        assert (alex.allowed(), blair.allowed()) == ([LOCAL, REMOTE], [LOCAL])
        assert "People with choices: 2" in self.tool("check")
        passed("two people sign in through the web server and make their own choices")
        return alex

    def shows_little(self):
        stranger = Browser(self)
        status, headers, text = stranger.page()
        assert status == 200 and "GoreeShield" in text and headers["Strict-Transport-Security"] and "default-src 'none'" in headers["Content-Security-Policy"]
        assert stranger.ask(f"https://{HOST}/service/v1/consent", "POST", {"purpose": LOCAL})[0] == 404
        assert stranger.page("/api/v1/choices")[0] == 401
        assert stranger.ask(f"https://{HOST}/api/v1/sign-in", "POST", {"x": "y" * 200000})[0] in (403, 413)
        inspected, = json.loads(docker("inspect", SHIELD))
        there = inspected["NetworkSettings"]["Networks"]
        assert not inspected["HostConfig"]["PortBindings"] and inspected["HostConfig"]["CapDrop"] == ["ALL"] and inspected["Config"]["User"] == f"{os.getuid()}:{os.getgid()}"
        assert set(there) == {INGRESS, TOKENS} and all(json.loads(docker("network", "inspect", name))[0]["Internal"] for name in there)
        for name, reachable in ((INGRESS, True), (TOKENS, False)):
            try:
                socket.create_connection((there[name]["IPAddress"], 8443), 3).close()
                found = True
            except OSError:
                found = False
            assert found is reachable, (name, found)
        passed("no published port, no internet, no extra rights; it listens only toward the web server")

    def recovers(self, alex):
        crashed = int(docker("inspect", SHIELD, "--format", "{{.State.Pid}}"))
        os.kill(crashed, signal.SIGKILL)
        time.sleep(2)
        self.tool("check")
        assert int(docker("inspect", SHIELD, "--format", "{{.State.Pid}}")) not in (0, crashed)
        alex.api("choices", expected=401)  # a restart signs everyone out
        assert alex.sign_in("alex").allowed() == [LOCAL, REMOTE]
        self.identity_does("USR1", "down")
        alex.api("choices", expected=503)
        self.identity_does("USR2", "up")
        assert alex.allowed() == [LOCAL, REMOTE]
        passed("comes back by itself after a crash; while Identity is away it shows no choices")
        if self.args.restart_docker:
            self.restarts()

    def restarts(self):
        """Like a restart of the whole machine: GoreeShield comes back before Identity does."""
        subprocess.run(["sudo", "systemctl", "restart", "docker"], check=True, timeout=300)
        time.sleep(5)
        assert docker("inspect", SHIELD, "--format", "{{.State.Health.Status}}") != "healthy"
        docker("start", IDENTITY, WEB)
        for _ in range(180):
            if docker("inspect", SHIELD, "--format", "{{.State.Health.Status}}") == "healthy":
                break
            time.sleep(1)
        self.web, self.identity = address(WEB, FAMILY), address(IDENTITY, FAMILY)
        self.register()
        self.tool("check")
        assert Browser(self).sign_in("alex").allowed() == [LOCAL, REMOTE]
        passed("comes back by itself after a restart of Docker, once Identity is there again")

    def goes_down(self):
        made = Path(self.tool("backup").strip().rpartition(" in ")[2])
        alex = Browser(self).sign_in("alex")
        alex.choose(REMOTE, False)
        self.tool("stop")
        status, headers, text = Browser(self).page("/callback?state=PRIVATE-STATE&code=PRIVATE-CODE")
        assert status == 502 and "GoreeShield is not available" in text and "<svg" in text and "style-src 'sha256-" in headers["Content-Security-Policy"], (status, text[:300])
        self.tool("start")
        assert "PRIVATE-CODE" not in everything(WEB), "the web server's log holds part of a sign-in"
        passed("backed up while running; when stopped, visitors get a page, and the web server's log holds no part of a sign-in")
        return made

    def changes_versions(self):
        page, newer_page, newer = self.args.page, self.folder / "newer-page", self.folder / "newer-deploy"
        shutil.copytree(page, newer_page)
        shutil.copytree(HERE, newer)
        for path, mark in ((newer_page / "index.html", "<!-- newer -->\n"), (newer / "goreeshield.caddy", "# newer\n")):
            with open(path, "a", encoding="utf-8") as file:
                file.write(mark)

        def is_newer():
            shown = "<!-- newer -->" in Browser(self).page()[2]
            assert (self.root / "for-web-server.caddy").read_text().endswith("# newer\n") is shown
            return shown

        def to(folder, program=self.args.program, source=HERE, **more):
            return self.tool("upgrade", "--program", program, "--page", folder, source=source, **more)

        to(newer_page, source=self.root, refused="run this from the deploy folder")
        to(page, refused="already running")
        self.tool("go-back", refused="no earlier version")
        assert "for-web-server.caddy" in to(newer_page, source=newer) and is_newer()
        to(page, program="/bin/true", refused="The version from before is running again")
        assert is_newer()
        self.tool("go-back", refused="no earlier version")
        to(page)
        assert not is_newer()
        self.tool("go-back")
        assert is_newer()
        self.tool("go-back")
        assert not is_newer() and Browser(self).sign_in("alex").allowed() == [LOCAL]
        assert len(docker("images", "--quiet", "--no-trunc", "goreecloud-goreeshield").split()) == 2
        self.tool("check")
        passed("upgraded, refused a broken version by itself, went back and forth; choices kept; only two versions stay")

    def changes_keys(self):
        def keys():
            return {p.name: p.read_text() for p in (self.root / "state/config").glob("*.key")}

        old = keys()
        assert old["client.key"] != old["api.key"]
        self.tool("use-new-keys", refused="run new-keys first")
        self.tool("new-keys")
        self.tool("new-keys", refused="already waiting")
        self.register()
        Browser(self).sign_in("alex")
        self.tool("use-new-keys")
        self.register()
        assert all(len(json.loads(p.read_text())["keys"]) == 1 for p in self.registered.glob("*.json"))
        assert Browser(self).sign_in("alex").allowed() == [LOCAL]
        now = keys()
        assert set(now) == set(old) and all(now[n] != old[n] for n in ("client.key", "api.key")) and now["site.key"] == old["site.key"]
        passed("both keys replaced without closing the door; the old ones are gone")

    def loses_the_choices(self, made):
        live = self.root / "state/data/choices"
        self.tool("stop")
        shutil.rmtree(live)
        shutil.copytree(made / "choices", live)
        live.chmod(0o700)
        self.tool("start", refused="use --restore")
        damaged, foreign = self.folder / "damaged", self.folder / "foreign"
        for folder in (damaged, foreign):
            shutil.copytree(made, folder)
        next((damaged / "choices").iterdir()).write_text("{}")
        manifest = json.loads((foreign / "manifest.json").read_text())
        (foreign / "manifest.json").write_text(json.dumps({**manifest, "issuer": "https://other.example/realms/personal"}))
        self.tool("restore", self.folder, refused="not a backup")
        self.tool("restore", damaged, refused="damaged")
        self.tool("restore", foreign, refused="another Identity Space")
        said = self.tool("restore", made)
        assert "Restored choices for 2 people" in said and "still in" in said
        alex, blair = Browser(self).sign_in("alex"), Browser(self).sign_in("blair")
        assert (alex.allowed(), blair.allowed()) == ([], []) and alex.choices()["activity"]
        alex.choose(LOCAL, True)
        assert "Choices from before a restore" in self.tool("check")
        passed("a copy put back by hand is refused; restore brings back the history with every permission off")
        return alex

    def leaves(self, alex):
        for name in (SHIELD, WEB):
            log = everything(name)
            for private in ("PRIVATE KEY", "client_assertion", "eyJ", *PEOPLE.values(), *alex.cookies[HOST].values(), urllib.parse.parse_qs(urllib.parse.urlsplit(alex.back).query)["state"][0]):
                assert private not in log, (name, "holds something private")
        self.tool("remove", "--confirm", "wrong.example.org", refused="Repeat the host name")
        count = len(list(self.backups.iterdir()))
        assert WEB in self.tool("remove", "--confirm", HOST) and not self.root.exists()
        assert len(list(self.backups.iterdir())) == count + 1 and all(not p.stat().st_mode & 0o077 for p in self.backups.rglob("*"))
        passed("the logs hold nothing private; removal made a last backup and kept every backup")

    def starts_over(self):
        self.tool(*self.installing())
        self.register()
        self.tool("start")
        docker("rm", "--force", "--volumes", WEB)
        self.start_web_server()
        self.tool("restore", sorted(self.backups.iterdir())[-1])
        alex = Browser(self).sign_in("alex")
        assert alex.allowed() == [] and alex.choices()["activity"]
        docker("rm", "--force", "--volumes", WEB)
        self.tool("remove", "--confirm", HOST)
        assert not docker("network", "ls", "--quiet", "--filter", "name=" + INGRESS)
        passed("after a total loss, a new installation with new keys takes the same backup")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--program", required=True, type=Path, help="the built goreeshield-web")
    parser.add_argument("--page", required=True, type=Path, help="the folder of the built page")
    parser.add_argument("--identity", required=True, type=Path, help="the built made-up Identity, internal/identity/issuertest/container")
    parser.add_argument("--restart-docker", action="store_true", help="also restart Docker; only on a disposable machine")
    args = parser.parse_args()
    if args.restart_docker and (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT")) != ("true", "github-hosted"):
        parser.error("--restart-docker works only on a disposable GitHub-hosted machine")
    args.program, args.page, args.identity = args.program.resolve(), args.page.resolve(), args.identity.resolve()
    before = surroundings()
    if before["images"] or any("goreeshield" in name or "shield-rehearsal" in name for kind in ("containers", "networks") for name in before[kind]):
        sys.exit("rehearse: GoreeShield, or an earlier rehearsal, is on this machine")
    with tempfile.TemporaryDirectory(prefix="shield-rehearsal-") as folder:
        rehearsal = Rehearsal(args, Path(folder))
        try:
            rehearsal.run()
        except BaseException:
            for name in (SHIELD, WEB, IDENTITY):
                print(f"--- {name}\n{everything(name)[-2500:]}", file=sys.stderr)
            raise
        finally:
            rehearsal.clean()
    left = {kind: [name for name in names if "goreeshield" in name or "shield-rehearsal" in name] for kind, names in surroundings().items()}
    assert not any(left.values()), left
    passed("nothing is left behind")


if __name__ == "__main__":
    main()
