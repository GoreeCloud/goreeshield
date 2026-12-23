#!/usr/bin/env python3
"""Install and run GoreeShield on one Linux machine. See README.md."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

SOURCE = Path(__file__).resolve().parent
HOME = Path.home() / ".local/share/goreecloud/goreeshield"
# Outside HOME, so that remove never deletes them.
BACKUPS = Path.home() / ".local/share/goreecloud/goreeshield-backups"
PROJECT = IMAGE = "goreecloud-goreeshield"
CONTAINER = f"{PROJECT}-web-1"
# The web server joins the first network. The second leads to Identity.
NETWORK, IDENTITY = "goreecloud-goreeshield-ingress", "goreecloud-identity-services"
NAME, PORT = "goreeshield", 8443
APP, API = "shield-web", "shield-api"
KEYS = {APP: "client.key", API: "api.key"}
ROOTS = Path("/etc/ssl/certs/ca-certificates.crt")
KEEP_BACKUPS = 14
DOCUMENTS = ("goreeshield.py", "compose.yaml", "goreeshield.caddy", "Containerfile", "icon.svg")
LOCKED = ("--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", f"{os.getuid()}:{os.getgid()}")
SITE = r"(?=.{4,253}(?:[:/]|$))(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
ISSUER = re.compile(rf"https://{SITE}(?::[1-9][0-9]{{1,4}})?/realms/[a-z][a-z0-9-]{{2,63}}")
CHOICES = re.compile(r"instance-[0-9a-f]{64}\.json")

STYLE = (":root{color-scheme:light dark;--page:#f6faf6;--ink:#17201b;--soft:#47554c;--act:#326b42;--on:#fff}*{box-sizing:border-box}"
         "body{margin:0;min-height:100vh;display:grid;place-content:center;padding:2rem 1.5rem;background:var(--page);color:var(--ink);font:1.0625rem/1.5 system-ui,sans-serif}"
         "main{max-width:26rem}svg{display:block;width:4.5rem;height:4.5rem}h1{margin:1.5rem 0 .75rem;font-size:2.25rem;line-height:1.1;letter-spacing:-.03em;text-wrap:balance}"
         "p{margin:0 0 1.5rem;color:var(--soft)}a{display:inline-block;padding:.875rem 1.5rem;border-radius:.75rem;background:var(--act);color:var(--on);font-weight:650;text-decoration:none}"
         "a:focus-visible{outline:3px solid var(--act);outline-offset:3px}"
         "@media(prefers-color-scheme:dark){:root{--page:#0c1511;--ink:#f1f6f2;--soft:#c3d0c7;--act:#a9e0b3;--on:#173b20}}")


def fail(message):
    sys.exit("goreeshield: " + message)


def state(*parts):
    return HOME.joinpath("state", *parts)


def run(*args, check=True, **kwargs):
    result = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=300, **kwargs)
    if check and result.returncode:
        fail(f"{Path(str(args[0])).name} {args[1]} failed: {(result.stderr or result.stdout)[-600:]}")
    return result.stdout


def compose(*args):
    env = {**os.environ, "SHIELD_UID": str(os.getuid()), "SHIELD_GID": str(os.getgid()), "SHIELD_STATE": str(state()), "SHIELD_IMAGE": IMAGE + ":local",
           "SHIELD_NETWORK": NETWORK, "SHIELD_IDENTITY": settings()["identity_network"], "SHIELD_NAME": NAME, "SHIELD_ROOTS": str(ROOTS)}
    return run("docker", "compose", "-p", PROJECT, "-f", HOME / "compose.yaml", *args, env=env)


def private(path, content):
    """Write a file that only this account can read."""
    path = Path(path)
    part = path.with_name(path.name + ".part")
    with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as file:
        file.write(content if isinstance(content, str) else json.dumps(content, indent=2) + "\n")
    part.replace(path)


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def settings():
    if not state("settings.json").exists():
        fail("not installed")
    return read(state("settings.json"))


def container(field):
    return run("docker", "inspect", "-f", field, CONTAINER, check=False).strip()


def network(name):
    """Whether a network is private, and who made it. Empty when it does not exist."""
    return run("docker", "network", "inspect", name, "--format", '{{.Internal}} {{index .Labels "com.goreecloud.owner"}}', check=False).strip()


def members(name):
    return run("docker", "network", "inspect", name, "--format", "{{range .Containers}}{{.Name}} {{end}}").split()


def image(tag):
    return run("docker", "image", "inspect", f"{IMAGE}:{tag}", "--format", "{{.Id}}", check=False).strip()


def tidy(*images):
    """Remove these images, unless one of our names still leads to them."""
    for old in set(images) - {"", image("local"), image("previous")}:
        run("docker", "image", "rm", old, check=False)


def answers(seconds=60):
    """Whether the service answers. One that keeps stopping is not waited for in full."""
    for _ in range(seconds * 2):
        if container("{{.State.Health.Status}}") == "healthy":
            return True
        if int(container("{{.RestartCount}}") or 0) > 2:
            return False
        time.sleep(0.5)
    return False


def reason():
    lines = subprocess.run(["docker", "logs", "--tail", "5", CONTAINER], capture_output=True, text=True, timeout=60).stderr.strip().splitlines()
    return lines[-1] if lines else "it gave no reason"


def launch():
    compose("up", "--detach", "--no-build", "--force-recreate")
    return answers()


# --- Install, start, stop, remove ---------------------------------------------

def certificate(host):
    """A certificate between the web server and GoreeShield only. No browser sees it."""
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3650", "-subj", "/CN=GoreeShield on this machine",
        "-addext", f"subjectAltName=DNS:{host}", "-keyout", state("config/site.key"), "-out", state("config/site.crt"))


def web_server_part():
    """Fill in the web server's part. The host name was checked before it was saved."""
    icon = " ".join((HOME / "icon.svg").read_text(encoding="utf-8").split()).replace("<svg ", '<svg aria-hidden="true" ', 1)
    down = ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>GoreeShield is not available</title>'
            f"<style>{STYLE}</style><main>{icon}<h1>GoreeShield is not available</h1><p>Nobody can change your choices in the meantime. Please try again in a few minutes.</p>"
            '<a href="/">Try again</a></main></html>')
    body = "".join(line for line in state("config/site.crt").read_text(encoding="utf-8").splitlines() if not line.startswith("-----"))
    text = (HOME / "goreeshield.caddy").read_text(encoding="utf-8")
    for name, value in {"HOST": settings()["host"], "NAME": NAME, "PORT": str(PORT), "CERTIFICATE": body, "DOWN": down,
                        "STYLE_HASH": base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()}.items():
        text = text.replace(f"@{name}@", value)
    return text


def fingerprint(args):
    """What this version is made of: the program, the page, and the files beside this one."""
    if not Path(args.program).is_file() or not (Path(args.page) / "index.html").is_file() or not (Path(args.page) / "assets").is_dir():
        fail("--program is the built goreeshield-web, and --page the folder of the built page")
    page = Path(args.page)
    files = {"program": Path(args.program), **{"page/" + str(p.relative_to(page)): p for p in page.rglob("*") if p.is_file()}, **{name: SOURCE / name for name in DOCUMENTS}}
    return hashlib.sha256("".join(f"{hashlib.sha256(files[name].read_bytes()).hexdigest()}  {name}\n" for name in sorted(files)).encode()).hexdigest()


def build(args, tag):
    """Put the program and the page in an image with nothing else in it."""
    folder = HOME / "build"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(mode=0o700)
    try:
        shutil.copyfile(args.program, folder / "goreeshield-web")
        (folder / "goreeshield-web").chmod(0o755)
        shutil.copytree(args.page, folder / "page")
        for path in [folder / "page", *(folder / "page").rglob("*")]:
            path.chmod(0o755 if path.is_dir() else 0o644)
        run("docker", "build", "--quiet", "--tag", f"{IMAGE}:{tag}", "--file", SOURCE / "Containerfile", folder)
    finally:
        shutil.rmtree(folder)


def make_key(name):
    """The program makes the key itself. Only the public half is ever printed."""
    return json.loads(run("docker", "run", *LOCKED, "--volume", f"{state('config')}:/config", IMAGE + ":local", "--new-key", "/config/" + name))["keys"]


def public_keys(client):
    return HOME / "for-identity" / (client + ".json")


def install(args):
    if HOME.exists():
        fail(f"{HOME} already exists")
    if not re.fullmatch(SITE, args.host):
        fail("--host is a full host name in small letters, such as shield.example.org")
    if not ISSUER.fullmatch(args.issuer):
        fail("--issuer is the address of one Identity Space, such as https://identity.example.org/realms/personal")
    version = fingerprint(args)
    for path in filter(None, (args.identity_ca, ROOTS)):
        if not Path(path).is_file():
            fail(f"{path} does not exist, so Identity's certificate cannot be checked")
    if run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={PROJECT}").strip():
        fail("a container of an earlier installation still exists")
    if network(args.identity_network).split(" ")[0] != "true":
        fail(f"there is no private network named {args.identity_network}. Install Identity first")
    # remove keeps a network that the web server still uses.
    found = network(NETWORK)
    if found not in ("", f"true {PROJECT}"):
        fail(f"a different network named {NETWORK} exists")
    os.umask(0o077)
    for folder in (HOME, state(), state("config"), state("data"), HOME / "for-identity"):
        folder.mkdir(parents=True, mode=0o700)
    for name in DOCUMENTS:
        shutil.copyfile(SOURCE / name, HOME / name)
    build(args, "local")
    if not found:
        run("docker", "network", "create", "--internal", "--label", f"com.goreecloud.owner={PROJECT}", NETWORK)
    certificate(args.host)
    for client, name in KEYS.items():
        private(public_keys(client), {"keys": make_key(name)})
    service = {"public_url": "https://" + args.host, "listen": f"{NAME}:{PORT}", "tls_certificate": "/config/site.crt", "tls_key": "/config/site.key",
               "issuer": args.issuer, "client_id": APP, "client_key_file": "/config/client.key", "api_key_file": "/config/api.key",
               "instance": "main", "data_directory": "/data/choices", "assets": "/page"}
    if args.identity_ca:
        shutil.copyfile(args.identity_ca, state("config/identity.crt"))
        service["issuer_ca"] = "/config/identity.crt"
    private(state("config/web.json"), service)
    private(state("settings.json"), {"host": args.host, "issuer": args.issuer, "identity_network": args.identity_network, "version": version})
    private(HOME / "for-web-server.caddy", web_server_part())
    print(f"Installed. Nothing is running yet.\nIdentity needs the two public keys in {HOME / 'for-identity'}\nYour web server needs {HOME / 'for-web-server.caddy'}")


def start(_=None):
    settings()
    if not launch():
        said = reason()
        compose("stop")
        fail("it did not start, so it is stopped again: " + said)
    print("Running.")


def stop(_=None):
    settings()
    compose("stop")
    print("Stopped. Everything is kept.")


def remove(args):
    if args.confirm != settings()["host"]:
        fail("this deletes everyone's choices here. Repeat the host name with --confirm")
    if people():
        backup()
    compose("down", "--volumes", "--remove-orphans")
    for tag in ("local", "previous"):
        if image(tag):
            run("docker", "image", "rm", f"{IMAGE}:{tag}")
    in_use = members(NETWORK)
    if not in_use:
        run("docker", "network", "rm", NETWORK)
    shutil.rmtree(HOME)
    print(f"Removed. Backups are still in {BACKUPS}" + (f"\nThe network {NETWORK} stays, because {', '.join(in_use)} uses it" if in_use else "")
          + f"\nIdentity still knows {APP} and {API}. Remove them there too")


# --- Versions and keys --------------------------------------------------------

def exchange():
    """Trade the current version with the earlier one: the image and the files that belong to it."""
    now, before = image("local"), image("previous")
    run("docker", "tag", before, f"{IMAGE}:local")
    run("docker", "tag", now, f"{IMAGE}:previous")
    for name in DOCUMENTS:
        here, there, aside = HOME / name, HOME / "previous" / name, HOME / (name + ".aside")
        here.replace(aside)
        there.replace(here)
        aside.replace(there)
    known = settings()
    private(state("settings.json"), {**known, "version": known["earlier_version"], "earlier_version": known["version"]})
    part, old = web_server_part(), (HOME / "for-web-server.caddy").read_text(encoding="utf-8")
    private(HOME / "for-web-server.caddy", part)
    return part != old


def upgrade(args):
    known, version = settings(), fingerprint(args)
    if SOURCE == HOME:
        fail("run this from the deploy folder of the new version")
    if version == known["version"]:
        fail("this version is already running")
    if not answers(5):
        fail("it is not running well now, so nobody could tell whether the new version is better. Run check")
    if people():
        backup()
    os.umask(0o077)
    earlier = image("previous")
    build(args, "next")
    # Put the new version in the earlier one's place, then exchange the two.
    run("docker", "tag", f"{IMAGE}:next", f"{IMAGE}:previous")
    run("docker", "image", "rm", f"{IMAGE}:next")
    (HOME / "previous").mkdir(mode=0o700, exist_ok=True)
    for name in DOCUMENTS:
        shutil.copyfile(SOURCE / name, HOME / "previous" / name)
    private(state("settings.json"), {**known, "earlier_version": version})
    changed = exchange()
    if not launch():
        said = reason()
        exchange()
        well, broken = launch(), image("previous")
        run("docker", "image", "rm", f"{IMAGE}:previous")
        shutil.rmtree(HOME / "previous")
        private(state("settings.json"), {n: v for n, v in settings().items() if n != "earlier_version"})
        tidy(earlier, broken)
        fail(f"the new version did not start ({said}). " + ("The version from before is running again" if well else "The version from before does not start now either: " + reason()))
    tidy(earlier)
    print("Upgraded. Everyone signs in again. If something is wrong, run go-back" + web_server_note(changed))


def go_back(_=None):
    if "earlier_version" not in settings():
        fail("there is no earlier version here")
    changed = exchange()
    if not launch():
        said = reason()
        exchange()
        fail(f"the earlier version did not start ({said}). " + ("The later version is running again" if launch() else "The later version does not start now either: " + reason()))
    print("The earlier version is running, and choices are kept. Run go-back again to return to the later one" + web_server_note(changed))


def web_server_note(changed):
    return f"\nYour web server needs the new {HOME / 'for-web-server.caddy'}" if changed else ""


def new_keys(_=None):
    settings()
    if any(state("config", "next-" + name).exists() for name in KEYS.values()):
        fail("new keys are already waiting. Run use-new-keys after Identity knows them")
    for client, name in KEYS.items():
        private(public_keys(client), {"keys": read(public_keys(client))["keys"] + make_key("next-" + name)})
    print(f"Give Identity both files in {HOME / 'for-identity'}. Each names the old key and the new one. Then run use-new-keys")


def use_new_keys(_=None):
    settings()
    config = state("config")
    if not all((config / ("next-" + name)).exists() for name in KEYS.values()):
        fail("run new-keys first")
    for name in KEYS.values():
        (config / name).replace(config / ("old-" + name))
        (config / ("next-" + name)).replace(config / name)
    if not launch():
        said = reason()
        for name in KEYS.values():
            (config / name).replace(config / ("next-" + name))
            (config / ("old-" + name)).replace(config / name)
        fail(f"it did not start with the new keys ({said}). " + ("It is running with the old ones" if launch() else "It does not start with the old ones either: " + reason()))
    for client, name in KEYS.items():
        (config / ("old-" + name)).unlink()
        private(public_keys(client), {"keys": read(public_keys(client))["keys"][-1:]})
    print(f"The new keys are in use, and the old ones are deleted. Sign in once to try them.\nThen give Identity the files in {HOME / 'for-identity'} again, so that it forgets the old keys")


# --- Backup and restore -------------------------------------------------------

def live():
    return state("data", Path(read(state("config/web.json"))["data_directory"]).name)


def people():
    return sorted(p for p in live().glob("*.json") if CHOICES.fullmatch(p.name)) if live().is_dir() else []


def saved():
    return sorted(p for p in BACKUPS.glob("*Z") if p.is_dir())


def moment(folder, before=""):
    """A name for now that is not in use yet."""
    while True:
        name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        if not (folder / (before + name)).exists():
            return before + name
        time.sleep(0.2)


def backup(_=None):
    known = settings()
    if not people():
        fail("nobody has made a choice yet, so there is nothing to back up")
    os.umask(0o077)
    name, sums = moment(BACKUPS), {}
    part = BACKUPS / (name + ".part")
    (part / "choices").mkdir(parents=True)
    for path in people():
        # The service replaces each file as a whole, so one read is one complete state.
        content = path.read_bytes()
        (part / "choices" / path.name).write_bytes(content)
        sums[path.name] = hashlib.sha256(content).hexdigest()
    private(part / "manifest.json", {"host": known["host"], "issuer": known["issuer"], "made": name, "sha256": sums})
    part.rename(BACKUPS / name)
    for old in saved()[:-KEEP_BACKUPS]:
        shutil.rmtree(old)
    print(f"Backup saved in {BACKUPS / name}")


def restore(args):
    """Into a new folder. The program itself turns every permission off."""
    known, folder = settings(), Path(args.folder).resolve()
    if not (folder / "manifest.json").is_file():
        fail("that is not a backup folder")
    manifest, choices = read(folder / "manifest.json"), folder / "choices"
    if (manifest["host"], manifest["issuer"]) != (known["host"], known["issuer"]):
        fail("this backup belongs to another installation or another Identity Space")
    if {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in choices.iterdir()} != manifest["sha256"]:
        fail("the backup is damaged or incomplete")
    before, fresh = read(state("config/web.json")), moment(state("data"), "choices-")
    compose("stop")
    state("data", fresh).mkdir(mode=0o700)
    private(state("config/web.json"), {**before, "data_directory": "/data/" + fresh})
    done = subprocess.run(["docker", "run", *LOCKED, "--volume", f"{state('config')}:/config:ro", "--volume", f"{state('data')}:/data", "--volume", f"{choices}:/backup:ro",
                           IMAGE + ":local", "--config", "/config/web.json", "--restore", "/backup"], capture_output=True, text=True, timeout=300)
    if done.returncode:
        private(state("config/web.json"), before)
        shutil.rmtree(state("data", fresh))
        fail(f"nothing was restored ({done.stderr.strip()}). It is stopped. Run start to go on with the choices from before")
    start()
    print(done.stdout.strip())
    old = state("data", Path(before["data_directory"]).name)
    if old.exists():
        print(f"The choices from before are still in {old}. Delete that folder when you are sure")


# --- Check --------------------------------------------------------------------

def check(_=None):
    known, problems = settings(), []
    if not answers(5):
        fail("PROBLEM: it does not answer: " + reason())
    if run("docker", "port", CONTAINER).strip():
        problems.append("it has a published port")
    joined = set(container("{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}").split())
    if joined != {NETWORK, known["identity_network"]}:
        problems.append("it is on other networks than intended: " + ", ".join(sorted(joined)))
    problems += [f"the network {name} reaches the internet" for name in sorted(joined) if network(name).split(" ")[0] != "true"]
    if container("{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}} {{.HostConfig.CapDrop}} {{.Config.User}}") != f"true false [ALL] {os.getuid()}:{os.getgid()}":
        problems.append("its container has more rights than intended")
    if container("{{.Image}}") != image("local"):
        problems.append("another version is running than the installed one. Run start")
    problems += [f"other accounts can read {path.relative_to(HOME)}" for path in HOME.rglob("*") if path.lstat().st_mode & 0o077]
    print("Version:", known["version"][:12])
    print("Web server:", ", ".join(sorted(set(members(NETWORK)) - {CONTAINER})) or "not connected")
    print("People with choices:", len(people()))
    print("Last backup:", saved()[-1].name if saved() else "never")
    if any(state("config", "next-" + name).exists() for name in KEYS.values()):
        print("New keys are waiting. Run use-new-keys after Identity knows them")
    if older := sorted(p.name for p in state("data").iterdir() if p != live()):
        print("Choices from before a restore, still kept:", ", ".join(older))
    if problems:
        fail("PROBLEM: " + "; ".join(problems))
    print("OK.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    installing = commands.add_parser("install", help="prepare everything, start nothing")
    installing.add_argument("--host", required=True, help="host name that people open")
    installing.add_argument("--issuer", required=True, help="address of the Identity Space; with another one, everyone starts from nothing")
    installing.add_argument("--identity-network", default=IDENTITY, help="private network that leads to Identity (default: %(default)s)")
    installing.add_argument("--identity-ca", help="certificate authority of Identity, if it is not a public one")
    upgrading = commands.add_parser("upgrade", help="back up, then change to another version")
    for item in (installing, upgrading):
        item.add_argument("--program", required=True, help="the built goreeshield-web")
        item.add_argument("--page", required=True, help="the folder of the built page")
    commands.add_parser("start", help="start, or start again")
    commands.add_parser("check", help="look for problems")
    commands.add_parser("stop", help="stop and keep everything")
    commands.add_parser("backup", help="save everyone's choices")
    commands.add_parser("restore", help="bring back a backup with every permission off").add_argument("folder")
    commands.add_parser("go-back", help="return to the version before the last upgrade")
    commands.add_parser("new-keys", help="make new keys for Identity, next to the old ones")
    commands.add_parser("use-new-keys", help="change to the new keys")
    commands.add_parser("remove", help="back up, then delete everything except the backups").add_argument("--confirm", required=True, metavar="HOST")
    args = parser.parse_args()
    {"install": install, "start": start, "check": check, "stop": stop, "upgrade": upgrade, "go-back": go_back, "new-keys": new_keys,
     "use-new-keys": use_new_keys, "backup": backup, "restore": restore, "remove": remove}[args.command](args)


if __name__ == "__main__":
    main()
