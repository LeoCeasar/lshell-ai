"""Run versioned center Compose operations without rolling durable state backwards."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory


DEPLOY = Path(__file__).resolve().parent
STATE = PurePosixPath("/var/lib/dss-center")
DATABASE = str(STATE / "center.sqlite3")
COMPOSE_SETTINGS = {
    "DSS_CENTER_IMAGE", "DSS_INGRESS_IMAGE", "DSS_WEB_ORIGIN", "DSS_TLS_PORT", "DSS_BIND_ADDRESS",
    "DSS_DATABASE_PATH", "DSS_MANAGEMENT_SOURCES", "DSS_CENTER_PKI_VOLUME", "DSS_INGRESS_PKI_VOLUME",
}


@contextmanager
def _lock(project):
    path = Path("/tmp") / f"dss-center-{project}.lock"
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if info.st_uid != os.geteuid() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o177:
            raise OSError("deployment lock is not protected")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise OSError("another lifecycle operation is running for this project") from error
        yield
    finally:
        os.close(descriptor)


def _bind(service, target):
    mount = next((item for item in service["volumes"] if item["target"] == target), None)
    if not mount or mount["type"] != "bind" or not mount.get("read_only"):
        raise ValueError("ingress requires a protected read-only bind at " + target)
    return mount


def _protected_content(path, description):
    owner = os.geteuid()
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(description + " path must be absolute and normalized")
    path = path.parent.resolve(strict=True) / path.name
    for parent in path.parents:
        info = parent.lstat()
        sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, owner) or (info.st_mode & 0o022 and not sticky):
            raise ValueError(description + " parent is not protected")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, owner) or info.st_mode & 0o022 or info.st_nlink != 1:
            raise ValueError(description + " is not protected")
        content = stream.read(65537)
    if len(content) > 65536:
        raise ValueError(description + " exceeds 64 KiB")
    return path, content


def _ingress_inputs(service, bundle):
    mount = _bind(service, "/etc/nginx/dss-management.sources")
    path, content = _protected_content(Path(mount["source"]), "management CIDR list")
    mount["source"] = str(path)
    for line in content.decode("ascii").splitlines():
        fields = line.split("#", 1)[0].split()
        if fields:
            if len(fields) != 2 or fields[1] != "1;" or "/" not in fields[0]:
                raise ValueError("management sources must use one CIDR followed by '1;' per line")
            ipaddress.ip_network(fields[0])
    digest = hashlib.sha256(content)
    for target, expected in (("/etc/nginx/nginx.conf", bundle / "nginx.conf"),
                             ("/etc/nginx/dss-policy", bundle / "ingress-policy")):
        if Path(_bind(service, target)["source"]) != expected:
            raise ValueError("ingress must use the packaged configuration at " + target)
    paths = [bundle / "nginx.conf", *sorted((bundle / "ingress-policy").glob("*/*.conf"))]
    for path in paths:
        _, content = _protected_content(path, "packaged ingress configuration")
        digest.update(hashlib.sha256(str(path).encode() + b"\0" + content).digest())
    service.setdefault("labels", {})["org.dss.ingress-inputs"] = digest.hexdigest()


def _image_id(reference):
    result = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", reference],
                            check=True, text=True, capture_output=True)
    identity = result.stdout.strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", identity):
        raise ValueError("Docker returned an invalid release image identifier")
    return identity


def _local_image_id(reference):
    try:
        return _image_id(reference)
    except subprocess.CalledProcessError:
        return None


def _build_source_images(references, work):
    dockerfile = DEPLOY / "Dockerfile"
    _protected_content(dockerfile, "Server source Dockerfile")
    identifier = work / "center-image"
    subprocess.run(["docker", "build", "--iidfile", str(identifier), "-f", str(dockerfile), str(DEPLOY.parents[1])],
                   check=True)
    center = _image_id(identifier.read_text(encoding="ascii").strip())
    tag = references["center"]
    # Different Compose projects can use the same local image tag.
    with _lock("source." + hashlib.sha256(tag.encode()).hexdigest()):
        existing = _local_image_id(tag)
        if existing is not None and existing != center:
            raise ValueError("the Server image tag already names a different image; set DSS_CENTER_IMAGE to a new tag")
        if existing is None:
            subprocess.run(["docker", "image", "tag", center, tag], check=True)
    ingress = _local_image_id(references["ingress"])
    if ingress is None:
        subprocess.run(["docker", "pull", references["ingress"]], check=True)
        ingress = _image_id(references["ingress"])
    return {"center": center, "ingress": ingress}


class Deployment:
    def __init__(self, project, environment, overlay, bundle):
        self.bundle = bundle.resolve(strict=True)
        self.command = ["docker", "compose", "--project-name", project, "--env-file", str(environment.resolve(strict=True)),
                        "-f", str(self.bundle / "compose.yaml")]
        if overlay:
            self.command += ["-f", str(overlay.resolve(strict=True))]
        self.configuration = json.loads(self.run("config", "--format", "json", capture=True).stdout)
        center = self.configuration["services"]["center"]
        command = center["command"]
        if len(command) != 3 or command[0] != "--database" or command[2] != "serve":
            raise ValueError("the center must declare its serving database in the Compose command")
        database = PurePosixPath(command[1])
        if str(database) != DATABASE:
            raise ValueError("the lifecycle requires the project's canonical database; use a new project for recovery")
        self.database = str(database)
        mount = next((item for item in center["volumes"] if item["target"] == str(STATE)), None)
        if not mount or mount["type"] != "volume" or mount["source"] != "state" or mount.get("read_only"):
            raise ValueError("the center must mount the protected state volume at " + str(STATE))
        volume = self.configuration["volumes"]["state"]
        self.volume = volume["name"]
        if self.volume != f"{project}_state" or volume.get("external") or volume.get("driver_opts"):
            raise ValueError("the lifecycle requires the project's own state volume")
        self.image = center["image"]
        self.project = project
        self.references = {role: self.configuration["services"][role]["image"] for role in ("center", "ingress")}
        _ingress_inputs(self.configuration["services"]["ingress"], self.bundle)

    def freeze(self, path, *, resolve_images=True, identities=None):
        if resolve_images:
            self.identities = (identities if identities is not None
                               else {role: _image_id(reference) for role, reference in self.references.items()})
            for role, identity in self.identities.items():
                self.configuration["services"][role]["image"] = identity
                self.configuration["services"][role]["pull_policy"] = "never"
            self.configuration["services"]["initialize"]["image"] = self.identities["center"]
            self.configuration["services"]["initialize"]["pull_policy"] = "never"
        path.write_text(json.dumps(self.configuration), encoding="utf-8")
        self.command = ["docker", "compose", "--project-name", self.project, "--project-directory", str(self.bundle),
                        "--env-file", os.devnull, "-f", str(path)]
        if resolve_images:
            hashes = dict(line.split() for line in self.run("config", "--hash", "*", capture=True).stdout.splitlines())
            self.release = {role: (identity, hashes[role]) for role, identity in self.identities.items()}

    def run(self, *args, capture=False, check=True):
        environment = {key: value for key, value in os.environ.items() if key not in COMPOSE_SETTINGS}
        return subprocess.run([*self.command, *args], env=environment, check=check, text=True, capture_output=capture)

    def installed_service(self, role):
        ids = self.run("ps", "-a", "-q", role, capture=True).stdout.split()
        if not ids:
            return None
        if len(ids) != 1:
            raise ValueError("expected one installed " + role + " service")
        reply = subprocess.run(["docker", "inspect", ids[0]], text=True, capture_output=True, check=True)
        [installed] = json.loads(reply.stdout)
        return installed

    def installed_release(self):
        installed = self.installed_service("center")
        if not installed:
            return None
        command = installed["Config"]["Cmd"]
        if command == ["serve"]:
            database = str(STATE / "center.sqlite3")
        elif len(command) == 3 and command[0] == "--database" and command[2] == "serve":
            database = command[1]
        else:
            raise ValueError("cannot identify the installed center database")
        volume = next((item.get("Name") for item in installed["Mounts"] if item["Destination"] == str(STATE)), None)
        ingress = self.installed_service("ingress")
        release = {}
        for role, service in (("center", installed), ("ingress", ingress)):
            if service:
                release[role] = service["Image"], service["Config"]["Labels"].get("com.docker.compose.config-hash")
        return database, volume, release

    def require_installed_state(self):
        installed = self.installed_release()
        if not installed or installed[:2] != (self.database, self.volume):
            raise ValueError("release change requires the currently installed database and state volume")
        return installed[2]

    def state_command(self, *args, check=True):
        return self.run("run", "--rm", "--no-deps", "-T", "center", "--database", self.database, *args, check=check)

    def start(self, *, check=True):
        return self.run("up", "-d", "--wait", "--pull", "never", check=check)


def _parser():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("install", "upgrade", "rollback", "uninstall"):
        command = commands.add_parser(action, allow_abbrev=False)
        command.add_argument("--project", required=True)
        command.add_argument("--env-file", required=True, type=Path)
        command.add_argument("--bundle", type=Path, default=DEPLOY)
        command.add_argument("--overlay", type=Path)
        command.add_argument("--preview", action="store_true")
        if action == "install":
            command.add_argument("--from-source", action="store_true", help="build the Server image for initial installation")
        elif action == "upgrade":
            command.add_argument("--previous-env-file", required=True, type=Path)
            command.add_argument("--previous-bundle", type=Path)
    return parser


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", args.project):
            raise ValueError("invalid Compose project name")
        deployment = Deployment(args.project, args.env_file, args.overlay, args.bundle)
        previous = None
        if args.action == "upgrade":
            previous = Deployment(args.project, args.previous_env_file, args.overlay, args.previous_bundle or args.bundle)
        if previous and (previous.database, previous.volume) != (deployment.database, deployment.volume):
            raise ValueError("upgrade must preserve the serving database and state volume")
        if args.preview:
            print(f"{args.action} {args.project} using {deployment.image} with {deployment.database}")
            return 0
        with _lock(args.project), TemporaryDirectory(prefix="dss-compose-") as directory:
            work = Path(directory)
            identities = None
            if args.action == "install" and args.from_source and deployment.installed_release() is None:
                identities = _build_source_images(deployment.references, work)
            deployment.freeze(work / "release.json", resolve_images=args.action != "uninstall", identities=identities)
            if previous:
                previous.freeze(work / "previous.json")
            if args.action == "install":
                current = deployment.installed_release()
                if current is not None and current != (deployment.database, deployment.volume, deployment.release):
                    raise ValueError("install requires the existing database, state volume and release for an installed project")
                deployment.start()
            elif args.action == "uninstall":
                deployment.run("down")
                print("Center services removed. State, backups and PKI volumes preserved.")
            elif args.action == "rollback":
                deployment.require_installed_state()
                deployment.state_command("check-state")
                deployment.start()
            else:
                if deployment.require_installed_state() != previous.release:
                    raise ValueError("the previous environment file must match the installed center and ingress release")
                deployment.state_command("check-state")
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                archive = "/var/backups/dss-center/upgrade-" + stamp + "-" + secrets.token_hex(4)
                previous.state_command("backup", archive)
                print(f"Center upgrade backup saved at {archive}.", flush=True)
                if deployment.start(check=False).returncode:
                    deployment.run("stop", "ingress", "center")
                    if previous.state_command("check-state", check=False).returncode:
                        raise ValueError("upgrade failed and the previous image cannot read current state; use offline recovery")
                    previous.start()
                    raise ValueError("upgrade failed; the previous release resumed using current state")
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"dss-center lifecycle: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
