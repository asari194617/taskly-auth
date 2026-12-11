#!/usr/bin/env python3
"""Restricted SSH entry point for the production Auth API."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

from auth_env import environment_file

WORKDIR = Path(__file__).resolve().parents[1]
CONTAINER = "taskly-auth-auth-1"
IMAGE = "ghcr.io/asari194617/taskly-auth"
COMPOSE = ["docker", "compose", "-p", "taskly-auth", "-f", "compose.prod.yaml"]
ORIGIN_API = "http://127.0.0.1:3070"
PUBLIC_API = "https://taskly-auth-api.iy0306.com"
PUBLIC_UI = "https://auth.taskly.iy0306.com"
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024


class ReleaseError(Exception):
    pass


def read_command(command):
    return subprocess.check_output(command, text=True).strip()


def command_args(value):
    parser = argparse.ArgumentParser(prog="taskly-auth production deploy")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("status")
    deploy = commands.add_parser("deploy")
    deploy.add_argument("revision")
    deploy.add_argument("checksum")
    args = parser.parse_args(value.split())
    if args.action == "deploy" and (
        not re.fullmatch(r"[0-9a-f]{40}", args.revision)
        or not re.fullmatch(r"[0-9a-f]{64}", args.checksum)
    ):
        raise ReleaseError("Expected a commit SHA and a SHA-256 checksum")
    return args


def receive_image(source, destination, target_image, checksum):
    digest = hashlib.sha256()
    size = 0
    with destination.open("wb") as archive:
        while chunk := source.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_ARCHIVE_BYTES:
                raise ReleaseError("Release archive exceeds the transfer limit")
            digest.update(chunk)
            archive.write(chunk)
    if digest.hexdigest() != checksum:
        raise ReleaseError("Release archive checksum mismatch")
    with tarfile.open(destination) as archive:
        with archive.extractfile("manifest.json") as manifest:
            entries = json.load(manifest)
    tags = {tag for entry in entries for tag in (entry.get("RepoTags") or [])}
    if tags != {target_image}:
        raise ReleaseError("Release archive has unexpected image tags")


def runtime():
    template = "{{json .Config.Image}}\n{{json .State.Health.Status}}\n{{json .Config.Env}}"
    image, health, variables = map(
        json.loads, read_command(["docker", "inspect", "--format", template, CONTAINER]).splitlines()
    )
    return image, health, "AUTH_MIGRATION_READY=1" in variables


def pinned_revision(path):
    entries = [line for line in path.read_bytes().splitlines() if line.startswith(b"AUTH_IMAGE_TAG=")]
    if len(entries) != 1 or not re.fullmatch(rb"AUTH_IMAGE_TAG=[0-9a-f]{40}", entries[0]):
        raise ReleaseError("Expected one commit SHA in the deployment pin")
    return entries[0].decode().split("=", 1)[1]


def update_pin(path, previous, revision):
    if pinned_revision(path) != previous:
        raise ReleaseError("The deployment pin changed during rollout")
    old = f"AUTH_IMAGE_TAG={previous}".encode()
    new = f"AUTH_IMAGE_TAG={revision}".encode()
    source = path.read_bytes()
    updated = re.sub(rb"(?m)^" + old + rb"(?=\r?$)", new, source, count=1)
    if source == updated:
        raise ReleaseError("Could not update the deployment pin")
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".auth-env.", delete=False) as output:
        temporary = Path(output.name)
        try:
            os.fchmod(output.fileno(), path.stat().st_mode & 0o777)
            output.write(updated)
            output.flush()
            os.fsync(output.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def compose_up(revision):
    with environment_file(Path(".env.production")) as env_path:
        subprocess.run(
            COMPOSE + ["up", "-d", "--no-deps", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "60", "auth"],
            env={**os.environ, "AUTH_IMAGE_TAG": revision, "AUTH_ENV_FILE": str(env_path)},
            check=True,
        )


def probe(url, data=None):
    request = urllib.request.Request(url, data=data, headers={
        "Origin": PUBLIC_UI,
        "Content-Type": "application/json",
        "X-Auth-UI": "1",
        "User-Agent": "TasklyAuthRelease/1.0",
    })
    with urllib.request.urlopen(request, timeout=8) as response:
        if response.status != 200:
            raise ReleaseError("Unexpected HTTP status during verification")
        return response.read(4096)


def verify(revision, ready, verify_methods=True):
    image, health, current_ready = runtime()
    if image != f"{IMAGE}:{revision}" or health != "healthy" or current_ready != ready:
        raise ReleaseError("The active container does not match the requested healthy release")
    for base in (ORIGIN_API, PUBLIC_API):
        if probe(base + "/healthz").strip() != b"ok":
            raise ReleaseError("Unexpected health response")
        if ready and verify_methods:
            email = f"release-probe-{secrets.token_hex(8)}@nagaoka-ct.ac.jp"
            response = json.loads(probe(base + "/auth/login/step", json.dumps({"email": email}).encode()))
            if response != {"step": "mail-code", "methods": ["code"]}:
                raise ReleaseError("Login method discovery returned an unexpected response")


def verify_with_retry(revision, ready, verify_methods=True):
    for attempt in range(3):
        try:
            verify(revision, ready, verify_methods)
            return
        except (OSError, ValueError, ReleaseError):
            if attempt == 2:
                raise
            time.sleep(2)


def rollout(revision, archive):
    pin = Path(".env")
    previous = pinned_revision(pin)
    image, _, ready = runtime()
    if image != f"{IMAGE}:{previous}":
        raise ReleaseError("The running image differs from the deployment pin")
    if previous == revision:
        verify_with_retry(revision, ready)
        return

    previous_id = read_command(["docker", "image", "inspect", "--format", "{{.Id}}", image])
    subprocess.run(["docker", "image", "load", "--input", str(archive)], check=True)
    if read_command(["docker", "image", "inspect", "--format", "{{.Id}}", image]) != previous_id:
        raise ReleaseError("The rollback image changed during import")
    platform = read_command(["docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", f"{IMAGE}:{revision}"])
    if platform != "linux/amd64":
        raise ReleaseError("The release image is not linux/amd64")

    try:
        compose_up(revision)
        verify_with_retry(revision, ready)
        update_pin(pin, previous, revision)
    except BaseException as error:
        print(f"Rollout failed: {error}. Restoring {previous}.", file=sys.stderr)
        compose_up(previous)
        verify_with_retry(previous, ready, verify_methods=False)
        if pinned_revision(pin) == revision:
            update_pin(pin, revision, previous)
        print("Previous release restored.", file=sys.stderr)
        raise


def interrupted(signum, _frame):
    raise ReleaseError(f"Deployment interrupted by signal {signum}")


def main():
    args = command_args(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
    os.chdir(WORKDIR)
    if args.action == "status":
        image, health, _ = runtime()
        print(f"{image} {health}")
        return

    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, interrupted)
    with Path(".auth-api-release.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix="taskly-auth-release-") as scratch:
            archive = Path(scratch) / "image.tar"
            receive_image(sys.stdin.buffer, archive, f"{IMAGE}:{args.revision}", args.checksum)
            rollout(args.revision, archive)
    print(f"Production API verified at {args.revision}.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError, RuntimeError, ReleaseError) as error:
        print(f"Production deploy failed: {error}", file=sys.stderr)
        sys.exit(1)
