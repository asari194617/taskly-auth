#!/usr/bin/env python3
"""Store provisioning settings with age and pass them to Docker at runtime."""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


def encrypted_path(path: Path) -> Path:
    return path.with_name(path.name + ".age")


def check_new_env(path: Path) -> None:
    if os.path.lexists(path) or os.path.lexists(encrypted_path(path)):
        raise RuntimeError(f"{path.name} environment already exists; refusing to overwrite")


def check_private_file(path: Path) -> None:
    mode = path.stat().st_mode
    if not stat.S_ISREG(mode) or mode & 0o077:
        raise RuntimeError(f"{path.name} must be a private regular file")


def identity_path() -> Path:
    default = Path.home() / ".config/taskly-auth/env.age-key"
    path = Path(os.environ.get("TASKLY_AUTH_AGE_IDENTITY", default))
    check_private_file(path)
    return path


def age_command(args: list[str], failure: str, **kwargs) -> bytes:
    try:
        result = subprocess.run(
            args, stderr=subprocess.DEVNULL, check=True, timeout=15, **kwargs,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise RuntimeError(failure) from None
    return result.stdout or b""


def write_encrypted_env(path: Path, values: dict[str, str]) -> None:
    check_new_env(path)
    recipient = age_command(
        ["age-keygen", "-y", str(identity_path())],
        "Could not derive the auth age recipient",
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
    ).decode("ascii").strip()
    contents = "".join(f"{key}={value}\n" for key, value in values.items())
    ciphertext = age_command(
        ["age", "--encrypt", "--recipient", recipient],
        "Could not encrypt the auth environment",
        input=contents.encode("utf-8"), stdout=subprocess.PIPE,
    )
    # Publish a complete file without replacing an environment from a concurrent run.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + ".age.") as output:
        output.write(ciphertext)
        output.flush()
        os.fsync(output.fileno())
        os.link(output.name, encrypted_path(path))


@contextmanager
def environment_file(path: Path) -> Iterator[Path]:
    encrypted = encrypted_path(path)
    if not os.path.lexists(encrypted):
        check_private_file(path)
        yield path.resolve()
        return

    # Compose can open the Linux memory-backed file by path while this context is active.
    check_private_file(encrypted)
    identity = identity_path()
    if not hasattr(os, "memfd_create"):
        raise RuntimeError("Encrypted auth environments require Linux with memfd_create")
    with os.fdopen(os.memfd_create("taskly-auth-env", os.MFD_CLOEXEC), "w+b") as output:
        os.fchmod(output.fileno(), 0o600)
        age_command(
            ["age", "--decrypt", "--identity", str(identity), str(encrypted)],
            "Could not decrypt the auth environment",
            stdin=subprocess.DEVNULL, stdout=output,
        )
        yield Path(f"/proc/{os.getpid()}/fd/{output.fileno()}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="base environment filename, without .age")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not args.command:
        parser.error("a Docker command is required")
    with environment_file(args.path) as path:
        command = [str(path) if arg == "{env_file}" else arg for arg in args.command]
        environment = {**os.environ, "AUTH_ENV_FILE": str(path)}
        return subprocess.run(command, env=environment, check=False).returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError) as error:
        print(f"Auth environment unavailable: {error}", file=sys.stderr)
        sys.exit(1)
