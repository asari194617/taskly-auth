#!/usr/bin/env python3
"""Start the isolated Auth backup scheduler with only its backup settings."""

import json
import os
import subprocess
from pathlib import Path

from auth_env import environment_file


AUTH_HOME = Path("/home/ubuntu/taskly-auth")
COMPOSE_FILE = Path(__file__).resolve().parents[1] / "ops/dagu-backup/compose.yaml"
AUTH_KEYS = ("DB_HOST", "DB_PORT", "MYSQL_USER", "MYSQL_PASSWORD", "MYSQL_DATABASE", "FTP_DIR")
COMMON_KEYS = ("BACKUP_AGE_RECIPIENT", "FTP_HOST", "FTP_USER", "FTP_PASSWORD")
OPTIONAL_KEYS = ("FTP_PORT", "BACKUP_RETENTION_DAYS", "BACKUP_MIN_COPIES")


def parse_env(lines):
    settings = {}
    for line in lines:
        if not line or line.lstrip().startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if separator:
            settings[key] = value
    return settings


def read_auth_env(path):
    with environment_file(path) as source:
        return parse_env(source.read_text(encoding="utf-8").splitlines())


def configure(auth, common, alert):
    settings = {key: auth.get(key, "") for key in AUTH_KEYS}
    settings.update({key: common.get(key, "") for key in COMMON_KEYS})
    missing = [key for key, value in settings.items() if not value]
    if missing:
        raise RuntimeError(f"Missing backup settings: {', '.join(missing)}")

    if settings["MYSQL_DATABASE"] != "taskly_auth":
        raise RuntimeError("Auth backup must target the taskly_auth database")
    remote = settings["FTP_DIR"].rstrip("/")
    if not remote.startswith("/") or remote == (common.get("FTP_DIR") or "/backups").rstrip("/"):
        raise RuntimeError("Auth and Taskly backups must use distinct FTPS directories")
    settings.update({key: common[key] for key in OPTIONAL_KEYS if common.get(key)})
    if alert:
        settings["DISCORD_WEBHOOK_URL"] = alert
    if any("\n" in value or "\r" in value for value in settings.values()):
        raise RuntimeError("Backup settings must fit on a single line")
    return settings


def main():
    common_env = subprocess.check_output(
        ["docker", "inspect", "--format", "{{json .Config.Env}}", "taskly-dagu"],
        text=True,
    )
    os.environ.setdefault(
        "TASKLY_AUTH_AGE_IDENTITY", str(AUTH_HOME.parent / ".config/taskly-auth/env.age-key"),
    )
    auth = read_auth_env(AUTH_HOME / ".env.backup")
    production = read_auth_env(AUTH_HOME / ".env.production")
    settings = configure(auth, parse_env(json.loads(common_env)), production.get("DISCORD_WEBHOOK_URL"))

    # Compose parses the private environment from memory. Docker stores the
    # resolved container settings so the restart policy works after reboot.
    with os.fdopen(os.memfd_create("auth-dagu-backup", os.MFD_CLOEXEC), "w") as prepared:
        os.fchmod(prepared.fileno(), 0o600)
        for key, value in settings.items():
            prepared.write(f"{key}={value}\n")
        prepared.flush()
        env = {**os.environ, "AUTH_DAGU_ENV_FILE": f"/proc/{os.getpid()}/fd/{prepared.fileno()}"}
        compose = ["docker", "compose", "-f", str(COMPOSE_FILE)]
        subprocess.run([*compose, "config", "-q"], env=env, check=True)
        subprocess.run([
            *compose, "run", "--rm", "--no-deps", "scheduler",
            "validate", "/etc/dagu/auth-backup/auth_backup_mysql.yaml",
        ], env=env, check=True)
        subprocess.run([*compose, "up", "-d", "--wait", "--wait-timeout", "30"], env=env, check=True)


if __name__ == "__main__":
    main()
