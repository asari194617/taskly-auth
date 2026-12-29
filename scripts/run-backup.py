#!/usr/bin/env python3
"""Run the isolated Auth database backup through Dagu."""

import subprocess
import sys


def main() -> int:
    return subprocess.run([
        "docker", "exec", "taskly-auth-backup-dagu", "dagu", "start",
        "/etc/dagu/auth-backup/auth_backup_mysql.yaml",
    ], check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
