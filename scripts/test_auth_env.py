import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from auth_env import encrypted_path, environment_file, write_encrypted_env


ROOT = Path(__file__).resolve().parents[1]
VALUE = "fixture-$literal=value"
CONTENTS = f"AUTH_ENV_TEST={VALUE}\n"


class LegacyEnvironmentTests(unittest.TestCase):
    def test_uses_a_private_existing_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.backup"
            path.write_text(CONTENTS, encoding="utf-8")
            path.chmod(0o600)
            with environment_file(path) as usable:
                self.assertEqual(usable.read_text(encoding="utf-8"), CONTENTS)
            with self.assertRaisesRegex(RuntimeError, "already exists"):
                write_encrypted_env(path, {})


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "age is required")
class EncryptedEnvironmentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / ".env.production"
        self.identity = Path(directory.name) / "test.age-key"
        subprocess.run(
            ["age-keygen", "-o", str(self.identity)], check=True, stderr=subprocess.PIPE,
        )
        identity_env = patch.dict(os.environ, {"TASKLY_AUTH_AGE_IDENTITY": str(self.identity)})
        identity_env.start()
        self.addCleanup(identity_env.stop)

    def write_environment(self):
        write_encrypted_env(self.path, {"AUTH_ENV_TEST": VALUE})
        return encrypted_path(self.path)

    def test_publishes_only_ciphertext_and_refuses_replacement(self):
        ciphertext = self.write_environment()
        self.assertEqual(ciphertext.stat().st_mode & 0o777, 0o600)
        self.assertIn(b"age-encryption.org/v1", ciphertext.read_bytes())
        self.assertNotIn(CONTENTS.encode(), ciphertext.read_bytes())
        self.assertFalse(self.path.exists())
        with self.assertRaisesRegex(RuntimeError, "already exists"):
            self.write_environment()
        result = subprocess.check_output(["age", "-d", "-i", str(self.identity), str(ciphertext)])
        self.assertEqual(result, CONTENTS.encode())

    def test_missing_identity_leaves_no_environment(self):
        self.identity.unlink()
        with self.assertRaises(FileNotFoundError):
            self.write_environment()
        self.assertEqual(list(self.path.parent.iterdir()), [])

    @unittest.skipUnless(hasattr(os, "memfd_create"), "Linux memfd is required")
    def test_reopens_the_decrypted_config_in_a_child_and_closes_it_afterward(self):
        self.write_environment()
        with environment_file(self.path) as usable:
            output = subprocess.check_output(
                [sys.executable, "-c", "import sys; sys.stdout.write(open(sys.argv[1]).read())", str(usable)],
                text=True,
            )
            self.assertEqual(output, CONTENTS)
        self.assertFalse(usable.exists())
        self.assertFalse(self.path.exists())

    @unittest.skipUnless(hasattr(os, "memfd_create"), "Linux memfd is required")
    def test_invalid_ciphertext_never_falls_back_to_the_legacy_config(self):
        ciphertext = self.write_environment()
        ciphertext.write_text("invalid", encoding="utf-8")
        self.path.write_text(CONTENTS, encoding="utf-8")
        self.path.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, "Could not decrypt"):
            with environment_file(self.path):
                self.fail("Invalid ciphertext should stop before Docker runs")

    @unittest.skipUnless(hasattr(os, "memfd_create"), "Linux memfd is required")
    @unittest.skipUnless(shutil.which("docker"), "Docker Compose is required")
    def test_compose_can_read_encrypted_config_with_raw_values(self):
        self.write_environment()
        for compose in ("compose.prod.yaml", "compose.stage.yaml"):
            with self.subTest(compose=compose):
                output = subprocess.check_output(
                    [sys.executable, str(ROOT / "scripts/auth_env.py"), str(self.path),
                     "--", "docker", "compose", "-f", str(ROOT / compose),
                     "config", "--format", "json"],
                    env={**os.environ, "AUTH_IMAGE_TAG": "test"},
                    text=True,
                )
                config = json.loads(output)
                rendered = config["services"]["auth"]["environment"]["AUTH_ENV_TEST"]
                # Compose can escape dollar signs when rendering reusable config.
                self.assertEqual(rendered.replace("$$", "$"), VALUE)
