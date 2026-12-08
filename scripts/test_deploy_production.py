from contextlib import ExitStack
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

module_path = Path(__file__).with_name("deploy-production.py")
spec = importlib.util.spec_from_file_location("deploy_production", module_path)
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)

PREVIOUS = "a" * 40
TARGET = "b" * 40
CURRENT = f"{deploy.IMAGE}:{PREVIOUS}"


def image_archive(tags):
    buffer = io.BytesIO()
    payload = json.dumps([{"RepoTags": tags}]).encode()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        entry = tarfile.TarInfo("manifest.json")
        entry.size = len(payload)
        archive.addfile(entry, io.BytesIO(payload))
    return buffer.getvalue()


class ReleaseArchiveTests(unittest.TestCase):
    def test_accepts_the_checksummed_image_for_this_commit(self):
        image = f"{deploy.IMAGE}:{TARGET}"
        data = image_archive([image])
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "auth.tar"
            deploy.receive_image(io.BytesIO(data), destination, image, hashlib.sha256(data).hexdigest())
            self.assertEqual(destination.read_bytes(), data)

    def test_rejects_an_archive_that_can_replace_the_rollback_tag(self):
        image = f"{deploy.IMAGE}:{TARGET}"
        data = image_archive([image, CURRENT])
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(deploy.ReleaseError):
                deploy.receive_image(io.BytesIO(data), Path(directory) / "auth.tar", image, hashlib.sha256(data).hexdigest())

    def test_rejects_a_mismatched_checksum(self):
        image = f"{deploy.IMAGE}:{TARGET}"
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(deploy.ReleaseError):
                deploy.receive_image(io.BytesIO(image_archive([image])), Path(directory) / "auth.tar", image, "0" * 64)


class RolloutTests(unittest.TestCase):
    def mock_rollout(self):
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        contexts.enter_context(patch.object(deploy, "runtime", return_value=(CURRENT, "healthy", True)))
        contexts.enter_context(patch.object(deploy, "read_command", side_effect=["old-id", "old-id", "linux/amd64"]))
        self.docker = contexts.enter_context(patch.object(subprocess, "run"))
        contexts.enter_context(patch.object(deploy, "pinned_revision", return_value=PREVIOUS))
        self.activate = contexts.enter_context(patch.object(deploy, "compose_up"))
        self.verify = contexts.enter_context(patch.object(deploy, "verify_with_retry"))
        self.change_pin = contexts.enter_context(patch.object(deploy, "update_pin"))

    def test_success_verifies_before_persisting_the_pin(self):
        self.mock_rollout()
        sequence = []
        self.verify.side_effect = lambda *args: sequence.append("verify")
        self.change_pin.side_effect = lambda *args: sequence.append("pin")
        deploy.rollout(TARGET, Path("auth.tar"))
        self.docker.assert_called_once_with(["docker", "image", "load", "--input", "auth.tar"], check=True)
        self.activate.assert_called_once_with(TARGET)
        self.assertEqual(sequence, ["verify", "pin"])

    def test_failed_verification_keeps_the_pin_and_restores_the_previous_image(self):
        self.mock_rollout()
        self.verify.side_effect = [deploy.ReleaseError("unhealthy"), None]
        with self.assertRaisesRegex(deploy.ReleaseError, "unhealthy"):
            deploy.rollout(TARGET, "auth.tar")
        self.assertEqual([call.args for call in self.activate.call_args_list], [(TARGET,), (PREVIOUS,)])
        self.verify.assert_called_with(PREVIOUS, True, verify_methods=False)
        self.change_pin.assert_not_called()

    def test_atomic_pin_update_keeps_flags_contents_and_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            pin = Path(directory) / ".env"
            source = f"AUTH_IMAGE_TAG={PREVIOUS}\r\nAUTH_MIGRATION_READY=1\r\n# retained\r\n"
            pin.write_bytes(source.encode())
            pin.chmod(0o600)
            deploy.update_pin(pin, PREVIOUS, TARGET)
            self.assertEqual(pin.read_bytes(), source.replace(PREVIOUS, TARGET).encode())
            self.assertEqual(pin.stat().st_mode & 0o777, 0o600)

    def test_refuses_an_image_other_than_the_configured_baseline(self):
        with patch.object(deploy, "runtime", return_value=(f"{deploy.IMAGE}:{TARGET}", "healthy", True)):
            with patch.object(deploy, "pinned_revision", return_value=PREVIOUS):
                with patch.object(deploy, "compose_up") as activate:
                    with self.assertRaises(deploy.ReleaseError):
                        deploy.rollout(TARGET, "auth.tar")
        activate.assert_not_called()
