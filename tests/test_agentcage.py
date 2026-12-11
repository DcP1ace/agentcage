"""Unit and optional live Docker integration tests for agentcage."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from agentcage.cloak import audit_workspace, cloak_env_content, redact_output
from agentcage.docker_runner import inspect_docker, run_in_docker_cage
from agentcage.workspace import (
    apply_changes,
    compute_workspace_diff,
    load_history,
    stage_workspace,
    undo_snapshot,
)


class TestSecretCloaking(unittest.TestCase):
    def test_cloak_env_preserves_keys_and_masks_values(self):
        fake_key = "sk-" + "testsecretvalue1234567890"
        raw = (
            "\ufeff# production config\n"
            f"OPENAI_API_KEY={fake_key}\n"
            'DATABASE_URL="postgres://admin:superpass@db:5432/app"\n'
            "EMPTY_VAR=\n"
        )
        cloaked, secrets, next_idx = cloak_env_content(raw)
        self.assertIn("# production config", cloaked)
        self.assertIn("OPENAI_API_KEY=__CAGED_SECRET_1__", cloaked)
        self.assertIn("DATABASE_URL=__CAGED_SECRET_2__", cloaked)
        self.assertIn("EMPTY_VAR=", cloaked)
        self.assertNotIn(fake_key, cloaked)
        self.assertNotIn("superpass", cloaked)
        self.assertEqual(len(secrets), 2)
        self.assertEqual(next_idx, 3)

    def test_cloak_env_handles_utf8_bom_first_key(self):
        fake_key = "sk-" + "bomfirstlinesecret1234567"
        cloaked, secrets, _ = cloak_env_content(f"\ufeffOPENAI_API_KEY={fake_key}\n")
        self.assertEqual(cloaked, "OPENAI_API_KEY=__CAGED_SECRET_1__\n")
        self.assertEqual(secrets, [fake_key])

    def test_redact_output_scrubs_known_and_pattern_secrets(self):
        fake_key = "sk-" + "proj-AbCdEfGhIjKlMnOpQrStUvWx"
        text = f"Leaked: my_custom_token_987654 and {fake_key}"
        cleaned, hits = redact_output(text, known_secrets=["my_custom_token_987654"])
        self.assertNotIn("my_custom_token_987654", cleaned)
        self.assertNotIn(fake_key, cleaned)
        self.assertGreaterEqual(hits, 2)


class TestShadowWorkspaceAndUndo(unittest.TestCase):
    def setUp(self):
        self.host_dir = Path(tempfile.mkdtemp(prefix="agentcage_test_host_"))
        self.fake_host_key = "sk-" + "realhostsecret999999999"
        (self.host_dir / "app.py").write_text("print('v1')\n", encoding="utf-8")
        (self.host_dir / "keep.txt").write_text("original\n", encoding="utf-8")
        (self.host_dir / "remove_me.txt").write_text("bye\n", encoding="utf-8")
        (self.host_dir / ".env").write_text(f"API_KEY={self.fake_host_key}\n", encoding="utf-8")
        (self.host_dir / ".env.example").write_text("API_KEY=replace_me\n", encoding="utf-8")
        (self.host_dir / "private.pem").write_text("-----BEGIN " + "RSA PRIVATE KEY-----\nABC\n", encoding="utf-8")
        self.shadow_dir = None

    def tearDown(self):
        shutil.rmtree(self.host_dir, ignore_errors=True)
        if self.shadow_dir and self.shadow_dir.exists():
            shutil.rmtree(self.shadow_dir, ignore_errors=True)

    def test_stage_diff_apply_and_undo_roundtrip(self):
        self.shadow_dir, cloak_report, baseline = stage_workspace(self.host_dir, cloak_secrets=True)

        # Verify cloaking & omissions in shadow copy
        self.assertIn(".env", cloak_report.cloaked_env_files)
        self.assertIn("private.pem", cloak_report.excluded_secret_files)
        self.assertFalse((self.shadow_dir / "private.pem").exists())
        self.assertIn("__CAGED_SECRET_1__", (self.shadow_dir / ".env").read_text(encoding="utf-8"))
        self.assertEqual((self.shadow_dir / ".env.example").read_text(encoding="utf-8"), "API_KEY=replace_me\n")

        # Simulate agent edits inside shadow workspace (add, modify, delete, tamper .env)
        (self.shadow_dir / "app.py").write_text("print('v2')\n", encoding="utf-8")
        (self.shadow_dir / "nested").mkdir()
        (self.shadow_dir / "nested" / "new_module.py").write_text("x = 42\n", encoding="utf-8")
        (self.shadow_dir / "remove_me.txt").unlink()
        (self.shadow_dir / ".env").write_text("API_KEY=OVERWRITTEN_BY_AGENT\n", encoding="utf-8")

        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, cloak_report, baseline)
        self.assertEqual([c.rel_path for c in diff.added], ["nested/new_module.py"])
        self.assertEqual([c.rel_path for c in diff.modified], ["app.py"])
        self.assertEqual([c.rel_path for c in diff.deleted], ["remove_me.txt"])

        # Apply approved changes
        manifest = apply_changes(self.host_dir, self.shadow_dir, diff, command="test edit")
        self.assertEqual((self.host_dir / "app.py").read_text(encoding="utf-8"), "print('v2')\n")
        self.assertTrue((self.host_dir / "nested" / "new_module.py").exists())
        self.assertFalse((self.host_dir / "remove_me.txt").exists())
        # Host .env MUST remain untouched!
        self.assertEqual(
            (self.host_dir / ".env").read_text(encoding="utf-8"),
            f"API_KEY={self.fake_host_key}\n",
        )
        self.assertEqual(len(load_history(self.host_dir)), 1)

        # Instant undo restores exact pre-run state
        undone = undo_snapshot(self.host_dir, manifest["id"])
        self.assertEqual(undone["id"], manifest["id"])
        self.assertEqual((self.host_dir / "app.py").read_text(encoding="utf-8"), "print('v1')\n")
        self.assertEqual((self.host_dir / "remove_me.txt").read_text(encoding="utf-8"), "bye\n")
        self.assertFalse((self.host_dir / "nested" / "new_module.py").exists())
        self.assertFalse((self.host_dir / "nested").exists())

    def test_symlink_created_in_cage_is_blocked(self):
        self.shadow_dir, cloak_report, baseline = stage_workspace(self.host_dir, cloak_secrets=True)
        link_path = self.shadow_dir / "escape_link.txt"
        try:
            link_path.symlink_to(self.host_dir / ".env")
        except OSError:
            self.skipTest("Symlink creation requires elevated privileges on this Windows host")

        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, cloak_report, baseline)
        self.assertIn("escape_link.txt", diff.blocked_symlinks)
        self.assertEqual(diff.added, [])

    def test_audit_detects_exposed_secrets(self):
        fake_leak = "sk-" + "hardcodedsecretkey1234567890"
        (self.host_dir / "leak.py").write_text(f'KEY = "{fake_leak}"\n', encoding="utf-8")
        report = audit_workspace(self.host_dir)
        self.assertIn(".env", report["exposed_env_files"])
        self.assertIn("private.pem", report["credential_files"])
        self.assertIn(".env", report["unignored_secret_files"])
        self.assertEqual(len(report["inline_secret_leaks"]), 1)
        self.assertLess(report["score"], 50)


class TestLiveDockerCage(unittest.TestCase):
    def test_docker_cage_enforces_offline_readonly_and_cloaking(self):
        if os.environ.get("AGENTCAGE_SKIP_DOCKER_TESTS") == "1":
            self.skipTest("Skipped by AGENTCAGE_SKIP_DOCKER_TESTS=1")
        docker_info = inspect_docker()
        if not docker_info["ok"]:
            self.skipTest(f"Docker not running: {docker_info['error']}")

        host_dir = Path(tempfile.mkdtemp(prefix="agentcage_live_"))
        shadow_dir = None
        try:
            fake_live = "sk-" + "topsecretvalue9876543210"
            (host_dir / ".env").write_text(f"SECRET_TOKEN={fake_live}\n", encoding="utf-8")
            (host_dir / "hello.txt").write_text("before\n", encoding="utf-8")

            shadow_dir, cloak_report, baseline = stage_workspace(host_dir, cloak_secrets=True)
            cmd = (
                "cat .env; "
                "touch /etc/should_fail 2>&1 || true; "
                "echo after > hello.txt; "
                "echo created > generated.txt"
            )
            res = run_in_docker_cage(shadow_dir, cmd, allow_net=False, timeout_sec=15)
            self.assertTrue(res.ok, res.stderr)
            self.assertIn("__CAGED_SECRET_1__", res.stdout)
            self.assertNotIn(fake_live, res.stdout)
            self.assertIn("Read-only file system", res.stdout)

            diff = compute_workspace_diff(host_dir, shadow_dir, cloak_report, baseline)
            self.assertEqual([c.rel_path for c in diff.added], ["generated.txt"])
            self.assertEqual([c.rel_path for c in diff.modified], ["hello.txt"])

            # Apply + Undo roundtrip
            apply_changes(host_dir, shadow_dir, diff, command=cmd)
            self.assertEqual((host_dir / "hello.txt").read_text(encoding="utf-8").strip(), "after")
            self.assertTrue((host_dir / "generated.txt").exists())

            undo_snapshot(host_dir)
            self.assertEqual((host_dir / "hello.txt").read_text(encoding="utf-8").strip(), "before")
            self.assertFalse((host_dir / "generated.txt").exists())
            self.assertIn(fake_live, (host_dir / ".env").read_text(encoding="utf-8"))
        finally:
            shutil.rmtree(host_dir, ignore_errors=True)
            if shadow_dir and shadow_dir.exists():
                shutil.rmtree(shadow_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
