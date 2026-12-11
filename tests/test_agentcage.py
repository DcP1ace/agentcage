"""Unit and optional live Docker integration tests for agentcage."""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agentcage import cli, config, docker_runner, workspace
from agentcage.cloak import (
    audit_workspace,
    cloak_env_content,
    redact_output,
    validate_env_var_name,
)
from agentcage.config import (
    _parse_simple_toml,
    init_project_config,
    load_project_config,
    parse_toml_text,
)
from agentcage.docker_runner import RunResult, inspect_docker, run_in_docker_cage
from agentcage.workspace import (
    apply_changes,
    compute_workspace_diff,
    filter_workspace_diff,
    load_history,
    matches_allow_write,
    prune_snapshots,
    resolve_pass_env,
    show_snapshot,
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

    def test_cloak_env_masks_multiline_values(self):
        raw = 'CERT="first line\n# second line\nthird line"\nTOKEN=next-value\n'
        cloaked, secrets, _ = cloak_env_content(raw)
        self.assertEqual(cloaked, "CERT=__CAGED_SECRET_1__\nTOKEN=__CAGED_SECRET_2__\n")
        self.assertEqual(secrets, ["first line\n# second line\nthird line", "next-value"])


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

    @unittest.skipUnless(shutil.which("git"), "Git is required to check ignore rules")
    def test_audit_respects_tracked_paths_and_gitignore_exceptions(self):
        subprocess.run(["git", "init", "-q"], cwd=self.host_dir, check=True, capture_output=True)
        (self.host_dir / ".gitignore").write_text("*.key\n!keep.key\n", encoding="utf-8")
        for name in ("ignored.key", "keep.key", "tracked.key"):
            (self.host_dir / name).write_text("audit fixture", encoding="utf-8")
        subprocess.run(
            ["git", "add", "--force", "tracked.key"], cwd=self.host_dir, check=True, capture_output=True,
        )
        report = audit_workspace(self.host_dir)
        self.assertIn("ignored.key", report["credential_files"])
        self.assertNotIn("ignored.key", report["unignored_secret_files"])
        self.assertIn("keep.key", report["unignored_secret_files"])
        self.assertIn("tracked.key", report["unignored_secret_files"])

    def test_unparseable_env_files_are_omitted(self):
        (self.host_dir / ".env.invalid").write_text('TOKEN="unfinished\n', encoding="utf-8")
        (self.host_dir / ".env.encoding").write_bytes(bytes([0xFF]))
        self.shadow_dir, report, _ = stage_workspace(self.host_dir)
        self.assertEqual(
            set(report.excluded_secret_files), {".env.invalid", ".env.encoding", "private.pem"},
        )
        self.assertFalse((self.shadow_dir / ".env.invalid").exists())
        self.assertFalse((self.shadow_dir / ".env.encoding").exists())

    def test_conflict_with_file_omitted_from_staging(self):
        (self.host_dir / "large.txt").write_bytes(b"x" * 65)
        self.shadow_dir, report, baseline = stage_workspace(self.host_dir, max_file_bytes=64)
        (self.shadow_dir / "large.txt").write_text("replacement", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Workspace conflict"):
            compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline)
        self.assertEqual((self.host_dir / "large.txt").read_bytes(), b"x" * 65)

    def test_changes_after_preview_stop_the_entire_writeback(self):
        self.shadow_dir, report, baseline = stage_workspace(self.host_dir)
        (self.shadow_dir / "app.py").write_text("print('from cage')\n", encoding="utf-8")
        (self.shadow_dir / "new.txt").write_text("from cage\n", encoding="utf-8")
        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline)
        (self.host_dir / "new.txt").write_text("from editor\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Workspace conflict"):
            apply_changes(self.host_dir, self.shadow_dir, diff, "write")
        self.assertEqual((self.host_dir / "app.py").read_text(encoding="utf-8"), "print('v1')\n")
        self.assertEqual((self.host_dir / "new.txt").read_text(encoding="utf-8"), "from editor\n")
        self.assertEqual(load_history(self.host_dir), [])

    def test_unfinished_snapshot_can_be_undone(self):
        self.shadow_dir, report, baseline = stage_workspace(self.host_dir)
        (self.shadow_dir / "app.py").write_text("v2\n", encoding="utf-8")
        (self.shadow_dir / "keep.txt").write_text("new\n", encoding="utf-8")
        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline)
        copy_file = workspace._copy_into_workspace

        def interrupted_copy(src, host_root, rel_path, *states):
            if rel_path == "keep.txt":
                raise OSError("simulated write failure")
            return copy_file(src, host_root, rel_path, *states)

        with patch.object(workspace, "_copy_into_workspace", side_effect=interrupted_copy):
            with self.assertRaisesRegex(ValueError, "requires recovery"):
                apply_changes(self.host_dir, self.shadow_dir, diff, "write")
        self.assertEqual(load_history(self.host_dir)[0]["status"], "pending")
        self.assertEqual((self.host_dir / "app.py").read_text(encoding="utf-8"), "v2\n")
        undo_snapshot(self.host_dir)
        self.assertEqual((self.host_dir / "app.py").read_text(encoding="utf-8"), "print('v1')\n")
        self.assertEqual((self.host_dir / "keep.txt").read_text(encoding="utf-8"), "original\n")
        self.assertTrue(load_history(self.host_dir)[0]["undone"])

    def test_undo_preserves_newer_user_edits(self):
        self.shadow_dir, report, baseline = stage_workspace(self.host_dir)
        (self.shadow_dir / "app.py").write_text("v2\n", encoding="utf-8")
        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline)
        apply_changes(self.host_dir, self.shadow_dir, diff, "write")
        edited = self.host_dir / "app.py"
        edited.write_text("from editor\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "changed after snapshot"):
            undo_snapshot(self.host_dir)
        self.assertEqual(edited.read_text(encoding="utf-8"), "from editor\n")

    def test_undo_supports_legacy_snapshots(self):
        snap_id = "20261211-090512-1234"
        state = self.host_dir / ".agentcage"
        backup = state / "snapshots" / snap_id / "backup"
        backup.mkdir(parents=True)
        (backup / "app.py").write_text("legacy original\n", encoding="utf-8")
        entry = {"id": snap_id, "modified": ["app.py"], "added": [], "deleted": [], "undone": False}
        (state / "history.json").write_text(json.dumps([entry]), encoding="utf-8")
        alternate_root = self.host_dir / ".." / self.host_dir.name
        self.assertEqual(load_history(alternate_root), [entry])
        undo_snapshot(self.host_dir)
        self.assertEqual((self.host_dir / "app.py").read_text(encoding="utf-8"), "legacy original\n")

    def test_large_text_patch_keeps_its_last_line(self):
        self.shadow_dir, report, baseline = stage_workspace(self.host_dir)
        (self.shadow_dir / "large.txt").write_text("".join(f"line {i}\n" for i in range(150)), encoding="utf-8")
        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline)
        self.assertEqual(diff.added[0].diff_lines[-1].replace(r"\r", ""), "+line 149")

    def test_large_preview_is_omitted_without_running_the_text_differ(self):
        self.shadow_dir, report, baseline = stage_workspace(self.host_dir)
        big = b"x" * (workspace.MAX_PREVIEW_BYTES + 1)
        (self.shadow_dir / "big.txt").write_bytes(big)
        (self.shadow_dir / "many-lines.txt").write_bytes(b"a\n" * (workspace.MAX_PREVIEW_LINES + 1))
        with patch.object(workspace.difflib, "unified_diff", side_effect=AssertionError("oversize patch")):
            diff = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline)
        self.assertEqual([change.diff_lines for change in diff.added], [[], []])
        self.assertIn("per file version", diff.added[0].preview_note)
        self.assertIn("input lines", diff.added[1].preview_note)
        output = io.StringIO()
        with redirect_stdout(output):
            cli._print_diff_summary(diff)
        self.assertIn("Preview omitted", output.getvalue())
        manifest = apply_changes(self.host_dir, self.shadow_dir, diff, "write large file")
        self.assertEqual((self.host_dir / "big.txt").read_bytes(), big)
        shown = show_snapshot(self.host_dir, manifest["id"])
        self.assertEqual(shown["files"][0]["preview_note"], diff.added[0].preview_note)
        undo_snapshot(self.host_dir)
        self.assertFalse((self.host_dir / "big.txt").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits required")
    def test_mode_only_changes_follow_scope_approval_and_undo(self):
        host = self.host_dir / "app.py"
        host.chmod(0o644)
        self.shadow_dir, report, baseline = stage_workspace(self.host_dir)
        (self.shadow_dir / "app.py").chmod(0o755)
        blocked = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline, allow_write=["docs/*"])
        self.assertTrue(blocked.is_empty)
        self.assertEqual(blocked.blocked_scope_writes, ["app.py"])
        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline)
        change, = diff.modified
        self.assertEqual(change.before_hash, change.after_hash)
        self.assertEqual((change.before_mode, change.after_mode), (0o644, 0o755))
        with patch("builtins.input", return_value="n") as prompt, redirect_stdout(io.StringIO()):
            self.assertTrue(cli._select_changes_interactively(diff).is_empty)
        self.assertIn("0644 -> 0755", prompt.call_args.args[0])
        self.assertEqual(stat.S_IMODE(host.stat().st_mode), 0o644)

        manifest = apply_changes(self.host_dir, self.shadow_dir, diff, "make executable")
        self.assertEqual(stat.S_IMODE(host.stat().st_mode), 0o755)
        file, = show_snapshot(self.host_dir, manifest["id"])["files"]
        self.assertEqual((file["before_mode"], file["after_mode"]), (0o644, 0o755))
        host.chmod(0o744)
        self.assertTrue(show_snapshot(self.host_dir, manifest["id"])["files"][0]["drifted"])
        with self.assertRaisesRegex(ValueError, "changed after snapshot"):
            undo_snapshot(self.host_dir)
        host.chmod(0o755)
        undo_snapshot(self.host_dir)
        self.assertEqual(stat.S_IMODE(host.stat().st_mode), 0o644)

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits required")
    def test_mode_drift_on_either_side_invalidates_approval(self):
        host = self.host_dir / "app.py"
        host.chmod(0o644)
        self.shadow_dir, report, baseline = stage_workspace(self.host_dir)
        shadow = self.shadow_dir / "app.py"
        shadow.chmod(0o755)
        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline)
        for path, expected in [(host, 0o644), (shadow, 0o755)]:
            with self.subTest(path=path):
                path.chmod(0o744)
                with self.assertRaisesRegex(ValueError, "Workspace conflict"):
                    apply_changes(self.host_dir, self.shadow_dir, diff, "make executable")
                path.chmod(expected)
        self.assertEqual(load_history(self.host_dir), [])

    def test_snapshot_shows_reviewed_patch_after_host_drift_and_redacts_values(self):
        self.shadow_dir, report, baseline = stage_workspace(self.host_dir)
        secret = "private-fixture-value-12345"
        (self.shadow_dir / "app.py").write_bytes(f"approved {secret}\n".encode("utf-8"))
        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline)
        manifest = apply_changes(self.host_dir, self.shadow_dir, diff, "write", redaction_secrets=[secret])
        host = self.host_dir / "app.py"
        host.write_text("unrelated edit\n", encoding="utf-8")
        for remove in (False, True):
            if remove:
                host.unlink()
            shown = show_snapshot(self.host_dir, manifest["id"])
            file, = shown["files"]
            self.assertTrue(file["drifted"])
            self.assertIn("+approved [REDACTED_BY_AGENTCAGE]", file["diff_lines"])
            self.assertNotIn("unrelated edit", str(shown))
            self.assertNotIn(secret, str(shown))

        # Older snapshots only had hashes and a backup, so a drifted patch is unavailable.
        manifest.pop("recorded_preview")
        history_path = self.host_dir / ".agentcage" / "history.json"
        history_path.write_text(json.dumps([manifest]), encoding="utf-8")
        legacy_file, = show_snapshot(self.host_dir, manifest["id"])["files"]
        self.assertEqual(legacy_file["diff_lines"], [])
        self.assertIn("older snapshot", legacy_file["preview_note"])

    def test_reparse_point_is_rejected_during_path_validation(self):
        reparse = SimpleNamespace(
            st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
        )
        with patch.object(workspace, "_lstat", return_value=reparse):
            with self.assertRaisesRegex(ValueError, "Link blocked"):
                workspace._workspace_file(self.host_dir, "nested/file.txt")

    def test_validate_and_resolve_pass_env(self):
        self.assertEqual(validate_env_var_name("OPENAI_API_KEY"), "OPENAI_API_KEY")
        for bad in ("OPENAI_API_KEY=secret", "1BAD", "BAD-NAME", "FOO;BAR", ""):
            with self.assertRaises(ValueError):
                validate_env_var_name(bad)

        # Fallback to .env when not in host os.environ
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("API_KEY", None)
            resolved = resolve_pass_env(self.host_dir, ["API_KEY", "API_KEY"])
            self.assertEqual(resolved, {"API_KEY": self.fake_host_key})

        # Host environment takes precedence over .env
        host_override = "sk-" + "hostoverridevalue1234567"
        with patch.dict(os.environ, {"API_KEY": host_override}):
            resolved = resolve_pass_env(self.host_dir, ["API_KEY"])
            self.assertEqual(resolved, {"API_KEY": host_override})

        # Missing variable fails fast
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MISSING_CAGE_VAR", None)
            with self.assertRaisesRegex(ValueError, "was not found"):
                resolve_pass_env(self.host_dir, ["MISSING_CAGE_VAR"])

    def test_redact_output_scrubs_multiline_secret_segments(self):
        secret = "line-one-secret-token-1234\nline-two-secret-token-5678"
        cleaned, hits = redact_output("leaked: line-two-secret-token-5678\n", known_secrets=[secret])
        self.assertNotIn("line-two-secret-token-5678", cleaned)
        self.assertGreaterEqual(hits, 1)

    def test_terminal_keeps_untrusted_text_inert_and_scrubs_explicit_values(self):
        secret = "fixture-one\nshort"
        output, hits = redact_output("item: short", known_secrets=[secret])
        self.assertEqual(output, "item: [REDACTED_BY_AGENTCAGE]")
        self.assertEqual(hits, 1)
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli._print_file_patch("test\rname.txt", "added", ["+short\x00"], [secret])
        self.assertIn(r"test\rname.txt", buf.getvalue())
        self.assertIn(r"+[REDACTED_BY_AGENTCAGE]\x00", buf.getvalue())
        self.assertNotIn("\r", buf.getvalue())

    def test_project_config_requires_consent_for_execution_settings(self):
        (self.host_dir / ".agentcage.toml").write_text(
            'image = "python:3.11-slim"\nallow_net = true\npass_env = ["ACAGE_FIXTURE"]\n'
            'cpus = "2"\nallow_write = ["src/**"]\nextra_exclude = ["keep.txt"]\n',
            encoding="utf-8",
        )
        base_args = ["run", "--cwd", str(self.host_dir)]
        happy = RunResult(True, 0, "", "", 1, "python:3.12-slim")
        with (
            patch.dict(os.environ, {"ACAGE_FIXTURE": "fixture"}),
            patch.object(cli, "inspect_docker", return_value={"ok": True}),
            patch.object(cli, "run_in_docker_cage", return_value=happy) as run,
            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(cli.main([*base_args, "--", "python3", "-V"]), 0)
            untrusted = run.call_args.kwargs
            self.assertIsNone(untrusted["image"])
            self.assertFalse(untrusted["allow_net"])
            self.assertEqual(untrusted["pass_env"], {})
            self.assertEqual(untrusted["cpus"], "1.5")
            self.assertEqual(cli.main([*base_args, "--trust-config", "--offline", "--", "python3", "-V"]), 0)
            trusted = run.call_args.kwargs
            self.assertEqual(trusted["image"], "python:3.11-slim")
            self.assertFalse(trusted["allow_net"])
            self.assertEqual(trusted["pass_env"], {"ACAGE_FIXTURE": "fixture"})
            self.assertEqual(trusted["cpus"], "2")

    def test_failed_run_and_timeout_do_not_apply_changes_automatically(self):
        for timed_out in (False, True):
            with self.subTest(timed_out=timed_out):
                exit_code = 124 if timed_out else 1

                def fail(**arguments):
                    (arguments["shadow_dir"] / "keep.txt").write_text("new\n", encoding="utf-8")
                    return RunResult(False, exit_code, "", "", 1, "python:3.12-slim", timed_out=timed_out)

                with (
                    patch.object(cli, "inspect_docker", return_value={"ok": True}),
                    patch.object(cli, "run_in_docker_cage", side_effect=fail),
                    patch("builtins.input", side_effect=AssertionError("no approval for this run")),
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()),
                ):
                    mode = [] if timed_out else ["--yes"]
                    code = cli.main(["run", "--cwd", str(self.host_dir), *mode, "--", "python3", "-V"])
                self.assertEqual(code, exit_code)
                self.assertEqual((self.host_dir / "keep.txt").read_text(encoding="utf-8"), "original\n")
                self.assertEqual(load_history(self.host_dir), [])

    def test_audit_ignore_pragma_and_cli_strict_and_fail_under(self):
        clean_dir = Path(tempfile.mkdtemp(prefix="agentcage_audit_"))
        try:
            fake_leak = "sk-" + "leakedtoken1234567890abcdef"
            (clean_dir / "fixture.py").write_text(
                f'DEMO = "{fake_leak}"  # agentcage: ignore\n', encoding="utf-8"
            )
            report = audit_workspace(clean_dir)
            self.assertEqual(report["inline_secret_leaks"], [])
            self.assertEqual(report["score"], 100)

            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = cli.main(["audit", "--strict", "--fail-under", "100", "--json", str(clean_dir)])
            self.assertEqual(rc, 0)
            payload = json.loads(buf_out.getvalue())
            self.assertTrue(payload["passed"])

            # Add an unignored real leak -> both --strict and --fail-under must fail
            (clean_dir / "bad.py").write_text(f'REAL = "{fake_leak}"\n', encoding="utf-8")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc_strict = cli.main(["audit", "--strict", str(clean_dir)])
            self.assertEqual(rc_strict, 1)
            self.assertIn("Audit gate failed", buf_err.getvalue())

            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc_score = cli.main(["audit", "--fail-under", "95", "--json", str(clean_dir)])
            self.assertEqual(rc_score, 1)
            self.assertFalse(json.loads(buf_out.getvalue())["passed"])
        finally:
            shutil.rmtree(clean_dir, ignore_errors=True)

    def test_apply_creates_gitignore_and_prune_preserves_pending(self):
        # Prune on workspace with no .agentcage dir does not create one
        empty_res = prune_snapshots(self.host_dir, keep=5)
        self.assertEqual(empty_res["removed_ids"], [])
        self.assertFalse((self.host_dir / ".agentcage").exists())

        # Create 3 applied snapshots, undo the 1st, then simulate a 4th pending recovery snapshot
        snap_ids: list[str] = []
        for idx in range(3):
            sh_dir, report, baseline = stage_workspace(self.host_dir)
            try:
                (sh_dir / "app.py").write_text(f"print('v{idx + 2}')\n", encoding="utf-8")
                diff = compute_workspace_diff(self.host_dir, sh_dir, report, baseline)
                manifest = apply_changes(self.host_dir, sh_dir, diff, f"step-{idx}")
                snap_ids.append(manifest["id"])
            finally:
                shutil.rmtree(sh_dir, ignore_errors=True)

        # Verify automatic .agentcage/.gitignore was created
        gi = self.host_dir / ".agentcage" / ".gitignore"
        self.assertTrue(gi.exists())
        self.assertIn("*", gi.read_text(encoding="utf-8").splitlines())

        # Undo the latest snapshot so we have 2 active + 1 undone
        undo_snapshot(self.host_dir)

        # Create an orphan snapshot directory to ensure prune cleans it too
        orphan = self.host_dir / ".agentcage" / "snapshots" / "20200101-000000-000001"
        orphan.mkdir(parents=True)
        (orphan / "junk.txt").write_text("orphan data\n", encoding="utf-8")

        # Create a pending recovery snapshot (must NEVER be pruned)
        self.shadow_dir, report, baseline = stage_workspace(self.host_dir)
        (self.shadow_dir / "app.py").write_text("print('pending')\n", encoding="utf-8")
        (self.shadow_dir / "keep.txt").write_text("pending-fail\n", encoding="utf-8")
        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline)
        copy_file = workspace._copy_into_workspace

        def fail_second(src, host_root, rel_path, *states):
            if rel_path == "keep.txt":
                raise OSError("boom")
            return copy_file(src, host_root, rel_path, *states)

        with patch.object(workspace, "_copy_into_workspace", side_effect=fail_second):
            with self.assertRaisesRegex(ValueError, "requires recovery"):
                apply_changes(self.host_dir, self.shadow_dir, diff, "pending-step")

        pending_id = load_history(self.host_dir)[-1]["id"]

        # Prune keeping 1 active snapshot -> removes 1 old active + 1 undone + 1 orphan, keeps 1 active + 1 pending
        res = prune_snapshots(self.host_dir, keep=1)
        self.assertGreater(res["freed_bytes"], 0)
        self.assertEqual(res["kept"], 2)
        self.assertEqual(res["skipped_pending"], [pending_id])
        self.assertIn(snap_ids[0], res["removed_ids"])
        self.assertIn(snap_ids[2], res["removed_ids"])
        self.assertIn("20200101-000000-000001", res["removed_ids"])
        self.assertFalse(orphan.exists())
        self.assertTrue((self.host_dir / ".agentcage" / "snapshots" / pending_id).exists())

        # Prune with keep=0 (--all) still preserves pending snapshot
        res_all = prune_snapshots(self.host_dir, keep=0)
        self.assertEqual(res_all["kept"], 1)
        self.assertEqual(res_all["skipped_pending"], [pending_id])
        self.assertEqual([e["id"] for e in load_history(self.host_dir)], [pending_id])

    def test_docker_runner_never_places_pass_env_value_in_argv_and_streams(self):
        fake_secret = "tok_" + "never_in_docker_argv_777"
        captured: dict = {}

        class FakeProc:
            def __init__(self, cmd, **kwargs):
                captured["cmd"] = list(cmd)
                captured["env"] = dict(kwargs.get("env") or {})
                captured["env_file"] = Path(cmd[cmd.index("--env-file") + 1])
                captured["env_data"] = captured["env_file"].read_text(encoding="utf-8")
                self.stdout = io.BytesIO(b"line1\nline2\n")
                self.stderr = io.BytesIO(b"warn1\n")
                self.stdin = None

            def wait(self, timeout=None):
                return 0

        out_lines: list[str] = []
        err_lines: list[str] = []
        with patch("agentcage.docker_runner.subprocess.Popen", side_effect=FakeProc):
            res = run_in_docker_cage(
                self.host_dir,
                ["python3", "-V"],
                image="python:3.12-slim",
                pass_env={"OPENAI_API_KEY": fake_secret},
                on_stdout_line=out_lines.append,
                on_stderr_line=err_lines.append,
            )

        self.assertTrue(res.ok)
        self.assertEqual(out_lines, ["line1\n", "line2\n"])
        self.assertEqual(err_lines, ["warn1\n"])
        # Fallback values go only into the short-lived container environment file.
        self.assertNotIn(fake_secret, " ".join(captured["cmd"]))
        self.assertEqual(captured["env"].get("OPENAI_API_KEY"), os.environ.get("OPENAI_API_KEY"))
        self.assertEqual(captured["env_data"], f"OPENAI_API_KEY={fake_secret}\n")
        self.assertFalse(captured["env_file"].exists())

    def test_stream_limits_omit_oversized_lines_and_bound_capture(self):
        pipe = io.BytesIO(b"a" * 48 + b"\nshort\nmore\n")
        capture, live = [], []
        with (
            patch.object(docker_runner, "MAX_OUTPUT_LINE_BYTES", 16),
            patch.object(docker_runner, "MAX_CAPTURE_CHARS", 8),
        ):
            docker_runner._pump_stream(pipe, capture, live.append)
        self.assertEqual(live, ["[agentcage: oversized output line omitted]\n", "short\n", "more\n"])
        self.assertEqual(capture, ["[agentcage: additional captured output omitted]\n"])

    def test_config_toml_parser_fallback_init_and_validation(self):
        sample_toml = """
# project config
image = "node:22-slim"  # inline comment
allow_net = true
memory = "1g"
cpus = 2.0
pids_limit = 64
timeout = 300
pass_env = [
  "OPENAI_API_KEY", # comment inside array
  "ANTHROPIC_API_KEY",
]
allow_write = ["src/**", "tests/"]
extra_exclude = ["config/secrets.yaml", "*.p8"]
"""
        for parser_fn in (parse_toml_text, _parse_simple_toml):
            parsed = parser_fn(sample_toml)
            self.assertEqual(parsed["image"], "node:22-slim")
            self.assertTrue(parsed["allow_net"])
            self.assertEqual(parsed["cpus"], 2.0)
            self.assertEqual(parsed["pids_limit"], 64)
            self.assertEqual(parsed["pass_env"], ["OPENAI_API_KEY", "ANTHROPIC_API_KEY"])
            self.assertEqual(parsed["allow_write"], ["src/**", "tests/"])
            self.assertEqual(parsed["extra_exclude"], ["config/secrets.yaml", "*.p8"])

        # init_project_config creates readable config and refuses overwrite unless force=True
        cfg_path = init_project_config(self.host_dir, image="python:3.12-slim")
        self.assertTrue(cfg_path.exists())
        loaded = load_project_config(self.host_dir)
        self.assertEqual(loaded.image, "python:3.12-slim")
        self.assertFalse(loaded.allow_net)
        with self.assertRaisesRegex(ValueError, "already exists"):
            init_project_config(self.host_dir)

        init_project_config(self.host_dir, image="node:22-slim", force=True)
        self.assertEqual(load_project_config(self.host_dir).image, "node:22-slim")

        # Unknown key rejected strictly (fail closed on typos)
        cfg_path.write_text('allow_network = true\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Unknown key"):
            load_project_config(self.host_dir)

        # Invalid pass_env entry rejected
        cfg_path.write_text('pass_env = ["OPENAI_API_KEY=bad"]\n', encoding="utf-8")
        with self.assertRaises(ValueError):
            load_project_config(self.host_dir)

    def test_extra_exclude_applies_to_audit_and_staging(self):
        (self.host_dir / "config").mkdir()
        (self.host_dir / "config" / "secrets.yaml").write_text("token: hidden\n", encoding="utf-8")
        (self.host_dir / ".agentcage.toml").write_text(
            'extra_exclude = ["config/secrets.yaml", "*.p8"]\n', encoding="utf-8"
        )
        cfg = load_project_config(self.host_dir)
        audit = audit_workspace(self.host_dir, extra_exclude=cfg.extra_exclude)
        self.assertIn("config/secrets.yaml", audit["credential_files"])

        self.shadow_dir, report, _ = stage_workspace(self.host_dir, extra_exclude=cfg.extra_exclude)
        self.assertIn("config/secrets.yaml", report.excluded_secret_files)
        self.assertFalse((self.shadow_dir / "config" / "secrets.yaml").exists())

    def test_policy_and_explicit_exclusions_are_protected_without_cloaking(self):
        (self.host_dir / ".agentcage.toml").write_text("allow_net = false\n", encoding="utf-8")
        (self.host_dir / ".env.example").write_text("EXAMPLE=value\n", encoding="utf-8")
        rules = [".env.example"]
        self.shadow_dir, report, baseline = stage_workspace(
            self.host_dir, cloak_secrets=False, extra_exclude=rules,
        )
        self.assertFalse((self.shadow_dir / ".agentcage.toml").exists())
        self.assertFalse((self.shadow_dir / ".env.example").exists())
        self.assertTrue((self.shadow_dir / ".env").is_file())
        (self.shadow_dir / ".agentcage.toml").write_text("allow_net = false\n", encoding="utf-8")
        diff = compute_workspace_diff(self.host_dir, self.shadow_dir, report, baseline, extra_exclude=rules)
        self.assertTrue(diff.is_empty)
        self.assertIn(".agentcage.toml", diff.blocked_secret_writes)

    def test_allow_write_scope_and_select_and_show_snapshot(self):
        # Glob matching checks
        self.assertTrue(matches_allow_write("src/app.py", ["src/**"]))
        self.assertTrue(matches_allow_write("src/sub/mod.py", ["src/**/*.py"]))
        self.assertTrue(matches_allow_write("src/app.py", ["src/**/*.py"]))
        self.assertFalse(matches_allow_write("src/readme.md", ["src/**/*.py"]))
        self.assertTrue(matches_allow_write("src/app.py", ["src"]))
        self.assertFalse(matches_allow_write("src2/app.py", ["src"]))

        # Prepare workspace with src/ files
        (self.host_dir / "src").mkdir()
        (self.host_dir / "src" / "a.py").write_text("a = 1\n", encoding="utf-8")
        (self.host_dir / "src" / "b.py").write_text("b = 1\n", encoding="utf-8")

        self.shadow_dir, report, baseline = stage_workspace(self.host_dir)
        (self.shadow_dir / "src" / "a.py").write_text("a = 2\n", encoding="utf-8")
        (self.shadow_dir / "src" / "b.py").write_text("b = 2\n", encoding="utf-8")
        (self.shadow_dir / "app.py").write_text("print('out-of-scope')\n", encoding="utf-8")
        (self.shadow_dir / "remove_me.txt").unlink()

        diff = compute_workspace_diff(
            self.host_dir, self.shadow_dir, report, baseline, allow_write=["src/**"]
        )
        self.assertEqual([c.rel_path for c in diff.modified], ["src/a.py", "src/b.py"])
        self.assertIn("app.py", diff.blocked_scope_writes)
        self.assertIn("remove_me.txt", diff.blocked_scope_writes)

        # Interactive [s]elect: inspect diff on src/a.py then accept, skip src/b.py
        answers = iter(["d", "y", "n"])
        buf = io.StringIO()
        with patch("builtins.input", side_effect=lambda _: next(answers)), redirect_stdout(buf):
            filtered = cli._select_changes_interactively(diff)
        self.assertEqual([c.rel_path for c in filtered.modified], ["src/a.py"])
        self.assertIn("+a = 2", buf.getvalue())
        with patch("builtins.input", side_effect=["y", "q"]), redirect_stdout(io.StringIO()):
            self.assertTrue(cli._select_changes_interactively(diff).is_empty)

        manifest = apply_changes(self.host_dir, self.shadow_dir, filtered, "select-test")
        self.assertEqual((self.host_dir / "src" / "a.py").read_text(encoding="utf-8"), "a = 2\n")
        self.assertEqual((self.host_dir / "src" / "b.py").read_text(encoding="utf-8"), "b = 1\n")
        self.assertEqual((self.host_dir / "app.py").read_text(encoding="utf-8"), "print('v1')\n")

        # `show_snapshot` displays active diff accurately
        shown = show_snapshot(self.host_dir, manifest["id"])
        self.assertEqual(shown["status"], "applied")
        self.assertEqual(len(shown["files"]), 1)
        self.assertFalse(shown["files"][0]["drifted"])
        self.assertTrue(any("+a = 2" in ln for ln in shown["files"][0]["diff_lines"]))

        # Undo and confirm `show_snapshot` marks it undone cleanly
        undo_snapshot(self.host_dir, manifest["id"])
        shown_after = show_snapshot(self.host_dir, manifest["id"])
        self.assertEqual(shown_after["status"], "undone")
        self.assertEqual(shown_after["files"][0]["diff_lines"], shown["files"][0]["diff_lines"])


class TestLiveDockerCage(unittest.TestCase):
    def setUp(self):
        encoding = patch.dict(os.environ, {"PYTHONIOENCODING": "utf-8"})
        encoding.start()
        self.addCleanup(encoding.stop)
        if os.environ.get("AGENTCAGE_SKIP_DOCKER_TESTS") == "1":
            self.skipTest("Skipped by AGENTCAGE_SKIP_DOCKER_TESTS=1")
        docker_info = inspect_docker()
        if not docker_info["ok"]:
            self.skipTest(f"Docker not running: {docker_info['error']}")

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits required")
    def test_cli_approves_mode_only_docker_changes(self):
        with tempfile.TemporaryDirectory(prefix="agentcage_modes_") as directory:
            script = Path(directory) / "script.sh"
            script.write_bytes(b"#!/bin/sh\necho ready\n")
            script.chmod(0o644)
            cli_args = [sys.executable, "-m", "agentcage"]
            run = [*cli_args, "run", "--cwd", directory, "--", "chmod", "755", "script.sh"]
            for answer, mode in [("n\n", 0o644), ("y\n", 0o755)]:
                result = subprocess.run(run, input=answer, capture_output=True, encoding="utf-8", timeout=40)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("0644 -> 0755", result.stdout)
                self.assertEqual(stat.S_IMODE(script.stat().st_mode), mode)
            result = subprocess.run(
                [*cli_args, "undo", "--cwd", directory], capture_output=True, encoding="utf-8", timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o644)

    def test_docker_cage_enforces_offline_readonly_and_cloaking(self):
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

    def test_cli_arguments_and_shell_approval(self):
        with tempfile.TemporaryDirectory(prefix="agentcage_cli_") as directory:
            cli = [sys.executable, "-m", "agentcage", "run", "--cwd", directory]
            direct = subprocess.run(
                [*cli, "--", "echo", "two  spaces", ""],
                capture_output=True, encoding="utf-8", timeout=40,
            )
            self.assertEqual(direct.returncode, 0, direct.stderr)
            self.assertIn("\ntwo  spaces \n", direct.stdout)

            shell = subprocess.run(
                [*cli, "--shell", "--", "echo hello > note.txt"],
                input="d\ny\n", capture_output=True, encoding="utf-8", timeout=40,
            )
            self.assertEqual(shell.returncode, 0, shell.stderr)
            self.assertIn("Snapshot saved", shell.stdout)
            self.assertIn("+hello", shell.stdout)
            self.assertEqual((Path(directory) / "note.txt").read_text(encoding="utf-8"), "hello\n")

    def test_pass_env_and_streaming_redaction_in_docker(self):
        with tempfile.TemporaryDirectory(prefix="agentcage_passenv_") as directory:
            root = Path(directory)
            allowed_val = "tok_allow_" + "visible_inside_cage_999"
            blocked_val = "tok_block_" + "must_stay_cloaked_888"
            (root / ".env").write_text(
                f"ALLOWED_KEY={allowed_val}\nDB_SECRET={blocked_val}\n", encoding="utf-8"
            )

            # 1. Verify streaming callbacks and selective env injection via runner API
            shadow_dir, _, _ = stage_workspace(root, cloak_secrets=True)
            streamed: list[str] = []
            try:
                passed = resolve_pass_env(root, ["ALLOWED_KEY"])
                res = run_in_docker_cage(
                    shadow_dir,
                    "printf 'env_len=%s\\n' \"${#ALLOWED_KEY}\"; printf 'db_env=%s\\n' \"$DB_SECRET\"; cat .env",
                    allow_net=False,
                    timeout_sec=20,
                    pass_env=passed,
                    on_stdout_line=streamed.append,
                )
                self.assertTrue(res.ok, res.stderr)
                self.assertGreaterEqual(len(streamed), 3)
                self.assertIn(f"env_len={len(allowed_val)}", res.stdout)
                self.assertIn("db_env=\n", res.stdout)
                self.assertIn("__CAGED_SECRET_1__", res.stdout)
                self.assertNotIn(blocked_val, res.stdout)
            finally:
                shutil.rmtree(shadow_dir, ignore_errors=True)

            # 2. Verify CLI `--pass-env` still redacts the passed secret if printed to stdout
            proc = subprocess.run(
                [
                    sys.executable, "-m", "agentcage", "run",
                    "--cwd", directory,
                    "--pass-env", "ALLOWED_KEY",
                    "--shell", "--",
                    "echo leaked=$ALLOWED_KEY",
                ],
                capture_output=True, encoding="utf-8", timeout=40,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("pass-env: ALLOWED_KEY", proc.stdout)
            self.assertIn("leaked=[REDACTED_BY_AGENTCAGE]", proc.stdout)
            self.assertNotIn(allowed_val, proc.stdout)
            self.assertIn("redacted 1 secret occurrence(s)", proc.stdout)

    def test_live_failed_auto_apply_and_redacted_preview(self):
        with tempfile.TemporaryDirectory(prefix="agentcage_preview_") as directory:
            root = Path(directory)
            secret = "fixture" + "-visible-in-container"
            (root / ".env").write_text(f"ACAGE_PREVIEW={secret}\n", encoding="utf-8")
            note = root / "note.txt"
            note.write_text("before\n", encoding="utf-8")
            args = [sys.executable, "-m", "agentcage", "run", "--cwd", directory]
            preview = subprocess.run(
                [*args, "--dry-run", "--show-diff", "--pass-env", "ACAGE_PREVIEW", "--shell", "--",
                 'printf "%s\\n" "$ACAGE_PREVIEW" > note.txt'],
                capture_output=True, encoding="utf-8", timeout=40,
            )
            self.assertEqual(preview.returncode, 0, preview.stderr)
            self.assertIn("+[REDACTED_BY_AGENTCAGE]", preview.stdout)
            self.assertNotIn(secret, preview.stdout + preview.stderr)
            failure = subprocess.run(
                [*args, "--yes", "--shell", "--", "echo after > note.txt; exit 7"],
                capture_output=True, encoding="utf-8", timeout=40,
            )
            self.assertEqual(failure.returncode, 7, failure.stderr)
            self.assertEqual(note.read_text(encoding="utf-8"), "before\n")
            self.assertEqual(load_history(root), [])

    def test_live_docker_config_allow_write_select_and_show(self):
        with tempfile.TemporaryDirectory(prefix="agentcage_v030_") as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text("v = 1\n", encoding="utf-8")
            (root / "src" / "b.py").write_text("v = 1\n", encoding="utf-8")
            (root / "outside.txt").write_text("keep\n", encoding="utf-8")
            (root / "secrets.yaml").write_text("api_key: supersecret\n", encoding="utf-8")

            # Run `agentcage init` then set allow_write and extra_exclude in .agentcage.toml
            init_res = subprocess.run(
                [sys.executable, "-m", "agentcage", "init", "--cwd", directory],
                capture_output=True, encoding="utf-8", timeout=20,
            )
            self.assertEqual(init_res.returncode, 0, init_res.stderr)
            cfg_text = (root / ".agentcage.toml").read_text(encoding="utf-8")
            cfg_text = cfg_text.replace("allow_write = []", 'allow_write = ["src/**"]')
            cfg_text = cfg_text.replace("extra_exclude = []", 'extra_exclude = ["secrets.yaml"]')
            (root / ".agentcage.toml").write_text(cfg_text, encoding="utf-8")

            # Container edits src/a.py, src/b.py, outside.txt and tries to read secrets.yaml
            run_res = subprocess.run(
                [
                    sys.executable, "-m", "agentcage", "run", "--cwd", directory,
                    "--shell", "--",
                    "echo 'v = 2' > src/a.py; echo 'v = 2' > src/b.py; echo bad > outside.txt; test ! -f secrets.yaml",
                ],
                input="s\ny\nn\n", capture_output=True, encoding="utf-8", timeout=40,
            )
            self.assertEqual(run_res.returncode, 0, run_res.stderr)
            self.assertIn("config: .agentcage.toml", run_res.stdout)
            self.assertIn("outside.txt", run_res.stdout)
            self.assertEqual((root / "src" / "a.py").read_text(encoding="utf-8"), "v = 2\n")
            self.assertEqual((root / "src" / "b.py").read_text(encoding="utf-8"), "v = 1\n")
            self.assertEqual((root / "outside.txt").read_text(encoding="utf-8"), "keep\n")

            # Inspect snapshot via `agentcage show --json`
            show_res = subprocess.run(
                [sys.executable, "-m", "agentcage", "show", "--cwd", directory, "--json"],
                capture_output=True, encoding="utf-8", timeout=20,
            )
            self.assertEqual(show_res.returncode, 0, show_res.stderr)
            shown = json.loads(show_res.stdout)
            self.assertEqual(shown["modified"], ["src/a.py"])
            self.assertEqual(shown["status"], "applied")


if __name__ == "__main__":
    unittest.main()
