"""
cli.py — Command-line interface for agentcage.

Commands:
  agentcage run [options] -- <command>   Run a command inside a cloaked Docker cage
  agentcage undo [snapshot_id]           Roll back the last approved caged run
  agentcage history                      Show applied runs & rollback snapshots
  agentcage audit [dir]                  Scan a repo for exposed secrets & cage readiness
  agentcage doctor                       Check Docker engine & local sandbox images
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import sys
from pathlib import Path

from agentcage import __version__
from agentcage.cloak import audit_workspace, redact_output
from agentcage.docker_runner import inspect_docker, run_in_docker_cage
from agentcage.workspace import (
    WorkspaceDiff,
    apply_changes,
    compute_workspace_diff,
    load_history,
    stage_workspace,
    undo_snapshot,
)


class Style:
    def __init__(self) -> None:
        self.enabled = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

    def wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self.wrap("1", text)

    def dim(self, text: str) -> str:
        return self.wrap("2", text)

    def green(self, text: str) -> str:
        return self.wrap("32", text)

    def yellow(self, text: str) -> str:
        return self.wrap("33", text)

    def red(self, text: str) -> str:
        return self.wrap("31", text)

    def cyan(self, text: str) -> str:
        return self.wrap("36", text)


S = Style()


def _print_diff_summary(diff: WorkspaceDiff, show_patch: bool = False) -> None:
    print(
        S.bold(
            f"\nWorkspace changes: +{len(diff.added)} added, "
            f"~{len(diff.modified)} modified, -{len(diff.deleted)} deleted"
        )
    )
    for ch in diff.added:
        print(f"  {S.green('+ ' + ch.rel_path)}")
    for ch in diff.modified:
        print(f"  {S.yellow('~ ' + ch.rel_path)}")
    for ch in diff.deleted:
        print(f"  {S.red('- ' + ch.rel_path)}")

    if diff.blocked_symlinks:
        print(S.red(f"\n  [blocked] Ignored {len(diff.blocked_symlinks)} symlink(s) created inside cage:"))
        for p in diff.blocked_symlinks:
            print(f"    ! {p}")

    if diff.blocked_secret_writes:
        print(S.yellow(f"\n  [protected] Ignored {len(diff.blocked_secret_writes)} secret file write(s):"))
        for p in diff.blocked_secret_writes:
            print(f"    ! {p}")

    if show_patch:
        for ch in diff.all_changes:
            print(f"\n{S.bold('--- ' + ch.rel_path + ' (' + ch.kind + ') ---')}")
            for line in ch.diff_lines:
                if line.startswith("+") and not line.startswith("+++"):
                    print(S.green(line))
                elif line.startswith("-") and not line.startswith("---"):
                    print(S.red(line))
                else:
                    print(S.dim(line))


def cmd_doctor(args: argparse.Namespace) -> int:
    info = inspect_docker()
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0 if info["ok"] else 1

    print(S.bold(f"agentcage v{__version__} — Environment Doctor"))
    if not info["ok"]:
        print(f"  Docker: {S.red('NOT READY')} ({info['error']})")
        print("  Fix: Start Docker Desktop or Docker Engine, then retry `agentcage doctor`.")
        return 1

    print(f"  Docker:            {S.green('OK')} (Server {info['server_version']})")
    print(f"  Default image:     {info['recommended_image']}")
    print(f"  Local images:      {len(info['local_images'])} found")
    print("  Security flags:    --rm --read-only --network none --cap-drop ALL --security-opt no-new-privileges")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        print(S.red(f"Path not found: {target}"), file=sys.stderr)
        return 1

    report = audit_workspace(target)
    docker_info = inspect_docker()
    report["docker_ready"] = docker_info["ok"]

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    score = report["score"]
    score_str = S.green(f"{score}/100") if score >= 80 else S.yellow(f"{score}/100") if score >= 50 else S.red(f"{score}/100")
    print(S.bold(f"agentcage audit — {report['root']}"))
    print(f"  Safety score:      {score_str}")
    print(f"  Docker isolation:  {S.green('ready') if docker_info['ok'] else S.yellow('not running')}")
    print(f"  .env files found:  {len(report['exposed_env_files'])} (auto-cloaked by `agentcage run`)")
    for p in report["exposed_env_files"][:8]:
        print(f"    - {p}")

    if report["credential_files"]:
        print(f"  Key/cred files:    {S.yellow(str(len(report['credential_files'])))} (auto-excluded from cage)")
        for p in report["credential_files"][:8]:
            print(f"    - {p}")

    if report["unignored_secret_files"]:
        print(f"  Missing .gitignore:{S.red(' ' + str(len(report['unignored_secret_files'])) + ' secret file(s) NOT ignored by git!')}")
        for p in report["unignored_secret_files"][:8]:
            print(f"    ! {p}")

    if report["inline_secret_leaks"]:
        print(f"  Hardcoded secrets: {S.red(str(len(report['inline_secret_leaks'])) + ' potential leak(s) in source files')}")
        for hit in report["inline_secret_leaks"][:10]:
            print(f"    ! {hit['file']}:{hit['line']} ({hit['type']})")
    else:
        print(f"  Hardcoded secrets: {S.green('0 found')}")

    return 0


def cmd_history(args: argparse.Namespace) -> int:
    root = Path(args.cwd).resolve()
    entries = load_history(root)
    if args.json:
        print(json.dumps(entries, ensure_ascii=False, indent=2))
        return 0

    if not entries:
        print("No applied runs recorded yet in this workspace.")
        return 0

    print(S.bold(f"agentcage history — {root} ({len(entries)} snapshot(s))"))
    for entry in reversed(entries[-20:]):
        if entry.get("undone"):
            state_lbl = S.dim("[undone]")
        elif entry.get("status") == "pending":
            state_lbl = S.yellow("[pending recovery]")
        else:
            state_lbl = S.green("[active]")
        counts = f"+{len(entry.get('added', []))} ~{len(entry.get('modified', []))} -{len(entry.get('deleted', []))}"
        print(f"  {S.cyan(entry['id'])}  {state_lbl}  {counts}  $ {entry.get('command', '')}")
    return 0


def cmd_undo(args: argparse.Namespace) -> int:
    root = Path(args.cwd).resolve()
    try:
        res = undo_snapshot(root, snapshot_id=args.snapshot_id)
    except ValueError as exc:
        print(S.red(f"agentcage undo: {exc}"), file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    print(S.green(f"Rolled back snapshot {res['id']} ($ {res['command']})"))
    print(f"  Restored files: {len(res['restored'])}")
    for p in res["restored"]:
        print(f"    ~ {p}")
    print(f"  Removed added:  {len(res['removed'])}")
    for p in res["removed"]:
        print(f"    - {p}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    host_root = Path(args.cwd).resolve()
    if not host_root.exists():
        print(S.red(f"Workspace directory not found: {host_root}"), file=sys.stderr)
        return 1

    raw_cmd = list(args.command)
    if raw_cmd and raw_cmd[0] == "--":
        raw_cmd = raw_cmd[1:]
    if not raw_cmd:
        print(S.red("Missing command. Example: agentcage run -- python3 script.py"), file=sys.stderr)
        return 2
    if args.shell and len(raw_cmd) != 1:
        print(S.red("--shell requires one shell expression after --."), file=sys.stderr)
        return 2
    command = raw_cmd[0] if args.shell else raw_cmd
    cmd_str = raw_cmd[0] if args.shell else shlex.join(raw_cmd)

    docker_info = inspect_docker()
    if not docker_info["ok"]:
        print(S.red(f"Docker is not ready: {docker_info['error']}"), file=sys.stderr)
        print("Start Docker Desktop / Docker Engine and retry.", file=sys.stderr)
        return 1

    shadow_dir: Path | None = None
    try:
        shadow_dir, cloak_report, baseline_hashes = stage_workspace(
            host_root, cloak_secrets=not args.no_cloak
        )
        net_label = "allowed" if args.allow_net else "offline (--network none)"
        print(
            S.dim(
                f"[agentcage] staged {len(baseline_hashes)} files | "
                f"cloaked {len(cloak_report.cloaked_env_files)} .env | "
                f"omitted {len(cloak_report.excluded_secret_files)} secret files | "
                f"net: {net_label}"
            )
        )

        result = run_in_docker_cage(
            shadow_dir=shadow_dir,
            command=command,
            image=args.image,
            allow_net=args.allow_net,
            memory=args.memory,
            cpus=args.cpus,
            pids_limit=args.pids_limit,
            timeout_sec=args.timeout,
        )

        stdout_clean, out_redacts = redact_output(result.stdout, cloak_report.masked_values)
        stderr_clean, err_redacts = redact_output(result.stderr, cloak_report.masked_values)

        if stdout_clean:
            sys.stdout.write(stdout_clean)
            if not stdout_clean.endswith("\n"):
                sys.stdout.write("\n")
        if stderr_clean:
            sys.stderr.write(stderr_clean)
            if not stderr_clean.endswith("\n"):
                sys.stderr.write("\n")

        total_redacts = out_redacts + err_redacts
        if total_redacts:
            print(S.yellow(f"[agentcage] redacted {total_redacts} secret occurrence(s) from output."))

        status_txt = S.green(f"exit 0 ({result.elapsed_ms} ms)") if result.ok else S.red(f"exit {result.exit_code} ({result.elapsed_ms} ms)")
        print(S.dim(f"[agentcage] container destroyed | image: {result.image} | {status_txt}"))

        diff = compute_workspace_diff(host_root, shadow_dir, cloak_report, baseline_hashes)
        if diff.is_empty:
            if diff.blocked_symlinks or diff.blocked_secret_writes:
                _print_diff_summary(diff, show_patch=False)
            print(S.dim("[agentcage] no workspace file changes."))
            return result.exit_code

        _print_diff_summary(diff, show_patch=args.show_diff)

        if args.dry_run:
            print(S.yellow("\n[agentcage] --dry-run enabled: real workspace left untouched."))
            return result.exit_code

        approved = False
        if args.yes:
            approved = True
        else:
            while True:
                try:
                    choice = input("\nApply changes to real workspace? [y]es / [N]o / [d]iff: ").strip().lower()
                except EOFError:
                    choice = "n"
                if choice in ("d", "diff"):
                    _print_diff_summary(diff, show_patch=True)
                    continue
                approved = choice in ("y", "yes")
                break

        if not approved:
            print(S.dim("[agentcage] discarded shadow changes. Real workspace untouched."))
            return result.exit_code

        manifest = apply_changes(host_root, shadow_dir, diff, command=cmd_str)
        print(
            S.green(
                f"[agentcage] applied changes. Snapshot saved: {manifest['id']} "
            "(run `agentcage undo` to restore)"
            )
        )
        return result.exit_code
    finally:
        if shadow_dir and shadow_dir.exists():
            shutil.rmtree(shadow_dir, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentcage",
        description="Run any AI CLI or untrusted command in a 1-command Docker cage with .env cloaking and instant undo.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"agentcage {__version__}")

    sub = parser.add_subparsers(dest="subcommand", required=True)

    # run
    p_run = sub.add_parser("run", help="Run a command inside an isolated shadow Docker cage")
    p_run.add_argument("--cwd", default=".", help="Workspace directory to stage (default: current directory)")
    p_run.add_argument("--image", default=None, help="Docker image (default: auto-detect or python:3.12-slim)")
    p_run.add_argument("--allow-net", action="store_true", help="Allow container network access (default: offline)")
    p_run.add_argument("--memory", default="512m", help="Container memory limit (default: 512m)")
    p_run.add_argument("--cpus", default="1.5", help="Container CPU limit (default: 1.5)")
    p_run.add_argument("--pids-limit", type=int, default=128, help="Max container processes (default: 128)")
    p_run.add_argument("--timeout", type=int, default=120, help="Hard timeout in seconds (default: 120)")
    p_run.add_argument("--no-cloak", action="store_true", help="Disable automatic .env and secret file cloaking")
    p_run.add_argument("--shell", action="store_true", help="Run one shell expression after -- using sh -c")
    p_run.add_argument("--show-diff", action="store_true", help="Print full unified diff before prompting")
    p_run.add_argument("-y", "--yes", action="store_true", help="Auto-apply changes without interactive prompt")
    p_run.add_argument("--dry-run", action="store_true", help="Preview changes without modifying host files")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Command to run inside the cage (prefix with --)")
    p_run.set_defaults(func=cmd_run)

    # undo
    p_undo = sub.add_parser("undo", help="Roll back the last applied run (or a specific snapshot ID)")
    p_undo.add_argument("snapshot_id", nargs="?", default=None, help="Optional snapshot ID from `agentcage history`")
    p_undo.add_argument("--cwd", default=".", help="Workspace directory (default: current directory)")
    p_undo.add_argument("--json", action="store_true", help="Output JSON")
    p_undo.set_defaults(func=cmd_undo)

    # history
    p_hist = sub.add_parser("history", help="List applied caged runs and rollback checkpoints")
    p_hist.add_argument("--cwd", default=".", help="Workspace directory (default: current directory)")
    p_hist.add_argument("--json", action="store_true", help="Output JSON")
    p_hist.set_defaults(func=cmd_history)

    # audit
    p_audit = sub.add_parser("audit", help="Scan a directory for exposed .env files, keys, and hardcoded secrets")
    p_audit.add_argument("path", nargs="?", default=".", help="Directory to scan (default: current directory)")
    p_audit.add_argument("--json", action="store_true", help="Output JSON")
    p_audit.set_defaults(func=cmd_audit)

    # doctor
    p_doc = sub.add_parser("doctor", help="Check Docker daemon and available sandbox images")
    p_doc.add_argument("--json", action="store_true", help="Output JSON")
    p_doc.set_defaults(func=cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError) as exc:
        print(S.red(f"agentcage {args.subcommand}: {exc}"), file=sys.stderr)
        return 1
