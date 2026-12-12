"""
cli.py — Command-line interface for agentcage.

Commands:
  agentcage run [options] -- <command>   Run a command inside a cloaked Docker cage
  agentcage init                         Create a project `.agentcage.toml` config file
  agentcage undo [snapshot_id]           Roll back the last approved caged run
  agentcage show [snapshot_id]           Inspect files and unified diff of a snapshot
  agentcage history                      Show applied runs & rollback snapshots
  agentcage prune [--keep N | --all]     Clean up undone and older snapshots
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
import threading
from pathlib import Path

from agentcage import __version__
from agentcage.cloak import audit_workspace, redact_output
from agentcage.config import CageConfig, init_project_config, load_project_config
from agentcage.docker_runner import inspect_docker, run_in_docker_cage
from agentcage.workspace import (
    FileChange,
    WorkspaceDiff,
    apply_changes,
    compute_workspace_diff,
    filter_workspace_diff,
    load_history,
    prune_snapshots,
    resolve_pass_env,
    show_snapshot,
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


def _escape_controls(text: str, *, multiline: bool = False) -> str:
    return "".join(
        ch if ch.isprintable() or (multiline and ch in "\n\t") else ascii(ch)[1:-1]
        for ch in text
    )


def _display_text(text: str, secrets: list[str] | None = None) -> str:
    return _escape_controls(redact_output(text, secrets)[0])


def _print_file_patch(
    rel_path: str, kind: str, diff_lines: list[str], secrets: list[str] | None = None,
) -> None:
    print(f"\n{S.bold('--- ' + _display_text(rel_path, secrets) + ' (' + kind + ') ---')}")
    for line in diff_lines:
        display = _display_text(line, secrets)
        if line.startswith("+") and not line.startswith("+++"):
            print(S.green(display))
        elif line.startswith("-") and not line.startswith("---"):
            print(S.red(display))
        else:
            print(S.dim(display))


def _mode_label(before: int | None, after: int | None) -> str:
    if before == after:
        return ""
    if before is None:
        return f" [mode {after:04o}]"
    if after is None:
        return f" [mode {before:04o}]"
    return f" [mode {before:04o} -> {after:04o}]"


def _print_diff_summary(
    diff: WorkspaceDiff, show_patch: bool = False, secrets: list[str] | None = None,
) -> None:
    print(
        S.bold(
            f"\nWorkspace changes: +{len(diff.added)} added, "
            f"~{len(diff.modified)} modified, -{len(diff.deleted)} deleted"
        )
    )
    for changes, symbol, color in (
        (diff.added, "+", S.green), (diff.modified, "~", S.yellow), (diff.deleted, "-", S.red),
    ):
        for ch in changes:
            mode = _mode_label(ch.before_mode, ch.after_mode)
            note = f" [{ch.preview_note}]" if ch.preview_note else ""
            print(f"  {color(symbol + ' ' + _display_text(ch.rel_path, secrets))}{mode}{note}")

    if diff.blocked_symlinks:
        print(S.red(f"\n  [blocked] Ignored {len(diff.blocked_symlinks)} symlink(s) created inside cage:"))
        for p in diff.blocked_symlinks:
            print(f"    ! {_display_text(p, secrets)}")

    if diff.blocked_secret_writes:
        print(S.yellow(f"\n  [protected] Ignored {len(diff.blocked_secret_writes)} secret file write(s):"))
        for p in diff.blocked_secret_writes:
            print(f"    ! {_display_text(p, secrets)}")

    if diff.blocked_scope_writes:
        print(S.yellow(f"\n  [scope] Ignored {len(diff.blocked_scope_writes)} out-of-scope write(s) (outside --allow-write):"))
        for p in diff.blocked_scope_writes:
            print(f"    ! {_display_text(p, secrets)}")

    if show_patch:
        for ch in diff.all_changes:
            _print_file_patch(ch.rel_path, ch.kind, ch.diff_lines, secrets)


def _select_changes_interactively(diff: WorkspaceDiff, secrets: list[str] | None = None) -> WorkspaceDiff:
    """Prompt file by file so the user can cherry-pick which changes to apply."""
    changes: list[FileChange] = diff.all_changes
    total = len(changes)
    selected: set[str] = set()
    sym_map = {"added": S.green("+"), "modified": S.yellow("~"), "deleted": S.red("-")}

    print(S.bold(f"\nSelect files to apply ({total} file(s)):"))
    for idx, ch in enumerate(changes, start=1):
        sym = sym_map.get(ch.kind, "?")
        mode = _mode_label(ch.before_mode, ch.after_mode)
        note = f" [{ch.preview_note}]" if ch.preview_note else ""
        while True:
            try:
                ans = input(
                    f"  [{idx}/{total}] {sym} {_display_text(ch.rel_path, secrets)}{mode}{note} "
                    "— apply? [y]es / [N]o / [d]iff / [a]ll / [q]uit without applying: "
                ).strip().lower()
            except EOFError:
                ans = "q"
            if ans in ("d", "diff"):
                _print_file_patch(ch.rel_path, ch.kind, ch.diff_lines, secrets)
                continue
            if ans in ("a", "all"):
                for rem in changes[idx - 1:]:
                    selected.add(rem.rel_path)
                return filter_workspace_diff(diff, selected)
            if ans in ("q", "quit"):
                return filter_workspace_diff(diff, set())
            if ans in ("y", "yes"):
                selected.add(ch.rel_path)
            break
    return filter_workspace_diff(diff, selected)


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
    if args.fail_under is not None and not (0 <= args.fail_under <= 100):
        raise ValueError("--fail-under must be between 0 and 100")

    cfg = load_project_config(target) if target.is_dir() else None
    report = audit_workspace(target, extra_exclude=cfg.extra_exclude if cfg else None)
    docker_info = inspect_docker()
    report["docker_ready"] = docker_info["ok"]

    failure_reasons: list[str] = []
    if args.strict:
        if report["unignored_secret_files"]:
            failure_reasons.append(f"{len(report['unignored_secret_files'])} unignored secret file(s)")
        if report["inline_secret_leaks"]:
            failure_reasons.append(f"{len(report['inline_secret_leaks'])} hardcoded secret leak(s)")
    if args.fail_under is not None and report["score"] < args.fail_under:
        failure_reasons.append(f"score {report['score']} is below --fail-under {args.fail_under}")

    passed = not failure_reasons
    report["passed"] = passed
    report["failure_reasons"] = failure_reasons

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if passed else 1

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

    if not passed:
        print(S.red(f"\nAudit gate failed: {'; '.join(failure_reasons)}."), file=sys.stderr)
        return 1

    return 0


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.1f} MB"


def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.cwd).resolve()
    if not root.is_dir():
        print(S.red(f"Workspace directory not found: {root}"), file=sys.stderr)
        return 1
    image = args.image
    if not image:
        docker_info = inspect_docker()
        image = docker_info.get("recommended_image") or "python:3.12-slim"
    cfg_path = init_project_config(root, image=image, force=args.force)
    print(S.green(f"Created {cfg_path}"))
    print("Edit `.agentcage.toml` to customize defaults (`image`, `pass_env`, `allow_write`, `extra_exclude`).")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    root = Path(args.cwd).resolve()
    info = show_snapshot(root, snapshot_id=args.snapshot_id)
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    status = info["status"]
    if status == "undone":
        status_str = S.dim("[undone]")
    elif status == "pending":
        status_str = S.yellow("[pending recovery]")
    else:
        status_str = S.green("[active]")

    print(S.bold(f"Snapshot {info['id']} ") + status_str)
    if info["timestamp"]:
        print(f"  Time:    {info['timestamp']}")
    print(f"  Command: $ {_display_text(str(info['command']))}")
    print(
        f"  Changes: +{len(info['added'])} added, "
        f"~{len(info['modified'])} modified, -{len(info['deleted'])} deleted"
    )
    for f in info["files"]:
        sym = S.green("+") if f["kind"] == "added" else S.yellow("~") if f["kind"] == "modified" else S.red("-")
        drift_tag = S.yellow(" [modified on host since snapshot]") if f["drifted"] else ""
        mode = _mode_label(f["before_mode"], f["after_mode"])
        note = f" [{f['preview_note']}]" if f["preview_note"] else ""
        print(f"    {sym} {_display_text(f['rel_path'])}{mode}{drift_tag}{note}")

    if not args.no_diff:
        for f in info["files"]:
            if f["diff_lines"]:
                _print_file_patch(f["rel_path"], f["kind"], f["diff_lines"])
    return 0


def cmd_prune(args: argparse.Namespace) -> int:
    root = Path(args.cwd).resolve()
    keep = 0 if args.all else args.keep
    res = prune_snapshots(root, keep=keep)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if not res["removed_ids"]:
        print(f"Nothing to prune (kept {res['kept']} snapshot(s)).")
    else:
        print(
            S.green(
                f"Pruned {len(res['removed_ids'])} snapshot(s), "
                f"freed {_format_bytes(res['freed_bytes'])} (kept {res['kept']})."
            )
        )
    if res["skipped_pending"]:
        print(
            S.yellow(
                f"Preserved {len(res['skipped_pending'])} pending recovery snapshot(s): "
                f"{', '.join(res['skipped_pending'])} (run `agentcage undo` first)"
            )
        )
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
        command = _display_text(str(entry.get("command", "")))
        print(f"  {S.cyan(entry['id'])}  {state_lbl}  {counts}  $ {command}")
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

    print(S.green(f"Rolled back snapshot {res['id']} ($ {_display_text(str(res['command']))})"))
    print(f"  Restored files: {len(res['restored'])}")
    for p in res["restored"]:
        print(f"    ~ {_display_text(p)}")
    print(f"  Removed added:  {len(res['removed'])}")
    for p in res["removed"]:
        print(f"    - {_display_text(p)}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    if getattr(args, "review_ui", False) and (args.yes or args.dry_run):
        raise ValueError("--review-ui cannot be combined with --yes or --dry-run")
    host_root = Path(args.cwd).resolve()
    if not host_root.is_dir():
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

    cfg = load_project_config(host_root)
    defaults = CageConfig()
    execution = cfg if args.trust_config else defaults
    if not args.trust_config and (
        cfg.image not in (None, "python:3.12-slim")
        or cfg.allow_net or cfg.pass_env
        or (cfg.memory, cfg.cpus, cfg.pids_limit, cfg.timeout)
        != (defaults.memory, defaults.cpus, defaults.pids_limit, defaults.timeout)
    ):
        print(
            "[agentcage] Ignored execution settings in .agentcage.toml. "
            "Use explicit flags or --trust-config after reviewing the file.",
            file=sys.stderr,
        )
    image = args.image if args.image is not None else execution.image
    allow_net = execution.allow_net if args.allow_net is None else args.allow_net
    memory = args.memory if args.memory is not None else execution.memory
    cpus = args.cpus if args.cpus is not None else execution.cpus
    pids_limit = args.pids_limit if args.pids_limit is not None else execution.pids_limit
    timeout = args.timeout if args.timeout is not None else execution.timeout
    pass_env_names = execution.pass_env + args.pass_env
    allow_write = list(args.allow_write) if args.allow_write else list(cfg.allow_write)
    extra_exclude = list(cfg.extra_exclude)

    passed_env = resolve_pass_env(host_root, pass_env_names)

    docker_info = inspect_docker()
    if not docker_info["ok"]:
        print(S.red(f"Docker is not ready: {docker_info['error']}"), file=sys.stderr)
        print("Start Docker Desktop / Docker Engine and retry.", file=sys.stderr)
        return 1

    shadow_dir: Path | None = None
    try:
        shadow_dir, cloak_report, baseline_hashes = stage_workspace(
            host_root,
            cloak_secrets=not args.no_cloak,
            extra_exclude=extra_exclude,
        )
        net_label = "allowed" if allow_net else "offline (--network none)"
        env_label = f" | pass-env: {', '.join(passed_env.keys())}" if passed_env else ""
        scope_label = f" | write-scope: {_display_text(', '.join(allow_write))}" if allow_write else ""
        cfg_label = " | config: .agentcage.toml" if cfg.source_path is not None else ""
        print(
            S.dim(
                f"[agentcage] staged {len(baseline_hashes)} files | "
                f"cloaked {len(cloak_report.cloaked_env_files)} .env | "
                f"omitted {len(cloak_report.excluded_secret_files)} secret files | "
                f"net: {net_label}{env_label}{scope_label}{cfg_label}"
            )
        )

        redaction_secrets = cloak_report.masked_values + list(passed_env.values())

        stream_lock = threading.Lock()
        stream_state = {"redacts": 0, "out_ended_nl": True, "err_ended_nl": True}

        def _handle_out(line: str) -> None:
            cleaned, hits = redact_output(line, redaction_secrets)
            with stream_lock:
                stream_state["redacts"] += hits
                sys.stdout.write(_escape_controls(cleaned, multiline=True))
                sys.stdout.flush()
                stream_state["out_ended_nl"] = cleaned.endswith("\n")

        def _handle_err(line: str) -> None:
            cleaned, hits = redact_output(line, redaction_secrets)
            with stream_lock:
                stream_state["redacts"] += hits
                sys.stderr.write(_escape_controls(cleaned, multiline=True))
                sys.stderr.flush()
                stream_state["err_ended_nl"] = cleaned.endswith("\n")

        result = run_in_docker_cage(
            shadow_dir=shadow_dir,
            command=command,
            image=image,
            allow_net=allow_net,
            memory=memory,
            cpus=cpus,
            pids_limit=pids_limit,
            timeout_sec=timeout,
            pass_env=passed_env,
            on_stdout_line=_handle_out,
            on_stderr_line=_handle_err,
        )

        if not stream_state["out_ended_nl"]:
            sys.stdout.write("\n")
            sys.stdout.flush()
        if not stream_state["err_ended_nl"]:
            sys.stderr.write("\n")
            sys.stderr.flush()
        if result.timed_out:
            cleanup = "container stopped" if result.cleanup_confirmed else "container cleanup could not be confirmed"
            sys.stderr.write(f"agentcage: command timed out after {timeout}s; {cleanup}.\n")
            sys.stderr.flush()

        total_redacts = stream_state["redacts"]
        if total_redacts:
            print(S.yellow(f"[agentcage] redacted {total_redacts} secret occurrence(s) from output."))

        status_txt = S.green(f"exit 0 ({result.elapsed_ms} ms)") if result.ok else S.red(f"exit {result.exit_code} ({result.elapsed_ms} ms)")
        print(S.dim(f"[agentcage] run finished | image: {_display_text(result.image)} | {status_txt}"))

        if result.timed_out or (args.yes and not args.dry_run and not result.ok):
            print(S.yellow("[agentcage] Discarded shadow changes after an unsuccessful run."))
            return result.exit_code

        diff = compute_workspace_diff(
            host_root,
            shadow_dir,
            cloak_report,
            baseline_hashes,
            allow_write=allow_write,
            extra_exclude=extra_exclude,
        )
        if diff.is_empty:
            if diff.blocked_symlinks or diff.blocked_secret_writes or diff.blocked_scope_writes:
                _print_diff_summary(diff, secrets=redaction_secrets)
            print(S.dim("[agentcage] no workspace file changes."))
            return result.exit_code

        _print_diff_summary(diff, show_patch=args.show_diff, secrets=redaction_secrets)

        if args.dry_run:
            print(S.yellow("\n[agentcage] --dry-run enabled: real workspace left untouched."))
            return result.exit_code

        if getattr(args, "review_ui", False):
            if not result.ok:
                print("Review skipped because the command failed.", file=sys.stderr)
                return result.exit_code or 1
            from .dashboard import Desk, serve
            serve(Desk(host_root, shadow_dir, diff, cmd_str, redaction_secrets), not args.no_browser)
            return result.exit_code

        approved = False
        if args.yes:
            approved = True
        else:
            while True:
                try:
                    choice = input("\nApply changes to real workspace? [y]es / [N]o / [d]iff / [s]elect: ").strip().lower()
                except EOFError:
                    choice = "n"
                if choice in ("d", "diff"):
                    _print_diff_summary(diff, show_patch=True, secrets=redaction_secrets)
                    continue
                if choice in ("s", "select"):
                    diff = _select_changes_interactively(diff, redaction_secrets)
                    if diff.is_empty:
                        print(S.dim("[agentcage] no files selected. Real workspace untouched."))
                        return result.exit_code
                    approved = True
                    break
                approved = choice in ("y", "yes")
                break

        if not approved:
            print(S.dim("[agentcage] discarded shadow changes. Real workspace untouched."))
            return result.exit_code

        safe_command = redact_output(cmd_str, redaction_secrets)[0]
        manifest = apply_changes(
            host_root, shadow_dir, diff, command=safe_command, redaction_secrets=redaction_secrets,
        )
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
    p_run.add_argument("--trust-config", action="store_true", help="Allow .agentcage.toml to set image, network, environment, and resource limits")
    p_run.add_argument("--image", default=None, help="Docker image (overrides a trusted .agentcage.toml)")
    net_grp = p_run.add_mutually_exclusive_group()
    net_grp.add_argument("--allow-net", dest="allow_net", action="store_true", default=None, help="Allow container network access (default: offline)")
    net_grp.add_argument("--offline", dest="allow_net", action="store_false", help="Force offline mode (--network none), overriding .agentcage.toml")
    p_run.add_argument("--memory", default=None, help="Container memory limit (default: 512m)")
    p_run.add_argument("--cpus", default=None, help="Container CPU limit (default: 1.5)")
    p_run.add_argument("--pids-limit", type=int, default=None, help="Max container processes (default: 128)")
    p_run.add_argument("--timeout", type=int, default=None, help="Hard timeout in seconds (default: 120)")
    p_run.add_argument("--no-cloak", action="store_true", help="Disable automatic .env and secret file cloaking")
    p_run.add_argument(
        "--pass-env",
        action="append",
        default=[],
        metavar="VAR",
        help="Allowlist an env var name (from host env or .env) into the cage; still redacted from output",
    )
    p_run.add_argument(
        "--allow-write",
        action="append",
        default=[],
        metavar="GLOB",
        help="Restrict writeback to matching paths/globs (e.g. 'src/**', 'tests/'); repeatable",
    )
    p_run.add_argument("--shell", action="store_true", help="Run one shell expression after -- using sh -c")
    p_run.add_argument("--review-ui", action="store_true", help="Review this run in the loopback dashboard")
    p_run.add_argument("--no-browser", action="store_true", help="Print a private local URL for --review-ui")
    p_run.add_argument("--show-diff", action="store_true", help="Print full unified diff before prompting")
    p_run.add_argument("-y", "--yes", action="store_true", help="Auto-apply changes after a successful run")
    p_run.add_argument("--dry-run", action="store_true", help="Preview changes without modifying host files")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Command to run inside the cage (prefix with --)")
    p_run.set_defaults(func=cmd_run)

    # init
    p_init = sub.add_parser("init", help="Create a `.agentcage.toml` project config in the workspace")
    p_init.add_argument("--cwd", default=".", help="Workspace directory (default: current directory)")
    p_init.add_argument("--image", default=None, help="Default Docker image to write into .agentcage.toml")
    p_init.add_argument("--force", action="store_true", help="Overwrite an existing .agentcage.toml")
    p_init.set_defaults(func=cmd_init)

    # undo
    p_undo = sub.add_parser("undo", help="Roll back the last applied run (or a specific snapshot ID)")
    p_undo.add_argument("snapshot_id", nargs="?", default=None, help="Optional snapshot ID from `agentcage history`")
    p_undo.add_argument("--cwd", default=".", help="Workspace directory (default: current directory)")
    p_undo.add_argument("--json", action="store_true", help="Output JSON")
    p_undo.set_defaults(func=cmd_undo)

    # show
    p_show = sub.add_parser("show", help="Inspect files and unified diff of a recorded snapshot")
    p_show.add_argument("snapshot_id", nargs="?", default=None, help="Snapshot ID from `agentcage history` (default: latest)")
    p_show.add_argument("--cwd", default=".", help="Workspace directory (default: current directory)")
    p_show.add_argument("--no-diff", action="store_true", help="Show summary and file list without unified patch")
    p_show.add_argument("--json", action="store_true", help="Output JSON")
    p_show.set_defaults(func=cmd_show)

    # history
    p_hist = sub.add_parser("history", help="List applied caged runs and rollback checkpoints")
    p_hist.add_argument("--cwd", default=".", help="Workspace directory (default: current directory)")
    p_hist.add_argument("--json", action="store_true", help="Output JSON")
    p_hist.set_defaults(func=cmd_history)

    # prune
    p_prune = sub.add_parser("prune", help="Clean up undone and older snapshots under .agentcage/snapshots/")
    p_prune.add_argument("--keep", type=int, default=10, help="Number of newest active snapshots to keep (default: 10)")
    p_prune.add_argument("--all", action="store_true", help="Remove all non-pending snapshots (keeps pending recovery)")
    p_prune.add_argument("--cwd", default=".", help="Workspace directory (default: current directory)")
    p_prune.add_argument("--json", action="store_true", help="Output JSON")
    p_prune.set_defaults(func=cmd_prune)

    # audit
    p_audit = sub.add_parser("audit", help="Scan a directory for exposed .env files, keys, and hardcoded secrets")
    p_audit.add_argument("path", nargs="?", default=".", help="Directory to scan (default: current directory)")
    p_audit.add_argument("--strict", action="store_true", help="Exit non-zero on unignored secrets or hardcoded leaks")
    p_audit.add_argument("--fail-under", type=int, default=None, metavar="SCORE", help="Exit non-zero if safety score < SCORE (0-100)")
    p_audit.add_argument("--json", action="store_true", help="Output JSON")
    p_audit.set_defaults(func=cmd_audit)

    from .dashboard import dashboard_command
    desk = sub.add_parser("dashboard", help="Inspect and restore local snapshots")
    desk.add_argument("--cwd", default=".")
    desk.add_argument("--no-browser", action="store_true")
    desk.set_defaults(func=dashboard_command)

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
        print(S.red(f"agentcage {args.subcommand}: {_display_text(str(exc))}"), file=sys.stderr)
        return 1
