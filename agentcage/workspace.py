"""
workspace.py — Shadow workspace staging, symlink-safe diffing, apply, and instant undo.

Never mount the real host repository read-write into an AI container:
1. `stage_workspace()` copies eligible files to a temp shadow dir while cloaking `.env`
   and omitting secret key files.
2. `compute_workspace_diff()` compares host vs. shadow after the container exits,
   rejecting any symlinks created inside the cage and ignoring cloaked secret files.
3. `apply_changes()` snapshots every affected host file into `.agentcage/snapshots/<id>/`
   BEFORE writing a single byte, then applies the diff atomically per file.
4. `undo_snapshot()` restores modified/deleted files and removes newly added files in ms.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath

from agentcage.cloak import (
    IGNORED_DIRS,
    CloakReport,
    cloak_env_content,
    is_env_secret_file,
    is_excluded_secret_file,
    matches_extra_exclude,
    parse_env_assignments,
    redact_output,
    validate_env_var_name,
)
from agentcage.config import CONFIG_FILE_NAME

STATE_DIR_NAME = ".agentcage"
SNAPSHOTS_DIR_NAME = "snapshots"
HISTORY_FILE_NAME = "history.json"
MAX_FILE_BYTES_DEFAULT = 25 * 1024 * 1024  # 25 MB safety cap per staged file
MAX_PREVIEW_BYTES = 256 * 1024  # Per side of the patch.
MAX_PREVIEW_LINES = 2_000  # Total input lines per patch, to bound diff computation.


@dataclass
class FileChange:
    rel_path: str
    kind: str  # "added" | "modified" | "deleted"
    diff_lines: list[str] = field(default_factory=list)
    is_binary: bool = False
    before_hash: str | None = None
    after_hash: str | None = None
    before_mode: int | None = None
    after_mode: int | None = None
    preview_note: str | None = None


@dataclass
class WorkspaceDiff:
    added: list[FileChange] = field(default_factory=list)
    modified: list[FileChange] = field(default_factory=list)
    deleted: list[FileChange] = field(default_factory=list)
    blocked_symlinks: list[str] = field(default_factory=list)
    blocked_secret_writes: list[str] = field(default_factory=list)
    blocked_scope_writes: list[str] = field(default_factory=list)

    @property
    def all_changes(self) -> list[FileChange]:
        return self.added + self.modified + self.deleted

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.modified or self.deleted)


def filter_workspace_diff(diff: WorkspaceDiff, selected_paths: set[str]) -> WorkspaceDiff:
    """Return a copy of `diff` keeping only file changes in `selected_paths`."""
    return WorkspaceDiff(
        added=[c for c in diff.added if c.rel_path in selected_paths],
        modified=[c for c in diff.modified if c.rel_path in selected_paths],
        deleted=[c for c in diff.deleted if c.rel_path in selected_paths],
        blocked_symlinks=list(diff.blocked_symlinks),
        blocked_secret_writes=list(diff.blocked_secret_writes),
        blocked_scope_writes=list(diff.blocked_scope_writes),
    )


def _normalize_scope_pattern(pattern: str) -> str:
    pat = pattern.strip().replace("\\", "/")
    while pat.startswith("./"):
        pat = pat[2:]
    return pat.lstrip("/")


def _glob_to_regex(pat: str) -> re.Pattern[str]:
    parts: list[str] = ["^"]
    i = 0
    n = len(pat)
    while i < n:
        if pat[i:i + 3] == "**/":
            parts.append("(?:.+/)?")
            i += 3
        elif pat[i:i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pat[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pat[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def matches_allow_write(rel_posix: str, patterns: Sequence[str]) -> bool:
    """Return True if `rel_posix` matches any `--allow-write` path or glob pattern."""
    if not patterns:
        return True
    for raw in patterns:
        pat = _normalize_scope_pattern(raw)
        if not pat:
            continue
        if pat.endswith("/"):
            if rel_posix.startswith(pat):
                return True
            continue
        if not any(ch in pat for ch in ("*", "?", "[")):
            if rel_posix == pat or rel_posix.startswith(pat + "/"):
                return True
            continue
        if _glob_to_regex(pat).match(rel_posix):
            return True
    return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample[:4096]


def _lstat(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def _is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _invalid_windows_name(name: str) -> bool:
    if hasattr(os.path, "isreserved"):
        return os.path.isreserved(name) or "\\" in name
    return "\\" in name or ":" in name or name.endswith((" ", ".")) or PureWindowsPath(name).is_reserved()


def _safe_path(base: Path, rel_posix: str) -> Path:
    """Check every path component before a host or shadow file is accessed."""
    parts = rel_posix.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"Invalid workspace path: {rel_posix}")
    if os.name == "nt" and any(_invalid_windows_name(part) for part in parts):
        raise ValueError(f"Invalid Windows workspace path: {rel_posix}")

    target = base
    for index, part in enumerate(parts):
        target = target / part
        info = _lstat(target)
        if info is None:
            return target.joinpath(*parts[index + 1:])
        if _is_link(info):
            raise ValueError(f"Link blocked in workspace path: {rel_posix}")
        if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"Expected a directory in workspace path: {rel_posix}")
        if os.name == "nt":
            # Expand short names and reject aliases of paths with different protection rules.
            if target.resolve(strict=True) != target:
                raise ValueError(f"Ambiguous Windows workspace path: {rel_posix}")
    return target


def _protected_path(rel_posix: str, extra_exclude: Sequence[str] | None = None) -> bool:
    parts = rel_posix.split("/")
    return (
        any(part.lower() in IGNORED_DIRS for part in parts)
        or is_env_secret_file(parts[-1])
        or is_excluded_secret_file(rel_posix, extra_globs=extra_exclude)
    )


def _workspace_file(root: Path, rel_posix: str) -> Path:
    if _protected_path(rel_posix):
        raise ValueError(f"Protected workspace path: {rel_posix}")
    return _safe_path(root, rel_posix)


def _file_mode(info: os.stat_result) -> int | None:
    return stat.S_IMODE(info.st_mode) if os.name == "posix" else None


def _file_state(path: Path) -> tuple[str | None, int | None]:
    info = _lstat(path)
    if info is None:
        return None, None
    if _is_link(info) or not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Expected a regular file: {path}")
    return _sha256_file(path), _file_mode(info)


def _expect_file(path: Path, expected_hash: str | None, expected_mode: int | None = None) -> None:
    file_hash, mode = _file_state(path)
    if file_hash != expected_hash or (expected_mode is not None and mode != expected_mode):
        raise ValueError(f"Workspace conflict: {path}")


def stage_workspace(
    host_root: Path,
    cloak_secrets: bool = True,
    max_file_bytes: int = MAX_FILE_BYTES_DEFAULT,
    extra_exclude: Sequence[str] | None = None,
) -> tuple[Path, CloakReport, dict[str, str]]:
    """
    Create an isolated shadow copy of `host_root` in a temporary directory.
    Returns:
      - shadow_dir: Path to temporary staged workspace
      - cloak_report: Cloaked/omitted files, redaction secrets, and staged POSIX modes
      - baseline_hashes: {rel_posix: sha256} of all non-cloaked staged files
    """
    host_root = host_root.resolve()
    shadow_dir = Path(tempfile.mkdtemp(prefix="agentcage_work_")).resolve()
    try:
        report, baseline_hashes = _stage_files(
            host_root, shadow_dir, cloak_secrets, max_file_bytes, extra_exclude=extra_exclude
        )
    except BaseException:
        shutil.rmtree(shadow_dir, ignore_errors=True)
        raise
    return shadow_dir, report, baseline_hashes


def _stage_files(
    host_root: Path,
    shadow_dir: Path,
    cloak_secrets: bool,
    max_file_bytes: int,
    extra_exclude: Sequence[str] | None = None,
) -> tuple[CloakReport, dict[str, str]]:
    report = CloakReport()
    baseline_hashes: dict[str, str] = {}
    secret_counter = 1

    for dirpath, dirnames, filenames in os.walk(host_root):
        dirnames[:] = sorted(
            name for name in dirnames
            if name.lower() not in IGNORED_DIRS
            and Path(dirpath) / name != shadow_dir
            and (info := _lstat(Path(dirpath) / name)) is not None
            and not _is_link(info)
        )
        rel_dir = Path(dirpath).relative_to(host_root)
        target_dir = shadow_dir / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)

        for fname in sorted(filenames):
            src = Path(dirpath) / fname
            info = _lstat(src)
            if (
                info is None or _is_link(info) or not stat.S_ISREG(info.st_mode)
                or fname.lower() in IGNORED_DIRS
            ):
                continue
            rel_posix = src.relative_to(host_root).as_posix()
            if rel_posix.lower() == CONFIG_FILE_NAME:
                continue

            if matches_extra_exclude(rel_posix, extra_exclude) or (
                cloak_secrets and is_excluded_secret_file(rel_posix)
            ):
                report.excluded_secret_files.append(rel_posix)
                continue

            if info.st_size > max_file_bytes:
                continue

            dst = target_dir / fname
            if cloak_secrets and is_env_secret_file(fname):
                try:
                    raw_text = src.read_text(encoding="utf-8-sig")
                    cloaked_text, secrets, secret_counter = cloak_env_content(raw_text, secret_counter)
                except ValueError:
                    report.excluded_secret_files.append(rel_posix)
                    continue
                dst.write_text(cloaked_text, encoding="utf-8")
                report.cloaked_env_files.append(rel_posix)
                report.masked_values.extend(secrets)
                continue

            shutil.copy2(src, dst)
            baseline_hashes[rel_posix] = _sha256_file(dst)
            if (mode := _file_mode(dst.stat())) is not None:
                report.baseline_modes[rel_posix] = mode

    return report, baseline_hashes


def _make_unified_diff(
    rel_posix: str, old_path: Path | None, new_path: Path | None,
) -> tuple[list[str], bool, str | None]:
    old_size = old_path.stat().st_size if old_path is not None else 0
    new_size = new_path.stat().st_size if new_path is not None else 0
    size_note = f"Preview omitted ({old_size} B -> {new_size} B, limit {MAX_PREVIEW_BYTES} B per file version)"
    if max(old_size, new_size) > MAX_PREVIEW_BYTES:
        return [], False, size_note

    def read_preview(path: Path | None) -> bytes:
        if path is None:
            return b""
        with path.open("rb") as stream:
            return stream.read(MAX_PREVIEW_BYTES + 1)

    old_bytes, new_bytes = read_preview(old_path), read_preview(new_path)
    if max(len(old_bytes), len(new_bytes)) > MAX_PREVIEW_BYTES:
        return [], False, size_note
    if _is_binary_bytes(old_bytes) or _is_binary_bytes(new_bytes):
        return [f"Binary file ({len(old_bytes)} B -> {len(new_bytes)} B)"], True, None

    try:
        old_lines = old_bytes.decode("utf-8").splitlines(keepends=True)
        new_lines = new_bytes.decode("utf-8").splitlines(keepends=True)
    except UnicodeDecodeError:
        return [f"Binary file ({len(old_bytes)} B -> {len(new_bytes)} B)"], True, None
    line_count = len(old_lines) + len(new_lines)
    if line_count > MAX_PREVIEW_LINES:
        return [], False, f"Preview omitted ({line_count} input lines, limit {MAX_PREVIEW_LINES})"

    patch = difflib.unified_diff(
        old_lines,
        new_lines,
        fromfile=f"a/{rel_posix}",
        tofile=f"b/{rel_posix}",
        lineterm="",
        n=2,
    )
    diff = []
    for index, line in enumerate(patch):
        if index < 2 or line.startswith("@@"):
            diff.append(line)
        elif line.endswith("\n"):
            diff.append(line[:-1].replace("\r", r"\r"))
        else:
            diff.extend([line.replace("\r", r"\r"), r"\ No newline at end of file"])
    return diff, False, None


def compute_workspace_diff(
    host_root: Path,
    shadow_dir: Path,
    cloak_report: CloakReport,
    baseline_hashes: dict[str, str],
    allow_write: Sequence[str] | None = None,
    extra_exclude: Sequence[str] | None = None,
) -> WorkspaceDiff:
    """
    Compare post-run `shadow_dir` against `baseline_hashes` captured before running.
    - Blocks any symlinks created inside the cage.
    - Blocks any modifications to cloaked/protected secret files.
    - Blocks changes outside `allow_write` when write-scope patterns are configured.
    """
    host_root = host_root.resolve()
    shadow_dir = shadow_dir.resolve()
    protected = cloak_report.protected_rel_paths
    scope_patterns = list(allow_write or [])
    result = WorkspaceDiff()
    seen_shadow: set[str] = set()
    shadow_dirs: set[str] = set()

    for dirpath, dirnames, filenames in os.walk(shadow_dir, followlinks=False):
        shadow_dirs.add(Path(dirpath).relative_to(shadow_dir).as_posix())
        # Refuse to descend into symlinks or ignored system dirs
        clean_dirs = []
        for d in sorted(dirnames):
            full_d = Path(dirpath) / d
            info = _lstat(full_d)
            if info is None:
                continue
            if _is_link(info):
                result.blocked_symlinks.append(full_d.relative_to(shadow_dir).as_posix())
                continue
            if d.lower() in IGNORED_DIRS:
                continue
            clean_dirs.append(d)
        dirnames[:] = clean_dirs

        for fname in sorted(filenames):
            spath = Path(dirpath) / fname
            rel_posix = spath.relative_to(shadow_dir).as_posix()

            info = _lstat(spath)
            if info is None:
                continue
            if _is_link(info):
                result.blocked_symlinks.append(rel_posix)
                if rel_posix in baseline_hashes:
                    seen_shadow.add(rel_posix)
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"Expected a regular file in shadow workspace: {rel_posix}")

            if (
                rel_posix in protected or rel_posix.lower() == CONFIG_FILE_NAME
                or _protected_path(rel_posix, extra_exclude=extra_exclude)
            ):
                # If agent tried to create a brand-new secret file or touch a cloaked one, keep host untouched
                if rel_posix not in protected:
                    result.blocked_secret_writes.append(rel_posix)
                continue

            seen_shadow.add(rel_posix)
            shadow_hash = _sha256_file(spath)
            shadow_mode = _file_mode(info)
            before_hash = baseline_hashes.get(rel_posix)
            before_mode = cloak_report.baseline_modes.get(rel_posix)
            if shadow_hash == before_hash and shadow_mode == before_mode:
                continue
            if scope_patterns and not matches_allow_write(rel_posix, scope_patterns):
                result.blocked_scope_writes.append(rel_posix)
                continue
            host_file = _workspace_file(host_root, rel_posix)
            _expect_file(host_file, before_hash, before_mode)
            kind = "added" if before_hash is None else "modified"
            diff_lines, is_bin, note = [], False, None
            if shadow_hash != before_hash:
                old_path = None if before_hash is None else host_file
                diff_lines, is_bin, note = _make_unified_diff(rel_posix, old_path, spath)
            change = FileChange(
                rel_posix, kind, diff_lines, is_bin, before_hash, shadow_hash,
                before_mode=before_mode, after_mode=shadow_mode, preview_note=note,
            )
            (result.added if kind == "added" else result.modified).append(change)

    blocked_links = set(result.blocked_symlinks)
    for rel_posix in sorted(baseline_hashes.keys()):
        if (
            rel_posix in protected or rel_posix.lower() == CONFIG_FILE_NAME
            or _protected_path(rel_posix, extra_exclude=extra_exclude)
        ):
            continue
        if rel_posix not in seen_shadow:
            if any(parent.as_posix() in blocked_links for parent in PurePosixPath(rel_posix).parents):
                continue
            if rel_posix in shadow_dirs:
                raise ValueError(f"File changed to a directory in shadow workspace: {rel_posix}")
            if scope_patterns and not matches_allow_write(rel_posix, scope_patterns):
                result.blocked_scope_writes.append(rel_posix)
                continue
            host_file = _workspace_file(host_root, rel_posix)
            before_hash = baseline_hashes[rel_posix]
            before_mode = cloak_report.baseline_modes.get(rel_posix)
            _expect_file(host_file, before_hash, before_mode)
            diff_lines, is_bin, note = _make_unified_diff(rel_posix, host_file, None)
            result.deleted.append(FileChange(
                rel_posix, "deleted", diff_lines, is_bin, before_hash=before_hash,
                before_mode=before_mode, preview_note=note,
            ))

    return result


def _history_path(host_root: Path) -> Path:
    return _safe_path(host_root.resolve(), f"{STATE_DIR_NAME}/{HISTORY_FILE_NAME}")


def _snapshot_path(host_root: Path, snapshot_id: str) -> Path:
    if not isinstance(snapshot_id, str) or not snapshot_id or any(
        character not in "0123456789-" for character in snapshot_id
    ):
        raise ValueError("Invalid snapshot ID")
    return _safe_path(host_root, f"{STATE_DIR_NAME}/{SNAPSHOTS_DIR_NAME}/{snapshot_id}")


def _ensure_state_gitignore(host_root: Path) -> None:
    """Create `.agentcage/.gitignore` automatically so snapshots are never committed."""
    gi = _safe_path(host_root, f"{STATE_DIR_NAME}/.gitignore")
    info = _lstat(gi)
    if info is not None:
        if _is_link(info) or not stat.S_ISREG(info.st_mode):
            raise ValueError("Invalid .agentcage/.gitignore")
        return
    fd, name = tempfile.mkstemp(dir=gi.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("# Automatically created by agentcage. Do not commit local snapshots or locks.\n*\n")
        os.replace(temp, gi)
    finally:
        temp.unlink(missing_ok=True)


def resolve_pass_env(host_root: Path, var_names: Sequence[str]) -> dict[str, str]:
    """
    Resolve explicitly allowlisted `--pass-env` variable names from the host
    environment first, falling back to the top-level `.env` file in `host_root`.
    Never accepts `KEY=VALUE` on the command line and never follows symlinks.
    """
    unique_names: list[str] = []
    seen: set[str] = set()
    for raw in var_names:
        name = validate_env_var_name(raw)
        if name not in seen:
            seen.add(name)
            unique_names.append(name)

    if not unique_names:
        return {}

    host_root = host_root.resolve()
    dotenv_cache: dict[str, str] | None = None
    resolved: dict[str, str] = {}

    for name in unique_names:
        env_val = os.environ.get(name)
        if env_val:
            resolved[name] = env_val
            continue

        if dotenv_cache is None:
            env_path = _safe_path(host_root, ".env")
            info = _lstat(env_path)
            if info is not None and not _is_link(info) and stat.S_ISREG(info.st_mode):
                dotenv_cache = parse_env_assignments(env_path.read_text(encoding="utf-8-sig"))
            else:
                dotenv_cache = {}

        dotenv_val = dotenv_cache.get(name, "")
        if dotenv_val:
            resolved[name] = dotenv_val
            continue

        raise ValueError(
            f"--pass-env variable {name!r} was not found (or is empty) in the host environment or .env."
        )

    return resolved


@contextmanager
def _workspace_lock(host_root: Path):
    lock_path = _safe_path(host_root, f"{STATE_DIR_NAME}/lock")
    lock_path.parent.mkdir(exist_ok=True)
    _ensure_state_gitignore(host_root)
    with lock_path.open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError("Could not acquire the AgentCage workspace lock") from exc
        yield


def load_history(host_root: Path) -> list[dict]:
    hp = _history_path(host_root)
    info = _lstat(hp)
    if info is None:
        return []
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("AgentCage history must be a regular file")
    try:
        data = json.loads(hp.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("AgentCage history could not be read") from exc
    if not isinstance(data, list) or not all(isinstance(entry, dict) and "id" in entry for entry in data):
        raise ValueError("Invalid AgentCage history")
    return data


def _write_json(path: Path, data: dict | list[dict]) -> None:
    fd, name = tempfile.mkstemp(dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(data, file, ensure_ascii=False, indent=2)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def _save_history(host_root: Path, entries: list[dict]) -> None:
    _write_json(_history_path(host_root), entries)


def _copy_into_workspace(
    src: Path, host_root: Path, rel_posix: str, before_hash: str | None, after_hash: str,
    before_mode: int | None = None, after_mode: int | None = None,
) -> None:
    dst = _workspace_file(host_root, rel_posix)
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=dst.parent)
    os.close(fd)
    temp = Path(name)
    try:
        shutil.copy2(src, temp)
        _expect_file(temp, after_hash, after_mode)
        dst = _workspace_file(host_root, rel_posix)
        _expect_file(dst, before_hash, before_mode)
        if before_hash is not None:
            os.replace(temp, dst)
        elif os.name == "nt":
            os.rename(temp, dst)
        else:
            # Publish a new file without overwriting another writer's destination.
            os.link(temp, dst)
    finally:
        temp.unlink(missing_ok=True)


def _apply_preflight(host_root: Path, shadow_dir: Path, diff: WorkspaceDiff) -> list[str]:
    targets: set[Path] = set()
    new_dirs: set[Path] = set()
    for change in diff.all_changes:
        if change.rel_path.lower() == CONFIG_FILE_NAME:
            raise ValueError(f"Writeback cannot replace {CONFIG_FILE_NAME}")
        dst = _workspace_file(host_root, change.rel_path)
        if dst in targets:
            raise ValueError(f"Multiple changes target the same path: {change.rel_path}")
        targets.add(dst)
        _expect_file(dst, change.before_hash, change.before_mode)
        if change.kind != "deleted":
            src = _workspace_file(shadow_dir, change.rel_path)
            if change.after_hash is None:
                raise ValueError(f"Missing hash for staged file: {change.rel_path}")
            if change.after_mode is not None and change.after_mode & 0o7000:
                raise ValueError(f"Special POSIX mode bits are not allowed in writeback: {change.rel_path}")
            _expect_file(src, change.after_hash, change.after_mode)
            parent = dst.parent
            while parent != host_root and _lstat(parent) is None:
                new_dirs.add(parent)
                parent = parent.parent
    relative_dirs = (path.relative_to(host_root).as_posix() for path in new_dirs)
    return sorted(relative_dirs, key=lambda path: (-path.count("/"), path))


def apply_changes(
    host_root: Path,
    shadow_dir: Path,
    diff: WorkspaceDiff,
    command: str,
    *,
    redaction_secrets: list[str] | None = None,
) -> dict:
    """
    Create an automatic rollback snapshot in `.agentcage/snapshots/<id>/`,
    then apply all approved changes from `shadow_dir` into `host_root`.
    """
    host_root = host_root.resolve()
    shadow_dir = shadow_dir.resolve()
    with _workspace_lock(host_root):
        history = load_history(host_root)
        pending = next((entry for entry in history if entry.get("status") == "pending"), None)
        if pending is not None:
            raise ValueError(f"Recover unfinished snapshot {pending['id']} with agentcage undo")

        created_dirs = _apply_preflight(host_root, shadow_dir, diff)
        now = datetime.now(timezone.utc)
        snap_id = now.strftime("%Y%m%d-%H%M%S-%f")
        snap_dir = _snapshot_path(host_root, snap_id)
        snap_dir.mkdir(parents=True)
        backup_root = snap_dir / "backup"

        for change in diff.modified + diff.deleted:
            src = _workspace_file(host_root, change.rel_path)
            _expect_file(src, change.before_hash, change.before_mode)
            dest = _safe_path(backup_root, change.rel_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            _expect_file(dest, change.before_hash, change.before_mode)

        _write_json(_safe_path(snap_dir, "preview.json"), {
            change.rel_path: {
                "diff_lines": [redact_output(line, redaction_secrets)[0] for line in change.diff_lines],
                "is_binary": change.is_binary,
                "preview_note": change.preview_note,
            }
            for change in diff.all_changes
        })

        manifest = {
            "id": snap_id,
            "timestamp": now.isoformat(),
            "command": command,
            "added": [change.rel_path for change in diff.added],
            "modified": [change.rel_path for change in diff.modified],
            "deleted": [change.rel_path for change in diff.deleted],
            "before_hashes": {change.rel_path: change.before_hash for change in diff.all_changes},
            "after_hashes": {change.rel_path: change.after_hash for change in diff.all_changes},
            "before_modes": {change.rel_path: change.before_mode for change in diff.all_changes},
            "after_modes": {change.rel_path: change.after_mode for change in diff.all_changes},
            "recorded_preview": True,
            "created_dirs": created_dirs,
            "status": "pending",
            "undone": False,
        }
        manifest_path = snap_dir / "manifest.json"
        _write_json(manifest_path, manifest)
        history.append(manifest)
        _save_history(host_root, history)

        try:
            for change in diff.added + diff.modified:
                assert change.after_hash is not None  # Checked before creating the snapshot.
                src = _workspace_file(shadow_dir, change.rel_path)
                _copy_into_workspace(
                    src, host_root, change.rel_path, change.before_hash, change.after_hash,
                    change.before_mode, change.after_mode,
                )
            for change in diff.deleted:
                dst = _workspace_file(host_root, change.rel_path)
                _expect_file(dst, change.before_hash, change.before_mode)
                dst.unlink()

            manifest["status"] = "applied"
            _write_json(manifest_path, manifest)
            _save_history(host_root, history)
        except (OSError, ValueError) as exc:
            raise ValueError(
                f"Snapshot {snap_id} requires recovery. Run agentcage undo {snap_id}. {exc}"
            ) from exc
    return manifest


def undo_snapshot(host_root: Path, snapshot_id: str | None = None) -> dict:
    """
    Roll back the most recent non-undone snapshot (or a specific `snapshot_id`).
    Restores modified/deleted files and removes files added by that run.
    """
    host_root = host_root.resolve()
    if _lstat(_history_path(host_root)) is None:
        raise ValueError("No agentcage snapshots found in this workspace.")
    with _workspace_lock(host_root):
        return _undo_locked(host_root, snapshot_id)


def _undo_locked(host_root: Path, snapshot_id: str | None) -> dict:
    history = load_history(host_root)
    if not history:
        raise ValueError("No agentcage snapshots found in this workspace.")

    target_entry = None
    if snapshot_id:
        for entry in reversed(history):
            if entry["id"] == snapshot_id:
                target_entry = entry
                break
        if not target_entry:
            raise ValueError(f"Snapshot not found: {snapshot_id}")
        if target_entry.get("undone"):
            raise ValueError(f"Snapshot has already been rolled back: {snapshot_id}")
    else:
        for entry in reversed(history):
            if not entry.get("undone"):
                target_entry = entry
                break
        if not target_entry:
            raise ValueError("All snapshots have already been rolled back.")

    snap_id = target_entry["id"]
    snap_dir = _snapshot_path(host_root, snap_id)
    before = target_entry.get("before_hashes")
    after = target_entry.get("after_hashes")
    before_modes = target_entry.get("before_modes", {})
    after_modes = target_entry.get("after_modes", {})
    backup_root = _safe_path(snap_dir, "backup")
    planned: dict[str, tuple[tuple[str | None, int | None], tuple[str | None, int | None]]] = {}
    for kind in ("added", "modified", "deleted"):
        for rel_path in target_entry.get(kind, []):
            current = _file_state(_workspace_file(host_root, rel_path))
            original = (None, None) if kind == "added" else _file_state(_workspace_file(backup_root, rel_path))
            if kind != "added" and original[0] is None:
                raise ValueError(f"Snapshot backup is missing: {rel_path}")
            before_mode, after_mode = before_modes.get(rel_path), after_modes.get(rel_path)
            track_modes = os.name == "posix" and (before_mode is not None or after_mode is not None)
            if not track_modes:
                current, original = (current[0], None), (original[0], None)
                before_mode = after_mode = None
            if before is not None and after is not None:
                if original != (before[rel_path], before_mode):
                    raise ValueError(f"Snapshot backup has changed: {rel_path}")
                if current not in ((before[rel_path], before_mode), (after[rel_path], after_mode)):
                    raise ValueError(f"Workspace changed after snapshot: {rel_path}")
            if current != original:
                planned[rel_path] = (current, original)

    removed_added: list[str] = []
    restored_files: list[str] = []
    for rel_path, ((current_hash, current_mode), (original_hash, original_mode)) in planned.items():
        if original_hash is None:
            dst = _workspace_file(host_root, rel_path)
            _expect_file(dst, current_hash, current_mode)
            dst.unlink()
            removed_added.append(rel_path)
        else:
            src = _workspace_file(backup_root, rel_path)
            _copy_into_workspace(src, host_root, rel_path, current_hash, original_hash, current_mode, original_mode)
            restored_files.append(rel_path)

    for rel_path in target_entry.get("created_dirs", []):
        directory = _workspace_file(host_root, rel_path)
        try:
            directory.rmdir()
        except OSError:
            pass

    target_entry["undone"] = True
    target_entry["status"] = "undone"
    target_entry["undone_at"] = datetime.now(timezone.utc).isoformat()
    _write_json(_safe_path(snap_dir, "manifest.json"), target_entry)
    _save_history(host_root, history)

    return {
        "id": snap_id,
        "command": target_entry.get("command", ""),
        "restored": restored_files,
        "removed": removed_added,
    }


def _dir_size_bytes(directory: Path) -> int:
    total = 0
    for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
        dirnames[:] = [
            d for d in dirnames
            if (info := _lstat(Path(dirpath) / d)) is not None and not _is_link(info)
        ]
        for fname in filenames:
            info = _lstat(Path(dirpath) / fname)
            if info is not None and not _is_link(info) and stat.S_ISREG(info.st_mode):
                total += info.st_size
    return total


def prune_snapshots(host_root: Path, keep: int = 10) -> dict:
    """
    Prune undone and older applied snapshots under `.agentcage/snapshots/`,
    always preserving any `pending` snapshot that requires crash recovery.
    """
    if keep < 0:
        raise ValueError("--keep must be >= 0")

    host_root = host_root.resolve()
    state_dir = _safe_path(host_root, STATE_DIR_NAME)
    if _lstat(state_dir) is None:
        return {"removed_ids": [], "kept": 0, "skipped_pending": [], "freed_bytes": 0}

    with _workspace_lock(host_root):
        history = load_history(host_root)
        active_indices = [
            i for i, entry in enumerate(history)
            if not entry.get("undone") and entry.get("status") != "pending"
        ]
        keep_active = set(active_indices[-keep:]) if keep > 0 else set()

        kept_entries: list[dict] = []
        pruned_entries: list[dict] = []
        skipped_pending: list[str] = []

        for i, entry in enumerate(history):
            if entry.get("status") == "pending":
                kept_entries.append(entry)
                skipped_pending.append(entry["id"])
            elif i in keep_active:
                kept_entries.append(entry)
            else:
                pruned_entries.append(entry)

        removed_ids: list[str] = []
        freed_bytes = 0

        for entry in pruned_entries:
            snap_id = entry["id"]
            snap_dir = _snapshot_path(host_root, snap_id)
            info = _lstat(snap_dir)
            if info is not None and not _is_link(info) and stat.S_ISDIR(info.st_mode):
                freed_bytes += _dir_size_bytes(snap_dir)
                shutil.rmtree(snap_dir)
            removed_ids.append(snap_id)

        # Also clean up orphaned snapshot directories not referenced by remaining history
        kept_ids = {entry["id"] for entry in kept_entries}
        snapshots_root = _safe_path(host_root, f"{STATE_DIR_NAME}/{SNAPSHOTS_DIR_NAME}")
        sroot_info = _lstat(snapshots_root)
        if sroot_info is not None and not _is_link(sroot_info) and stat.S_ISDIR(sroot_info.st_mode):
            for child in sorted(snapshots_root.iterdir()):
                if child.name in kept_ids:
                    continue
                if not child.name or any(ch not in "0123456789-" for ch in child.name):
                    continue
                cinfo = _lstat(child)
                if cinfo is not None and not _is_link(cinfo) and stat.S_ISDIR(cinfo.st_mode):
                    freed_bytes += _dir_size_bytes(child)
                    shutil.rmtree(child)
                    if child.name not in removed_ids:
                        removed_ids.append(child.name)

        if history or kept_entries:
            _save_history(host_root, kept_entries)

        return {
            "removed_ids": removed_ids,
            "kept": len(kept_entries),
            "skipped_pending": skipped_pending,
            "freed_bytes": freed_bytes,
        }


def show_snapshot(host_root: Path, snapshot_id: str | None = None) -> dict:
    """
    Inspect the saved approval preview for the latest or specified snapshot.
    """
    host_root = host_root.resolve()
    history = load_history(host_root)
    if not history:
        raise ValueError("No agentcage snapshots found in this workspace.")

    target_entry = None
    if snapshot_id:
        for entry in reversed(history):
            if entry["id"] == snapshot_id:
                target_entry = entry
                break
        if target_entry is None:
            raise ValueError(f"Snapshot not found: {snapshot_id}")
    else:
        target_entry = history[-1]

    snap_id = target_entry["id"]
    is_undone = bool(target_entry.get("undone"))
    status = "undone" if is_undone else target_entry.get("status", "applied")
    snap_dir = _snapshot_path(host_root, snap_id)
    backup_root = _safe_path(snap_dir, "backup")
    before_hashes = target_entry.get("before_hashes") or {}
    after_hashes = target_entry.get("after_hashes") or {}
    before_modes = target_entry.get("before_modes", {})
    after_modes = target_entry.get("after_modes", {})
    recorded_preview = target_entry.get("recorded_preview", False)
    previews = {}
    if recorded_preview:
        try:
            saved = json.loads(_safe_path(snap_dir, "preview.json").read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                previews = saved
        except (OSError, ValueError):
            pass  # The historical patch cannot be recovered from the live workspace.

    files_info: list[dict] = []
    for kind in ("added", "modified", "deleted"):
        for rel_path in target_entry.get(kind, []):
            diff_lines: list[str] = []
            is_binary = False
            drifted = False
            preview_note = None
            after_mode = after_modes.get(rel_path)

            if not is_undone and rel_path in after_hashes:
                try:
                    host_file = _workspace_file(host_root, rel_path)
                    _expect_file(host_file, after_hashes[rel_path], after_mode if os.name == "posix" else None)
                except (OSError, ValueError):
                    drifted = True

            if recorded_preview:
                preview = previews.get(rel_path, {})
                diff_lines = preview.get("diff_lines", [])
                is_binary = preview.get("is_binary", False)
                preview_note = preview.get("preview_note") if preview else "Saved preview unavailable"
            elif not is_undone:
                preview_note = "Historical preview unavailable for this older snapshot"
                if not drifted and rel_path in before_hashes and rel_path in after_hashes:
                    try:
                        backup_file = None if kind == "added" else _workspace_file(backup_root, rel_path)
                        if backup_file is not None:
                            _expect_file(backup_file, before_hashes[rel_path])
                        diff_lines, is_binary, preview_note = _make_unified_diff(
                            rel_path, backup_file, None if kind == "deleted" else host_file,
                        )
                        diff_lines = [redact_output(line)[0] for line in diff_lines]
                    except (OSError, ValueError):
                        pass

            files_info.append(
                {
                    "rel_path": rel_path,
                    "kind": kind,
                    "is_binary": is_binary,
                    "drifted": drifted,
                    "diff_lines": diff_lines,
                    "before_mode": before_modes.get(rel_path),
                    "after_mode": after_mode,
                    "preview_note": preview_note,
                }
            )

    return {
        "id": snap_id,
        "timestamp": target_entry.get("timestamp", ""),
        "status": status,
        "command": target_entry.get("command", ""),
        "added": list(target_entry.get("added", [])),
        "modified": list(target_entry.get("modified", [])),
        "deleted": list(target_entry.get("deleted", [])),
        "files": files_info,
    }
