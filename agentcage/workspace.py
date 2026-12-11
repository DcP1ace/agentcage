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
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from agentcage.cloak import (
    IGNORED_DIRS,
    CloakReport,
    cloak_env_content,
    is_env_secret_file,
    is_excluded_secret_file,
)

STATE_DIR_NAME = ".agentcage"
SNAPSHOTS_DIR_NAME = "snapshots"
HISTORY_FILE_NAME = "history.json"
MAX_FILE_BYTES_DEFAULT = 25 * 1024 * 1024  # 25 MB safety cap per staged file


@dataclass
class FileChange:
    rel_path: str
    kind: str  # "added" | "modified" | "deleted"
    diff_lines: list[str] = field(default_factory=list)
    is_binary: bool = False


@dataclass
class WorkspaceDiff:
    added: list[FileChange] = field(default_factory=list)
    modified: list[FileChange] = field(default_factory=list)
    deleted: list[FileChange] = field(default_factory=list)
    blocked_symlinks: list[str] = field(default_factory=list)
    blocked_secret_writes: list[str] = field(default_factory=list)

    @property
    def all_changes(self) -> list[FileChange]:
        return self.added + self.modified + self.deleted

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.modified or self.deleted)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample[:4096]


def _safe_resolve_under(base: Path, rel_posix: str) -> Path:
    """Prevent path traversal when mapping a relative path onto a base directory."""
    clean = rel_posix.replace("\\", "/").lstrip("/")
    target = (base / clean).resolve()
    base_resolved = base.resolve()
    if not target.is_relative_to(base_resolved):
        raise ValueError(f"Path escape blocked: {rel_posix}")
    return target


def stage_workspace(
    host_root: Path,
    cloak_secrets: bool = True,
    max_file_bytes: int = MAX_FILE_BYTES_DEFAULT,
) -> tuple[Path, CloakReport, dict[str, str]]:
    """
    Create an isolated shadow copy of `host_root` in a temporary directory.
    Returns:
      - shadow_dir: Path to temporary staged workspace
      - cloak_report: Which files were cloaked/omitted and secret strings for redaction
      - baseline_hashes: {rel_posix: sha256} of all non-cloaked staged files
    """
    host_root = host_root.resolve()
    shadow_dir = Path(tempfile.mkdtemp(prefix="agentcage_work_")).resolve()
    report = CloakReport()
    baseline_hashes: dict[str, str] = {}
    secret_counter = 1

    for dirpath, dirnames, filenames in os.walk(host_root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        rel_dir = Path(dirpath).relative_to(host_root)
        target_dir = shadow_dir / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)

        for fname in sorted(filenames):
            src = Path(dirpath) / fname
            if src.is_symlink():
                continue
            rel_posix = src.relative_to(host_root).as_posix()

            if cloak_secrets and is_excluded_secret_file(rel_posix):
                report.excluded_secret_files.append(rel_posix)
                continue

            try:
                size = src.stat().st_size
            except OSError:
                continue
            if size > max_file_bytes:
                continue

            dst = target_dir / fname
            if cloak_secrets and is_env_secret_file(fname):
                raw_text = src.read_text(encoding="utf-8-sig", errors="ignore")
                cloaked_text, secrets, secret_counter = cloak_env_content(raw_text, secret_counter)
                dst.write_text(cloaked_text, encoding="utf-8")
                report.cloaked_env_files.append(rel_posix)
                report.masked_values.extend(secrets)
                continue

            shutil.copy2(src, dst)
            baseline_hashes[rel_posix] = _sha256_file(dst)

    return shadow_dir, report, baseline_hashes


def _make_unified_diff(rel_posix: str, old_path: Path | None, new_path: Path | None) -> tuple[list[str], bool]:
    old_bytes = old_path.read_bytes() if (old_path and old_path.exists()) else b""
    new_bytes = new_path.read_bytes() if (new_path and new_path.exists()) else b""
    if _is_binary_bytes(old_bytes) or _is_binary_bytes(new_bytes):
        return [f"Binary file ({len(old_bytes)} B -> {len(new_bytes)} B)"], True

    old_lines = old_bytes.decode("utf-8", errors="replace").splitlines()
    new_lines = new_bytes.decode("utf-8", errors="replace").splitlines()
    diff = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{rel_posix}",
            tofile=f"b/{rel_posix}",
            lineterm="",
            n=2,
        )
    )
    return diff[:120], False


def compute_workspace_diff(
    host_root: Path,
    shadow_dir: Path,
    cloak_report: CloakReport,
    baseline_hashes: dict[str, str],
) -> WorkspaceDiff:
    """
    Compare post-run `shadow_dir` against `baseline_hashes` captured before running.
    - Blocks any symlinks created inside the cage.
    - Blocks any modifications to cloaked/protected secret files.
    """
    host_root = host_root.resolve()
    shadow_dir = shadow_dir.resolve()
    protected = cloak_report.protected_rel_paths
    result = WorkspaceDiff()
    seen_shadow: set[str] = set()

    for dirpath, dirnames, filenames in os.walk(shadow_dir, followlinks=False):
        # Refuse to descend into symlinks or ignored system dirs
        clean_dirs = []
        for d in sorted(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                result.blocked_symlinks.append(full_d.relative_to(shadow_dir).as_posix())
                continue
            if d in IGNORED_DIRS:
                continue
            clean_dirs.append(d)
        dirnames[:] = clean_dirs

        for fname in sorted(filenames):
            spath = Path(dirpath) / fname
            rel_posix = spath.relative_to(shadow_dir).as_posix()

            if spath.is_symlink():
                result.blocked_symlinks.append(rel_posix)
                continue

            if rel_posix in protected or is_env_secret_file(fname) or is_excluded_secret_file(rel_posix):
                # If agent tried to create a brand-new secret file or touch a cloaked one, keep host untouched
                if rel_posix not in protected:
                    result.blocked_secret_writes.append(rel_posix)
                continue

            seen_shadow.add(rel_posix)
            shadow_hash = _sha256_file(spath)

            if rel_posix not in baseline_hashes:
                diff_lines, is_bin = _make_unified_diff(rel_posix, None, spath)
                result.added.append(FileChange(rel_posix, "added", diff_lines, is_bin))
            elif shadow_hash != baseline_hashes[rel_posix]:
                host_file = _safe_resolve_under(host_root, rel_posix)
                diff_lines, is_bin = _make_unified_diff(rel_posix, host_file, spath)
                result.modified.append(FileChange(rel_posix, "modified", diff_lines, is_bin))

    for rel_posix in sorted(baseline_hashes.keys()):
        if rel_posix in protected:
            continue
        if rel_posix not in seen_shadow:
            host_file = _safe_resolve_under(host_root, rel_posix)
            diff_lines, is_bin = _make_unified_diff(rel_posix, host_file, None)
            result.deleted.append(FileChange(rel_posix, "deleted", diff_lines, is_bin))

    return result


def _history_path(host_root: Path) -> Path:
    return host_root / STATE_DIR_NAME / HISTORY_FILE_NAME


def _snapshots_dir(host_root: Path) -> Path:
    return host_root / STATE_DIR_NAME / SNAPSHOTS_DIR_NAME


def load_history(host_root: Path) -> list[dict]:
    hp = _history_path(host_root)
    if not hp.exists():
        return []
    try:
        data = json.loads(hp.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_history(host_root: Path, entries: list[dict]) -> None:
    hp = _history_path(host_root)
    hp.parent.mkdir(parents=True, exist_ok=True)
    hp.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")


def apply_changes(
    host_root: Path,
    shadow_dir: Path,
    diff: WorkspaceDiff,
    command: str,
) -> dict:
    """
    Create an automatic rollback snapshot in `.agentcage/snapshots/<id>/`,
    then apply all approved changes from `shadow_dir` into `host_root`.
    """
    host_root = host_root.resolve()
    shadow_dir = shadow_dir.resolve()
    now = datetime.now(timezone.utc)
    snap_id = now.strftime("%Y%m%d-%H%M%S-%f")[:20]
    snap_dir = _snapshots_dir(host_root) / snap_id
    backup_root = snap_dir / "backup"
    backup_root.mkdir(parents=True, exist_ok=True)

    # 1. Backup pre-change host files for modified & deleted entries
    for ch in diff.modified + diff.deleted:
        host_file = _safe_resolve_under(host_root, ch.rel_path)
        if host_file.exists() and not host_file.is_symlink():
            dest = _safe_resolve_under(backup_root, ch.rel_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(host_file, dest)

    manifest = {
        "id": snap_id,
        "timestamp": now.isoformat(),
        "command": command,
        "added": [c.rel_path for c in diff.added],
        "modified": [c.rel_path for c in diff.modified],
        "deleted": [c.rel_path for c in diff.deleted],
        "undone": False,
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    # 2. Apply added & modified files from shadow to host
    for ch in diff.added + diff.modified:
        src = _safe_resolve_under(shadow_dir, ch.rel_path)
        if src.is_symlink() or not src.exists():
            continue
        dst = _safe_resolve_under(host_root, ch.rel_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    # 3. Apply deletions on host
    for ch in diff.deleted:
        dst = _safe_resolve_under(host_root, ch.rel_path)
        if dst.exists() and not dst.is_symlink():
            dst.unlink()

    # 4. Append to history log
    history = load_history(host_root)
    history.append(manifest)
    _save_history(host_root, history)
    return manifest


def undo_snapshot(host_root: Path, snapshot_id: str | None = None) -> dict:
    """
    Roll back the most recent non-undone snapshot (or a specific `snapshot_id`).
    Restores modified/deleted files and removes files added by that run.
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
        if not target_entry:
            raise ValueError(f"Snapshot not found: {snapshot_id}")
    else:
        for entry in reversed(history):
            if not entry.get("undone"):
                target_entry = entry
                break
        if not target_entry:
            raise ValueError("All snapshots have already been rolled back.")

    snap_id = target_entry["id"]
    snap_dir = _snapshots_dir(host_root) / snap_id
    backup_root = snap_dir / "backup"

    removed_added: list[str] = []
    restored_files: list[str] = []

    # 1. Remove files that were added in that run
    for rel_posix in target_entry.get("added", []):
        dst = _safe_resolve_under(host_root, rel_posix)
        if dst.exists() and not dst.is_symlink():
            dst.unlink()
            removed_added.append(rel_posix)
            # Clean empty parent dirs inside host_root
            parent = dst.parent
            while parent != host_root and parent.is_relative_to(host_root):
                try:
                    parent.rmdir()
                    parent = parent.parent
                except OSError:
                    break

    # 2. Restore modified & deleted files from backup
    for rel_posix in target_entry.get("modified", []) + target_entry.get("deleted", []):
        bak = _safe_resolve_under(backup_root, rel_posix)
        if bak.exists():
            dst = _safe_resolve_under(host_root, rel_posix)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(bak, dst)
            restored_files.append(rel_posix)

    target_entry["undone"] = True
    target_entry["undone_at"] = datetime.now(timezone.utc).isoformat()
    _save_history(host_root, history)

    manifest_path = snap_dir / "manifest.json"
    if manifest_path.exists():
        manifest_path.write_text(json.dumps(target_entry, ensure_ascii=False, indent=2), encoding="utf-8")

    return {
        "id": snap_id,
        "command": target_entry.get("command", ""),
        "restored": restored_files,
        "removed": removed_added,
    }
