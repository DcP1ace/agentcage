"""
config.py — Project-level `.agentcage.toml` loader & initializer (zero third-party deps).

Uses Python 3.11+ stdlib `tomllib` when available, with a strict stdlib fallback
parser on Python 3.10 covering strings, ints, booleans, and string arrays.
"""

from __future__ import annotations

import ast
import os
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from agentcage.cloak import validate_env_var_name

CONFIG_FILE_NAME = ".agentcage.toml"

ALLOWED_CONFIG_KEYS = frozenset(
    {
        "image",
        "allow_net",
        "memory",
        "cpus",
        "pids_limit",
        "timeout",
        "pass_env",
        "allow_write",
        "extra_exclude",
    }
)


@dataclass
class CageConfig:
    image: str | None = None
    allow_net: bool = False
    memory: str = "512m"
    cpus: str = "1.5"
    pids_limit: int = 128
    timeout: int = 120
    pass_env: list[str] = field(default_factory=list)
    allow_write: list[str] = field(default_factory=list)
    extra_exclude: list[str] = field(default_factory=list)
    source_path: Path | None = None


def _strip_toml_comment(line: str) -> str:
    """Remove trailing `# ...` comments outside quoted strings."""
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "#":
            return line[:idx]
    return line


def _parse_simple_toml(text: str) -> dict:
    """
    Minimal strict TOML parser for Python 3.10 fallback (no third-party deps).
    Supports top-level keys, `#` comments, strings, booleans, ints, and
    single- or multi-line string arrays.
    """
    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.splitlines()
    result: dict = {}
    i = 0
    while i < len(lines):
        cleaned = _strip_toml_comment(lines[i]).strip()
        i += 1
        if not cleaned:
            continue
        if cleaned.startswith("["):
            raise ValueError(f"Unsupported TOML table header in {CONFIG_FILE_NAME}: {cleaned}")
        if "=" not in cleaned:
            raise ValueError(f"Invalid line in {CONFIG_FILE_NAME}: {cleaned}")
        key_part, val_part = cleaned.split("=", 1)
        key = key_part.strip()
        val_str = val_part.strip()
        if not key or not all(ch.isalnum() or ch in ("_", "-") for ch in key):
            raise ValueError(f"Invalid key in {CONFIG_FILE_NAME}: {key!r}")
        if key in result:
            raise ValueError(f"Duplicate key in {CONFIG_FILE_NAME}: {key!r}")

        # Handle multiline arrays `[ ... ]`
        if val_str.startswith("["):
            bracket_buf = [val_str]
            while not _array_brackets_balanced(" ".join(bracket_buf)):
                if i >= len(lines):
                    raise ValueError(f"Unterminated array for key {key!r} in {CONFIG_FILE_NAME}")
                next_clean = _strip_toml_comment(lines[i]).strip()
                i += 1
                if next_clean:
                    bracket_buf.append(next_clean)
            val_str = " ".join(bracket_buf)
            try:
                parsed = ast.literal_eval(val_str)
            except (SyntaxError, ValueError) as exc:
                raise ValueError(f"Invalid array value for {key!r} in {CONFIG_FILE_NAME}") from exc
            if not isinstance(parsed, list):
                raise ValueError(f"Expected array for {key!r} in {CONFIG_FILE_NAME}")
            result[key] = parsed
            continue

        if val_str == "true":
            result[key] = True
        elif val_str == "false":
            result[key] = False
        elif val_str.startswith(('"', "'")):
            try:
                parsed = ast.literal_eval(val_str)
            except (SyntaxError, ValueError) as exc:
                raise ValueError(f"Invalid string value for {key!r} in {CONFIG_FILE_NAME}") from exc
            if not isinstance(parsed, str):
                raise ValueError(f"Expected string for {key!r} in {CONFIG_FILE_NAME}")
            result[key] = parsed
        else:
            cleaned_num = val_str.replace("_", "")
            try:
                result[key] = float(cleaned_num) if "." in cleaned_num else int(cleaned_num)
            except ValueError as exc:
                raise ValueError(f"Unsupported TOML value for {key!r} in {CONFIG_FILE_NAME}: {val_str}") from exc
    return result


def _array_brackets_balanced(expr: str) -> bool:
    in_quote: str | None = None
    escaped = False
    depth = 0
    for ch in expr:
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
    return depth <= 0 and in_quote is None


def parse_toml_text(text: str) -> dict:
    """Parse TOML text using stdlib `tomllib` (3.11+) or `_parse_simple_toml` (3.10)."""
    try:
        import tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        return _parse_simple_toml(text)
    try:
        return tomllib.loads(text.lstrip("\ufeff"))
    except Exception as exc:
        raise ValueError(f"Invalid TOML in {CONFIG_FILE_NAME}: {exc}") from exc


def _expect_str_list(data: dict, key: str) -> list[str]:
    val = data.get(key)
    if val is None:
        return []
    if not isinstance(val, list) or not all(isinstance(item, str) and item.strip() for item in val):
        raise ValueError(f"{CONFIG_FILE_NAME}: `{key}` must be a list of non-empty strings")
    return [item.strip() for item in val]


def load_project_config(host_root: Path) -> CageConfig:
    """
    Load and strictly validate `<host_root>/.agentcage.toml` if present.
    Refuses symlinks/reparse points and rejects unknown keys so typos never fail open.
    """
    host_root = host_root.resolve()
    cfg_path = host_root / CONFIG_FILE_NAME
    try:
        info = cfg_path.lstat()
    except FileNotFoundError:
        return CageConfig()

    is_link = stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )
    if is_link or not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Refusing to load non-regular or symlinked {CONFIG_FILE_NAME}")

    raw = parse_toml_text(cfg_path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid {CONFIG_FILE_NAME} structure")

    unknown = sorted(set(raw.keys()) - ALLOWED_CONFIG_KEYS)
    if unknown:
        raise ValueError(
            f"Unknown key(s) in {CONFIG_FILE_NAME}: {', '.join(unknown)}. "
            f"Allowed keys: {', '.join(sorted(ALLOWED_CONFIG_KEYS))}"
        )

    cfg = CageConfig(source_path=cfg_path)

    if "image" in raw:
        if not isinstance(raw["image"], str) or not raw["image"].strip():
            raise ValueError(f"{CONFIG_FILE_NAME}: `image` must be a non-empty string")
        cfg.image = raw["image"].strip()

    if "allow_net" in raw:
        if not isinstance(raw["allow_net"], bool):
            raise ValueError(f"{CONFIG_FILE_NAME}: `allow_net` must be a boolean")
        cfg.allow_net = raw["allow_net"]

    if "memory" in raw:
        if not isinstance(raw["memory"], str) or not raw["memory"].strip():
            raise ValueError(f"{CONFIG_FILE_NAME}: `memory` must be a non-empty string (e.g. '512m')")
        cfg.memory = raw["memory"].strip()

    if "cpus" in raw:
        if isinstance(raw["cpus"], bool) or not isinstance(raw["cpus"], (str, int, float)):
            raise ValueError(f"{CONFIG_FILE_NAME}: `cpus` must be a string or number (e.g. '1.5')")
        cfg.cpus = str(raw["cpus"]).strip()

    if "pids_limit" in raw:
        if isinstance(raw["pids_limit"], bool) or not isinstance(raw["pids_limit"], int) or raw["pids_limit"] <= 0:
            raise ValueError(f"{CONFIG_FILE_NAME}: `pids_limit` must be a positive integer")
        cfg.pids_limit = raw["pids_limit"]

    if "timeout" in raw:
        if isinstance(raw["timeout"], bool) or not isinstance(raw["timeout"], int) or raw["timeout"] <= 0:
            raise ValueError(f"{CONFIG_FILE_NAME}: `timeout` must be a positive integer")
        cfg.timeout = raw["timeout"]

    cfg.pass_env = [validate_env_var_name(name) for name in _expect_str_list(raw, "pass_env")]
    cfg.allow_write = _expect_str_list(raw, "allow_write")
    cfg.extra_exclude = _expect_str_list(raw, "extra_exclude")
    return cfg


def render_default_config(image: str = "python:3.12-slim") -> str:
    safe_image = image.replace('"', '\\"')
    return (
        "# agentcage project defaults — CLI flags always override values set here.\n"
        "# Use agentcage run --trust-config to enable this file's execution settings.\n"
        "# Docs: https://github.com/DcP1ace/agentcage\n\n"
        f'image = "{safe_image}"\n'
        "allow_net = false\n"
        'memory = "512m"\n'
        'cpus = "1.5"\n'
        "pids_limit = 128\n"
        "timeout = 120\n\n"
        "# Allowlisted environment variable names for the container (values are redacted from output).\n"
        "pass_env = []\n\n"
        '# Optional write-scope globs (e.g. ["src/**", "tests/**"]); empty allows all non-secret files\n'
        "allow_write = []\n\n"
        '# Extra secret file globs excluded from the cage and flagged by `agentcage audit`\n'
        "extra_exclude = []\n"
    )


def init_project_config(host_root: Path, image: str = "python:3.12-slim", force: bool = False) -> Path:
    """Create `<host_root>/.agentcage.toml` atomically without following symlinks."""
    host_root = host_root.resolve()
    cfg_path = host_root / CONFIG_FILE_NAME
    try:
        info = cfg_path.lstat()
    except FileNotFoundError:
        info = None

    if info is not None:
        is_link = stat.S_ISLNK(info.st_mode) or bool(
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        )
        if is_link:
            raise ValueError(f"Refusing to overwrite symlinked {CONFIG_FILE_NAME}")
        if not force:
            raise ValueError(f"{CONFIG_FILE_NAME} already exists (pass --force to overwrite).")

    fd, tmp_name = tempfile.mkstemp(dir=host_root)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(render_default_config(image=image))
        os.replace(tmp_path, cfg_path)
    finally:
        tmp_path.unlink(missing_ok=True)
    return cfg_path
