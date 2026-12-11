"""
cloak.py — Physical secret cloaking, output redaction, and repository audit.

Key idea:
- `.env` files are rewritten inside the shadow cage so variable NAMES remain
  visible (apps/scripts don't crash on missing keys), while every real VALUE is
  replaced with a deterministic dummy token (`__CAGED_SECRET_1__`).
- Binary/key credential files (`*.pem`, `*.key`, `id_rsa*`, `*credentials*.json`)
  are omitted from the shadow cage completely.
- Any real secret value collected during cloaking (plus high-confidence token
  patterns) is redacted from stdout/stderr before printing.
"""

from __future__ import annotations

import fnmatch
import os
import re
import stat
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

# Directories skipped during workspace staging & auditing
IGNORED_DIRS = {
    ".git",
    ".agentcage",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".next",
    ".turbo",
    ".cache",
}

# Files explicitly safe to keep as-is (templates/examples)
SAFE_ENV_TEMPLATES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    "env.example",
}

# File globs completely excluded from entering the cage
EXCLUDED_SECRET_GLOBS = (
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "*credentials*.json",
    "*service-account*.json",
    "*service_account*.json",
    ".pycoach_config.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
)

# High-confidence inline secret regexes for auditing & output redaction
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI/DeepSeek/Relay API Key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("Google/Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("Stripe Live Key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
AUDIT_IGNORE_RE = re.compile(r"(?:#|//)\s*agentcage:\s*ignore\b", re.IGNORECASE)
ENV_ASSIGNMENT = re.compile(r"([ \t]*(?:export[ \t]+)?)([A-Za-z_][A-Za-z0-9_]*)([ \t]*=[ \t]*)")
ENV_QUOTED_VALUE = {
    '"': re.compile(r'"([^"\\]*(?:\\[\s\S][^"\\]*)*)"'),
    "'": re.compile(r"'([^'\\]*(?:\\[\s\S][^'\\]*)*)'"),
}
ENV_INLINE_COMMENT = re.compile(r"[ \t]#")


@dataclass
class CloakReport:
    cloaked_env_files: list[str] = field(default_factory=list)
    excluded_secret_files: list[str] = field(default_factory=list)
    masked_values: list[str] = field(default_factory=list)
    baseline_modes: dict[str, int] = field(default_factory=dict)

    @property
    def protected_rel_paths(self) -> set[str]:
        return set(self.cloaked_env_files) | set(self.excluded_secret_files)


def is_env_secret_file(filename: str) -> bool:
    low = filename.lower()
    if low in SAFE_ENV_TEMPLATES:
        return False
    return low == ".env" or low.startswith(".env.")


def is_excluded_secret_file(rel_posix: str, extra_globs: Sequence[str] | None = None) -> bool:
    name = Path(rel_posix).name.lower()
    parts = [p.lower() for p in Path(rel_posix).parts]
    if ".ssh" in parts or ".aws" in parts or ".gnupg" in parts:
        return True
    if matches_extra_exclude(rel_posix, extra_globs):
        return True
    return name not in SAFE_ENV_TEMPLATES and any(fnmatch.fnmatch(name, pat) for pat in EXCLUDED_SECRET_GLOBS)


def matches_extra_exclude(rel_posix: str, extra_globs: Sequence[str] | None) -> bool:
    rel = rel_posix.lower()
    name = Path(rel_posix).name.lower()
    for raw_pattern in extra_globs or ():
        pattern = raw_pattern.strip().replace("\\", "/")
        while pattern.startswith("./"):
            pattern = pattern[2:]
        pattern = pattern.lstrip("/").lower()
        if pattern and (fnmatch.fnmatchcase(rel, pattern) or ("/" not in pattern and fnmatch.fnmatchcase(name, pattern))):
            return True
    return False


def validate_env_var_name(name: str) -> str:
    """Validate an allowlisted environment variable name (never accepts KEY=VALUE)."""
    if not isinstance(name, str) or not ENV_NAME_RE.fullmatch(name):
        raise ValueError(
            "Invalid environment variable name. "
            "Pass the variable name only (e.g. OPENAI_API_KEY), never KEY=VALUE."
        )
    return name


def _iter_dotenv_entries(content: str):
    """Yield (line_end, raw_line_or_none, (prefix, key, equals, value) or None) for dotenv text."""
    content = content.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if "\x00" in content:
        raise ValueError("Invalid dotenv text")

    position = 0
    length = len(content)
    while position < length:
        line_end = content.find("\n", position)
        if line_end == -1:
            line_end = length
        line = content[position:line_end]
        if not line.strip() or line.lstrip().startswith("#"):
            yield line_end < length, line, None
        else:
            match = ENV_ASSIGNMENT.match(content, position)
            if match is None:
                raise ValueError("Unsupported dotenv assignment")
            prefix, key, equals = match.groups()
            value_start = match.end()
            quote = content[value_start:value_start + 1]
            if quote in ENV_QUOTED_VALUE:
                value_match = ENV_QUOTED_VALUE[quote].match(content, value_start)
                if value_match is None:
                    raise ValueError("Unterminated quoted dotenv value")
                line_end = content.find("\n", value_match.end())
                if line_end == -1:
                    line_end = length
                suffix = content[value_match.end():line_end].strip()
                if suffix and not suffix.startswith("#"):
                    raise ValueError("Unsupported suffix on quoted dotenv value")
                value = value_match.group(1)
            else:
                raw_value = content[value_start:line_end]
                value = "" if raw_value.startswith("#") else ENV_INLINE_COMMENT.split(raw_value, 1)[0].strip()
                if value.endswith("\\"):
                    raise ValueError("Unsupported dotenv continuation")
            yield line_end < length, None, (prefix, key, equals, value)
        position = line_end + 1


def parse_env_assignments(content: str) -> dict[str, str]:
    """Parse KEY=VALUE pairs from a valid dotenv file using the strict cloaking grammar."""
    parsed: dict[str, str] = {}
    for _, _, entry in _iter_dotenv_entries(content):
        if entry is not None:
            _, key, _, value = entry
            parsed[key] = value
    return parsed


def cloak_env_content(content: str, start_index: int = 1) -> tuple[str, list[str], int]:
    """
    Replace real values in a .env file with deterministic dummy tokens while
    keeping comments and variable names intact.
    """
    out_lines: list[str] = []
    real_secrets: list[str] = []
    counter = start_index

    for has_newline, passthrough_line, entry in _iter_dotenv_entries(content):
        if entry is None:
            masked = passthrough_line or ""
        else:
            prefix, key, equals, value = entry
            masked = f"{prefix}{key}{equals}"
            if value:
                if len(value) >= 6:
                    real_secrets.append(value)
                masked += f"__CAGED_SECRET_{counter}__"
                counter += 1
        out_lines.append(masked)
        if has_newline:
            out_lines.append("\n")

    return "".join(out_lines), real_secrets, counter


def expand_redaction_secrets(known_secrets: list[str] | None) -> list[str]:
    """Expand known secrets so line-by-line streaming also scrubs multiline secret segments."""
    expanded: set[str] = set()
    for secret in known_secrets or []:
        if secret.strip("\r\n"):
            expanded.add(secret)
        if "\n" in secret or "\r" in secret:
            expanded.update(segment for segment in secret.splitlines() if segment.strip())
    return sorted(expanded, key=lambda value: (-len(value), value))


def redact_output(text: str, known_secrets: list[str] | None = None) -> tuple[str, int]:
    """Scrub known secret values and high-confidence token patterns from output."""
    if not text:
        return text, 0
    secrets = expand_redaction_secrets(known_secrets)
    if secrets:
        redacted, hits = re.subn("|".join(re.escape(value) for value in secrets), "[REDACTED_BY_AGENTCAGE]", text)
    else:
        redacted, hits = text, 0

    for _, pattern in SECRET_PATTERNS:
        redacted, count = pattern.subn("[REDACTED_BY_AGENTCAGE]", redacted)
        hits += count

    return redacted, hits


def _git_ignored_paths(root: Path, paths: list[str]) -> set[str]:
    if not paths:
        return set()
    try:
        ignored = subprocess.run(
            ["git", "-C", str(root), "check-ignore", "--stdin", "-z"],
            input=b"".join(os.fsencode(path) + b"\x00" for path in paths),
            capture_output=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    if ignored.returncode not in (0, 1):
        return set()
    return {os.fsdecode(path) for path in ignored.stdout.split(b"\x00") if path}


def _audit_path_info(path: Path) -> os.stat_result | None:
    try:
        info = path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return None
    return info


def audit_workspace(root: Path, extra_exclude: Sequence[str] | None = None) -> dict:
    """
    Audit a directory for secrets an uncaged AI CLI could read or leak.
    Returns a structured report with a 0-100 readiness score.
    """
    root = root.resolve()
    exposed_env: list[str] = []
    excluded_keys: list[str] = []
    inline_leaks: list[dict] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d.lower() not in IGNORED_DIRS
            and (info := _audit_path_info(Path(dirpath) / d)) is not None and stat.S_ISDIR(info.st_mode)
        ]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            info = _audit_path_info(fpath)
            if info is None or not stat.S_ISREG(info.st_mode) or fname.lower() in IGNORED_DIRS:
                continue
            rel = fpath.relative_to(root).as_posix()

            if is_env_secret_file(fname):
                exposed_env.append(rel)
                continue

            if is_excluded_secret_file(rel, extra_globs=extra_exclude):
                excluded_keys.append(rel)
                continue

            # Scan small text source files for hardcoded keys
            try:
                size = info.st_size
                if size == 0 or size > 256_000:
                    continue
                raw = fpath.read_bytes()
                if b"\x00" in raw[:1024]:
                    continue
                text = raw.decode("utf-8", errors="ignore")
            except OSError:
                continue

            for line_no, line in enumerate(text.splitlines(), start=1):
                if AUDIT_IGNORE_RE.search(line):
                    continue
                for label, pattern in SECRET_PATTERNS:
                    if pattern.search(line):
                        inline_leaks.append({"file": rel, "line": line_no, "type": label})
                        break
                if len(inline_leaks) >= 25:
                    break

    candidates = exposed_env + excluded_keys
    unignored_secrets = set(candidates) - _git_ignored_paths(root, candidates)
    score = 100
    score -= min(len(exposed_env) * 10, 25)
    score -= min(len(excluded_keys) * 15, 30)
    score -= min(len(unignored_secrets) * 15, 30)
    score -= min(len(inline_leaks) * 20, 40)
    score = max(0, score)

    return {
        "root": str(root),
        "score": score,
        "exposed_env_files": sorted(exposed_env),
        "credential_files": sorted(excluded_keys),
        "unignored_secret_files": sorted(unignored_secrets),
        "inline_secret_leaks": inline_leaks,
        "has_gitignore": (root / ".gitignore").exists(),
    }
