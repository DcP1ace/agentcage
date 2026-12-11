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

    @property
    def protected_rel_paths(self) -> set[str]:
        return set(self.cloaked_env_files) | set(self.excluded_secret_files)


def is_env_secret_file(filename: str) -> bool:
    low = filename.lower()
    if low in SAFE_ENV_TEMPLATES:
        return False
    return low == ".env" or low.startswith(".env.")


def is_excluded_secret_file(rel_posix: str) -> bool:
    name = Path(rel_posix).name.lower()
    if name in SAFE_ENV_TEMPLATES:
        return False
    parts = [p.lower() for p in Path(rel_posix).parts]
    if ".ssh" in parts or ".aws" in parts or ".gnupg" in parts:
        return True
    return any(fnmatch.fnmatch(name, pat) for pat in EXCLUDED_SECRET_GLOBS)


def cloak_env_content(content: str, start_index: int = 1) -> tuple[str, list[str], int]:
    """
    Replace real values in a .env file with deterministic dummy tokens while
    keeping comments and variable names intact.
    """
    out_lines: list[str] = []
    real_secrets: list[str] = []
    counter = start_index

    content = content.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if "\x00" in content:
        raise ValueError("Invalid dotenv text")

    position = 0
    while position < len(content):
        line_end = content.find("\n", position)
        if line_end == -1:
            line_end = len(content)
        line = content[position:line_end]
        if not line.strip() or line.lstrip().startswith("#"):
            masked = line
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
                    line_end = len(content)
                suffix = content[value_match.end():line_end].strip()
                if suffix and not suffix.startswith("#"):
                    raise ValueError("Unsupported suffix on quoted dotenv value")
                value = value_match.group(1)
            else:
                raw_value = content[value_start:line_end]
                value = "" if raw_value.startswith("#") else ENV_INLINE_COMMENT.split(raw_value, 1)[0].strip()
                if value.endswith("\\"):
                    raise ValueError("Unsupported dotenv continuation")
            masked = f"{prefix}{key}{equals}"
            if value:
                if len(value) >= 6:
                    real_secrets.append(value)
                masked += f"__CAGED_SECRET_{counter}__"
                counter += 1
        out_lines.append(masked)
        if line_end < len(content):
            out_lines.append("\n")
        position = line_end + 1

    return "".join(out_lines), real_secrets, counter


def redact_output(text: str, known_secrets: list[str] | None = None) -> tuple[str, int]:
    """Scrub known secret values and high-confidence token patterns from output."""
    if not text:
        return text, 0
    redacted = text
    hits = 0

    for secret in sorted(set(known_secrets or []), key=len, reverse=True):
        if len(secret) >= 6 and secret in redacted:
            hits += redacted.count(secret)
            redacted = redacted.replace(secret, "[REDACTED_BY_AGENTCAGE]")

    for _, pattern in SECRET_PATTERNS:
        redacted, count = pattern.subn("[REDACTED_BY_AGENTCAGE]", redacted)
        hits += count

    return redacted, hits


def _parse_gitignore(root: Path) -> list[str]:
    gi = root / ".gitignore"
    if not gi.exists():
        return []
    rules = []
    for line in gi.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            rules.append(s)
    return rules


def _is_covered_by_gitignore(rel_posix: str, rules: list[str]) -> bool:
    name = Path(rel_posix).name
    for rule in rules:
        clean = rule.rstrip("/")
        if fnmatch.fnmatch(rel_posix, clean) or fnmatch.fnmatch(name, clean):
            return True
        if clean == ".env" and name == ".env":
            return True
        if clean == ".env*" and name.startswith(".env"):
            return True
    return False


def audit_workspace(root: Path) -> dict:
    """
    Audit a directory for secrets an uncaged AI CLI could read or leak.
    Returns a structured report with a 0-100 readiness score.
    """
    root = root.resolve()
    gitignore_rules = _parse_gitignore(root)

    exposed_env: list[str] = []
    excluded_keys: list[str] = []
    unignored_secrets: list[str] = []
    inline_leaks: list[dict] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            rel = fpath.relative_to(root).as_posix()

            if is_env_secret_file(fname):
                exposed_env.append(rel)
                if not _is_covered_by_gitignore(rel, gitignore_rules):
                    unignored_secrets.append(rel)
                continue

            if is_excluded_secret_file(rel):
                excluded_keys.append(rel)
                if not _is_covered_by_gitignore(rel, gitignore_rules):
                    unignored_secrets.append(rel)
                continue

            # Scan small text source files for hardcoded keys
            try:
                size = fpath.stat().st_size
                if size == 0 or size > 256_000:
                    continue
                raw = fpath.read_bytes()
                if b"\x00" in raw[:1024]:
                    continue
                text = raw.decode("utf-8", errors="ignore")
            except OSError:
                continue

            for line_no, line in enumerate(text.splitlines(), start=1):
                for label, pattern in SECRET_PATTERNS:
                    if pattern.search(line):
                        inline_leaks.append({"file": rel, "line": line_no, "type": label})
                        break
                if len(inline_leaks) >= 25:
                    break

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
