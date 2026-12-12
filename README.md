# agentcage

[![CI](https://github.com/DcP1ace/agentcage/actions/workflows/ci.yml/badge.svg)](https://github.com/DcP1ace/agentcage/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agentcage-cli.svg)](https://pypi.org/project/agentcage-cli/)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](https://github.com/DcP1ace/agentcage/blob/main/LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://github.com/DcP1ace/agentcage/blob/main/pyproject.toml)

**Put any AI coding CLI or untrusted command in a 1-command Docker cage — automatic `.env` cloaking, human Diff approval, and instant `agentcage undo` rollback.**

Zero external Python dependencies. Works consistently on **Windows, macOS, and Linux**.

[中文文档 (README.zh-CN.md)](https://github.com/DcP1ace/agentcage/blob/main/README.zh-CN.md) · [5-Minute Getting Started Guide](https://github.com/DcP1ace/agentcage/blob/main/docs/getting-started.md)

<p align="center">
  <img src="https://raw.githubusercontent.com/DcP1ace/agentcage/main/assets/demo.gif" alt="agentcage demo: .env cloaking, diff approval, and instant undo" width="820" />
</p>

---

## Why agentcage?

AI agents and CLI tools increasingly run shell commands and edit local repositories directly. In practice, three things keep going wrong across existing setups:

1. **OS-specific sandboxes break easily** (especially on Windows) or require heavy manual Docker flags.
2. **Agents can read `.env` files, private keys, or credentials** even when prompt instructions ask them not to.
3. **Destructive edits are hard to roll back cleanly** when you haven't committed yet or the tool has no `/undo`.

`agentcage` wraps any command in a consistent, ephemeral safety boundary:

```text
  Your real workspace (untouched)
         │
         ├── 1. Stage shadow copy (.env values -> __CAGED_SECRET_N__, *.pem/*.key omitted)
         ▼
  Hardened Docker Container (--rm, --network none, --read-only rootfs, --cap-drop ALL, memory/PID/timeout caps)
         │
         ├── 2. Redact any leaked tokens from stdout/stderr
         ├── 3. Compute symlink-safe diff (blocking writes to protected secret files)
         ▼
  Human Diff Review: [y]es / [N]o / [d]iff
         │
         ├── 4. Save pre-change backup snapshot -> .agentcage/snapshots/<id>/
         ▼
  Apply to host  <──── instant rollback anytime: `agentcage undo`
```

---

## Quick Start

### Install (zero third-party dependencies)

```bash
pip install agentcage-cli
```

> The PyPI distribution is `agentcage-cli`; the installed command is `agentcage`.

Or install the latest `main` directly from GitHub:

```bash
pip install git+https://github.com/DcP1ace/agentcage.git
```

### 1. Check your environment

```bash
agentcage doctor
```

### 2. Audit any repo for secrets an uncaged AI could read

```bash
agentcage audit .

# Use as a CI / pre-commit gate (exits non-zero on unignored secrets or leaks)
agentcage audit --strict --fail-under 90 .
```

Add `# agentcage: ignore` (or `// agentcage: ignore`) on a line to exempt known test fixtures.

### 3. Run any command inside a cloaked Docker cage

```bash
# Offline by default, .env values masked, output streamed & redacted live
agentcage run -- python3 refactor_script.py

# Preview changes without touching the host (--dry-run)
agentcage run --dry-run --show-diff --shell -- "echo hello > demo.txt"

# Allow outbound network + pass ONLY one allowlisted API key (all other .env secrets stay cloaked)
agentcage run --allow-net --pass-env ANTHROPIC_API_KEY -- claude -p "fix tests"

# Restrict writes to src/ and tests/ only (edits elsewhere are blocked)
agentcage run --allow-write "src/**" --allow-write "tests/**" -- python3 refactor.py
```

At the approval prompt (`[y]es / [N]o / [d]iff / [s]elect`), press `s` to cherry-pick changes file by file. Press `q` during selection to cancel the writeback.

Commands after `--` preserve their argument boundaries. Pass `--shell` for a single shell expression that uses redirects, pipes, or command chaining. `--pass-env VAR` reads the host environment first and falls back to a single-line value from `.env`. Export multiline values in the host environment. Values stay out of Docker's command line and are masked in live output and approval previews. `--yes` applies changes only after a successful command.

### 4. Project defaults (`.agentcage.toml`) & `pre-commit`

Create per-repository defaults with `agentcage init`.

```bash
agentcage init
```

Write-scope and exclusion rules apply automatically. Review the file and pass `--trust-config` to use its image, network, environment, and resource settings. The container cannot edit `.agentcage.toml` through writeback.

Strict audits use Git's effective ignore rules. Tracked credential files and paths whose ignore status cannot be verified count as unignored.

Or wire `agentcage audit --strict` into `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/DcP1ace/agentcage
    rev: v0.3.0
    hooks:
      - id: agentcage-audit
```

### 5. Inspect (`show`), rollback (`undo`), audit trail (`history`) & cleanup (`prune`)

Once you approve changes, `agentcage` checks for workspace conflicts, automatically writes `.agentcage/.gitignore` (`*`), and records a recoverable snapshot in `.agentcage/snapshots/` before writing files. Use `show` to inspect any snapshot's diff and `undo` to restore it even when writeback is interrupted. Undo checks for newer edits before restoring files.

On POSIX hosts, the approval summary includes regular file permission changes such as `0644 -> 0755`, and undo restores the prior mode. Text previews are omitted above 256 KiB per file version or 2,000 combined input lines. The omission is shown before approval and the file can still be selected for writeback. New snapshots retain the redacted approval preview even after later edits or undo. Older snapshots can display a patch when their recorded hashes still match.

```bash
agentcage history
agentcage show
agentcage undo
agentcage prune --keep 10
```

---

## Example Session

```text
$ agentcage run --show-diff --shell -- "cat .env && echo 'v2' > app.py && echo 'new' > helper.py"
[agentcage] staged 4 files | cloaked 1 .env | omitted 1 secret files | net: offline (--network none)
OPENAI_API_KEY=__CAGED_SECRET_1__
DATABASE_URL=__CAGED_SECRET_2__
[agentcage] run finished | image: python:3.12-slim | exit 0 (462 ms)

Workspace changes: +1 added, ~1 modified, -0 deleted
  + helper.py
  ~ app.py

Apply changes to real workspace? [y]es / [N]o / [d]iff: y
[agentcage] applied changes. Snapshot saved: 20261211-090512-001234 (run `agentcage undo` to restore)

$ agentcage undo
Rolled back snapshot 20261211-090512-001234
  Restored files: 1
    ~ app.py
  Removed added:  1
    - helper.py
```

---

## Comparison

| Capability | Raw Local CLI | Manual `docker run -v .:/work` | Cloud Sandbox | **agentcage** |
| :--- | :---: | :---: | :---: | :---: |
| Real host files protected until approved | No | No (`:rw` edits host directly) | Yes | **Yes (shadow copy)** |
| `.env` keys kept, real values masked | No | No | Manual | **Automatic** |
| `*.pem` / `*.key` / creds omitted | No | No | Manual | **Automatic** |
| Offline by default (`--network none`) | No | Manual flag | Varies | **Default on** |
| Symlink escape blocked on sync-back | No | No | N/A | **Automatic** |
| Instant `undo` without Git commits | No | No | No | **Built-in** |
| Cost & setup | Free | Complex flags | Paid/account | **Free, 0 deps, local** |

---

## Security Model & Honest Boundaries

What `agentcage` enforces by default:
- **No direct host mount**: Only a temporary shadow copy is mounted into Docker; your real directory is never written to until you type `y`.
- **Secret cloaking** replaces single-line and quoted multiline values in `.env` and `.env.*` with placeholders. Files with unsupported dotenv syntax and known private-key files are omitted from the shadow directory. Template filenames such as `.env.example` are copied as-is.
- **Output redaction**: Any cloaked secret values or standard API key patterns (`sk-...`, `AIza...`, `ghp_...`, `AKIA...`) echoed to stdout/stderr are replaced with `[REDACTED_BY_AGENTCAGE]`.
- **Container hardening**: `--rm`, `--read-only` rootfs, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`, `--network none`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--memory`, `--cpus`, `--pids-limit`, and hard timeout killing (`docker rm -f`).
- **Sync-back defense** blocks links and Windows reparse points on affected paths, changes to protected secret paths, and conflicts with newer host edits. Use `--show-diff` to see the full text patch. Binary changes display their size.

What `agentcage` is **not**:
- It relies on Docker container isolation (shared Linux kernel on Linux, WSL2/VM on Windows/macOS). For adversarial multi-tenant workloads requiring hardware VM isolation, pair it with a Firecracker/Kata runtime or dedicated VM.
- When `--allow-net` is enabled, outbound traffic is permitted—keep secrets cloaked so nothing sensitive exists inside the container to exfiltrate.

---

## Commands Reference

| Command | Description |
| :--- | :--- |
| `agentcage run [opts] -- <cmd>` | Run `<cmd>` inside an ephemeral cloaked Docker cage with live streaming redaction, `--pass-env`, `--allow-write`, and `[y/N/d/s]` diff approval |
| `agentcage init` | Create a `.agentcage.toml` project config file (`image`, `pass_env`, `allow_write`, `extra_exclude`) |
| `agentcage show [snapshot_id]` | Inspect files and unified diff of the latest (or specified) snapshot |
| `agentcage undo [snapshot_id]` | Roll back the latest (or specified) applied snapshot |
| `agentcage history` | Show applied runs, file change counts, and snapshot IDs |
| `agentcage prune [--keep N \| --all]` | Clean up undone and older snapshots (always preserves pending recovery snapshots) |
| `agentcage audit [dir]` | Scan for exposed `.env` files, keys, and hardcoded tokens (supports `--strict`, `--fail-under N`, and `pre-commit`) |
| `agentcage doctor` | Verify Docker engine connectivity and default sandbox image |

---

## Development & Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](https://github.com/DcP1ace/agentcage/blob/main/LICENSE).

### V2.1 local review dashboard

Run `python -m agentcage dashboard` in the workspace for snapshots, or use
`python -m agentcage run --review-ui -- python3 refactor.py` for file-by-file
review after a successful sandbox run. Select files before approving. Unselected
changes are discarded. Review the snapshot before undoing a write, which also
removes newly added files. The loopback-only session expires after 30 idle
minutes. Keep its link private. End the session with the UI or Ctrl+C.
