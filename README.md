# agentcage

[![CI](https://github.com/DcP1ace/agentcage/actions/workflows/ci.yml/badge.svg)](https://github.com/DcP1ace/agentcage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**Put any AI coding CLI or untrusted command in a 1-command Docker cage — automatic `.env` cloaking, human Diff approval, and instant `agentcage undo` rollback.**

Zero external Python dependencies. Works consistently on **Windows, macOS, and Linux**.

[中文文档 (README.zh-CN.md)](README.zh-CN.md)

<p align="center">
  <img src="assets/demo.gif" alt="agentcage demo: .env cloaking, diff approval, and instant undo" width="820" />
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
git clone https://github.com/DcP1ace/agentcage.git
cd agentcage
pip install -e .
```

### 1. Check your environment

```bash
agentcage doctor
```

### 2. Audit any repo for secrets an uncaged AI could read

```bash
agentcage audit .
```

### 3. Run any command inside a cloaked Docker cage

```bash
# Offline by default, .env values masked, real files untouched until you approve
agentcage run -- python3 refactor_script.py

# Preview changes without touching the host (--dry-run)
agentcage run --dry-run --show-diff -- "sh -c 'echo hello > demo.txt'"

# Allow outbound network explicitly when installing packages or calling APIs
agentcage run --allow-net --image python:3.12-slim -- python3 fetch_data.py
```

### 4. Instant rollback (`undo`) & audit trail (`history`)

Every time you approve changes, `agentcage` writes a lightweight pre-change snapshot to `.agentcage/snapshots/`. Roll back in milliseconds—even without Git:

```bash
agentcage history
agentcage undo
```

---

## Example Session

```text
$ agentcage run --show-diff -- "cat .env && echo 'v2' > app.py && echo 'new' > helper.py"
[agentcage] staged 4 files | cloaked 1 .env | omitted 1 key files | net: offline (--network none)
OPENAI_API_KEY=__CAGED_SECRET_1__
DATABASE_URL=__CAGED_SECRET_2__
[agentcage] container destroyed | image: python:3.12-slim | exit 0 (462 ms)

Workspace changes: +1 added, ~1 modified, -0 deleted
  + helper.py
  ~ app.py

Apply changes to real workspace? [y]es / [N]o / [d]iff: y
[agentcage] applied changes. Snapshot saved: 20261211-090512-1234 (run `agentcage undo` to roll back anytime)

$ agentcage undo
Rolled back snapshot 20261211-090512-1234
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
- **Secret cloaking**: `.env` and `.env.*` (excluding `.env.example` / `.env.sample`) have their values replaced by `__CAGED_SECRET_N__`. Private keys (`*.pem`, `*.key`, `id_rsa*`, `*credentials*.json`) are excluded from the shadow directory completely.
- **Output redaction**: Any cloaked secret values or standard API key patterns (`sk-...`, `AIza...`, `ghp_...`, `AKIA...`) echoed to stdout/stderr are replaced with `[REDACTED_BY_AGENTCAGE]`.
- **Container hardening**: `--rm`, `--read-only` rootfs, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`, `--network none`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--memory`, `--cpus`, `--pids-limit`, and hard timeout killing (`docker rm -f`).
- **Sync-back defense**: Symlinks created inside the cage and writes to protected secret paths are explicitly blocked and never copied back to the host.

What `agentcage` is **not**:
- It relies on Docker container isolation (shared Linux kernel on Linux, WSL2/VM on Windows/macOS). For adversarial multi-tenant workloads requiring hardware VM isolation, pair it with a Firecracker/Kata runtime or dedicated VM.
- When `--allow-net` is enabled, outbound traffic is permitted—keep secrets cloaked so nothing sensitive exists inside the container to exfiltrate.

---

## Commands Reference

| Command | Description |
| :--- | :--- |
| `agentcage run [opts] -- <cmd>` | Run `<cmd>` inside an ephemeral cloaked Docker cage with diff approval |
| `agentcage undo [snapshot_id]` | Roll back the latest (or specified) applied snapshot |
| `agentcage history` | Show applied runs, file change counts, and snapshot IDs |
| `agentcage audit [dir]` | Scan a workspace for exposed `.env` files, keys, missing `.gitignore` rules, and hardcoded tokens |
| `agentcage doctor` | Verify Docker engine connectivity and default sandbox image |

---

## Development & Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
