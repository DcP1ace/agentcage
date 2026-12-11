# Getting Started with agentcage (5-Minute Hands-On Guide)

[中文新手教程 (getting-started.zh-CN.md)](getting-started.zh-CN.md) · [Back to README](../README.md)

This walkthrough takes you from zero to running your first secret-cloaked Docker cage, cherry-picking diffs, rolling back with `undo`, and wiring `agentcage` into your repo defaults and `pre-commit`—using a disposable practice folder so nothing real is touched.

---

## Prerequisites (30 seconds)

1. **Python 3.10+**:
   ```bash
   python --version
   ```
2. **Docker running in Linux container mode** (Docker Desktop on Windows/macOS, or Docker Engine on Linux):
   ```bash
   docker info --format '{{.OSType}}'
   # Expected output: linux
   ```
3. **Install `agentcage-cli`** (zero third-party Python dependencies):
   ```bash
   pip install agentcage-cli
   ```
   > Note: The PyPI package is named `agentcage-cli`; the installed CLI command is `agentcage`.
4. **Verify your environment**:
   ```bash
   agentcage doctor
   ```
   If you haven't pulled a Python image yet, pull the default lightweight image once:
   ```bash
   docker pull python:3.12-slim
   ```

---

## Lab 1 — See What an Uncaged AI Could Read (`audit`)

Create a disposable practice folder containing a fake `.env`, a private key file, a source file, and a `README.md`.

**macOS / Linux (bash / zsh):**
```bash
mkdir -p cage-demo/src && cd cage-demo
printf 'OPENAI_API_KEY=demo_openai_secret_12345\nDATABASE_URL=postgres://demo:localpass@localhost:5432/app\n' > .env
printf 'dummy-private-key-material\n' > private.pem
printf 'print("v1")\n' > src/app.py
printf '# Demo Project\n' > README.md
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force -Path cage-demo\src | Out-Null
Set-Location cage-demo
"OPENAI_API_KEY=demo_openai_secret_12345`nDATABASE_URL=postgres://demo:localpass@localhost:5432/app" | Set-Content -Encoding UTF8 .env
"dummy-private-key-material" | Set-Content -Encoding UTF8 private.pem
'print("v1")' | Set-Content -Encoding UTF8 src\app.py
"# Demo Project" | Set-Content -Encoding UTF8 README.md
```

Now run `audit`:
```bash
agentcage audit .
```

You will see `agentcage` flag `.env` (auto-cloaked by `run`), `private.pem` (auto-excluded from the cage), and warn that neither is covered by `.gitignore`.

Add a `.gitignore` so secrets aren't tracked by Git, then run the strict CI check:
```bash
printf '.env\n*.pem\n' > .gitignore
agentcage audit --strict .
```
On Windows PowerShell:
```powershell
".env`n*.pem" | Set-Content -Encoding UTF8 .gitignore
agentcage audit --strict .
```
Exit code is now `0`.

---

## Lab 2 — Prove `.env` Cloaking & Offline Isolation (`--dry-run`)

Run a command inside the cage with `--dry-run` (guarantees your real folder stays untouched):

```bash
agentcage run --dry-run --show-diff --shell -- "cat .env && ls -la && echo 'print(\"v2\")' > src/app.py"
```

What you should observe:
1. `cat .env` prints `OPENAI_API_KEY=__CAGED_SECRET_1__` and `DATABASE_URL=__CAGED_SECRET_2__` — variable names remain intact so scripts don't crash on missing keys, while real values never enter the container.
2. `private.pem` does not appear in `ls -la` — key files are omitted from the shadow directory completely.
3. The unified diff for `src/app.py` is displayed, and `--dry-run` discards all shadow changes cleanly.

---

## Lab 3 — Pass One Allowlisted Key (`--pass-env`), Lock Write Scope (`--allow-write`) & Pick Files (`[s]elect`)

Suppose you want an AI CLI or script to use **only** `OPENAI_API_KEY` while keeping `DATABASE_URL` and `private.pem` hidden, AND you only want it to edit files under `src/`:

```bash
agentcage run --pass-env OPENAI_API_KEY --allow-write "src/**" --shell -- "echo leaked=\$OPENAI_API_KEY && echo 'print(\"v2\")' > src/app.py && echo 'print(\"helper\")' > src/helper.py && echo 'unwanted' > README.md"
```

> On Windows PowerShell, wrap the shell expression in single quotes so PowerShell doesn't expand `$OPENAI_API_KEY` on the host:
> ```powershell
> agentcage run --pass-env OPENAI_API_KEY --allow-write "src/**" --shell -- 'echo leaked=$OPENAI_API_KEY && echo v2 > src/app.py && echo helper > src/helper.py && echo unwanted > README.md'
> ```

Watch three safeguards fire together:
1. **Live output redaction**: Even though `OPENAI_API_KEY` was injected into the container via Docker `-e` (never in process argv), echoing it to stdout is scrubbed live to `leaked=[REDACTED_BY_AGENTCAGE]`.
2. **Write-scope guard**: `README.md` is blocked under `[scope]` because it falls outside `--allow-write "src/**"`.
3. **Per-file selection**: At `Apply changes to real workspace? [y]es / [N]o / [d]iff / [s]elect:`, type **`s`**:
   - For `src/helper.py` → type `n` (skip it)
   - For `src/app.py` → type `y` (apply only this file)

Only `src/app.py` is updated on disk; `src/helper.py` and `README.md` remain untouched, and `.agentcage/.gitignore` (`*`) is written automatically so snapshots never pollute `git status`.

---

## Lab 4 — Inspect (`show`), Roll Back (`undo`) & Clean Up (`prune`)

List recorded runs:
```bash
agentcage history
```

Inspect the exact diff of the latest snapshot before deciding to revert:
```bash
agentcage show
```

Roll back in milliseconds (no Git commit required):
```bash
agentcage undo
```
Check `src/app.py` — it is back to `print("v1")`, and `.env` still holds your untouched real values.

Reclaim disk space from old/undone snapshots whenever you like (pending recovery snapshots are always preserved):
```bash
agentcage prune --keep 10
```

---

## Lab 5 — Save Repo Defaults (`.agentcage.toml`) & `pre-commit`

Instead of repeating flags every run, generate a project config:
```bash
agentcage init
```

Edit `.agentcage.toml` to match your stack:
```toml
image = "python:3.12-slim"
allow_net = false
memory = "512m"
cpus = "1.5"
pids_limit = 128
timeout = 120

pass_env = ["OPENAI_API_KEY"]
allow_write = ["src/**", "tests/**"]
extra_exclude = ["config/secrets.yaml", "*.p8"]
```

- Review the file and pass `--trust-config` to use its execution settings. Explicit flags take precedence, including `--offline` for network access. An explicit `--pass-env` adds names for that run.
- `extra_exclude` applies automatically to both `agentcage run` and `agentcage audit`.

### Wire `agentcage` into `pre-commit` or GitHub Actions

In `.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/DcP1ace/agentcage
    rev: v0.3.0
    hooks:
      - id: agentcage-audit
```

Or in a GitHub Actions workflow step:
```yaml
- name: Secret hygiene check
  run: |
    pip install agentcage-cli
    agentcage audit --strict --fail-under 90 .
```

To exempt a synthetic test fixture line from inline leak scanning, append `# agentcage: ignore` (or `// agentcage: ignore`) on that line.

---

## Common Questions

1. **Why do I install `agentcage-cli` but run `agentcage`?**  
   The bare name `agentcage` was already taken on PyPI, so the distribution is published as `agentcage-cli` while exposing the short `agentcage` CLI command.
2. **Docker Desktop on Windows says `windows` container mode.**  
   Right-click the Docker tray icon → **Switch to Linux containers...**, then re-run `agentcage doctor`.
3. **When do I need `--shell`?**  
   Arguments after `--` are passed verbatim (`agentcage run -- python3 "my script.py"`). Use `--shell` only when you need shell features like `&&`, pipes `|`, or redirects `>`, and pass one quoted expression after `--`.
4. **Why did `agentcage undo` refuse to overwrite a file?**  
   If you manually edited a file after applying a snapshot, `undo` detects the hash mismatch and stops so it won't silently wipe your newer work.
