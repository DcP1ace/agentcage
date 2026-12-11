# Changelog

All notable changes to `agentcage` (`agentcage-cli` on PyPI) are documented here.

## [0.3.0] - 2026-12-11

### Added
- Interactive per-file approval `[s]elect` at the diff prompt (`[y]es / [N]o / [d]iff / [s]elect`), letting you cherry-pick individual file changes (`[y]es / [N]o / [d]iff / [a]ll / [q]uit`) while keeping snapshots and `undo` scoped to only the selected files.
- `--allow-write GLOB` write-scope boundaries (repeatable, supporting directory prefixes and `**` globs) that block out-of-scope edits before writeback.
- Project-level `.agentcage.toml` configuration + `agentcage init` (zero third-party deps via stdlib `tomllib` on Python 3.11+ and a strict stdlib fallback parser on Python 3.10), supporting `image`, `allow_net`, `memory`, `cpus`, `pids_limit`, `timeout`, `pass_env`, `allow_write`, and `extra_exclude` (also enforced in `agentcage audit`), plus `--offline` CLI override.
- `agentcage show [snapshot_id]` to inspect recorded files, drift state, and unified diffs of any snapshot before rolling back.
- `.pre-commit-hooks.yaml` exposing the `agentcage-audit` (`agentcage audit --strict`) hook for `.pre-commit-config.yaml`.

## [0.2.0] - 2026-12-11

### Added
- `--pass-env VAR` minimal-privilege env allowlist on `agentcage run`: resolves allowlisted variable names from the host environment (falling back to `.env`), injects via Docker `-e VAR` without placing values in process argv, and still redacts passed values if printed to stdout/stderr.
- Real-time streaming stdout/stderr with live line-by-line secret redaction (including multiline secret segments) and clean container cleanup on `Ctrl+C` or timeout.
- CI / pre-commit gate flags on `agentcage audit`: `--strict` (fails on unignored secrets or hardcoded leaks), `--fail-under SCORE`, and `# agentcage: ignore` / `// agentcage: ignore` inline exemptions.
- Automatic `.agentcage/.gitignore` (`*`) creation to prevent accidentally committing local snapshots, plus `agentcage prune [--keep N | --all]` to safely reclaim disk space while always preserving `pending` recovery snapshots.

## [0.1.1] - 2026-12-11

### Added
- Published to PyPI as `agentcage-cli` (`pip install agentcage-cli`, CLI command `agentcage`) with automated GitHub Actions Trusted Publishing (OIDC) and CI wheel verification.
- Explicit `--shell` flag for passing shell expressions (`&&`, pipes, redirects) while preserving exact argument boundaries after `--` by default.
- Quoted multiline `.env` value masking and automatic omission of unparseable dotenv files.
- Writeback conflict detection, symlink and Windows reparse-point blocking, recoverable snapshots, and undo conflict checks against newer user edits.
- Full unified text patches with `--show-diff` and size summaries for binary file changes.
- GitHub repository templates, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `assets/social-preview.png`.

### Fixed
- Run POSIX containers as host `UID:GID` so `--cap-drop ALL` works cleanly on `ubuntu-latest` CI and Linux hosts.
- Detect Windows-container Docker daemon mode in `inspect_docker()`.
- Handle UTF-8 BOM on the first key of `.env` files on Windows.

## [0.1.0] - 2026-12-11

### Added
- Initial release of `agentcage`: `run`, `undo`, `history`, `audit`, and `doctor` subcommands.
- Shadow-directory staging with `.env` key-preserving value cloaking, private-key omission, output secret redaction, hardened offline Docker execution, human diff approval, and snapshot rollback.
- 11-second terminal hero demo (`assets/demo.gif`) and bilingual docs (`README.md`, `README.zh-CN.md`).
