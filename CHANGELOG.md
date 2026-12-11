# Changelog

All notable changes to `agentcage` (`agentcage-cli` on PyPI) are documented here.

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
