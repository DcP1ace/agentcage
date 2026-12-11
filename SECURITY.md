# Security Policy

## Reporting a Vulnerability

If you discover a secret-cloaking bypass, symlink/path-traversal bug, container hardening gap, or rollback corruption issue in `agentcage`, please **do not** open a public issue.

Report it privately via [GitHub Security Advisories](https://github.com/DcP1ace/agentcage/security/advisories/new) with:
- A minimal reproduction (command + sample directory structure, without real secrets)
- Your OS, Python version, and Docker engine version
- Expected vs. observed security boundary behavior

We aim to acknowledge reports within 48 hours and publish a fix before public disclosure.

## Supported Versions

Only the latest published minor release on PyPI (`agentcage-cli`) receives security fixes.

## Scope & Honest Boundaries

- `agentcage` hardens Docker execution (`--rm`, `--network none` by default, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, memory/PID/timeout limits), stages a secret-cloaked shadow copy, checks writeback paths/conflicts, and records recoverable snapshots.
- It relies on Docker container isolation (shared Linux kernel on Linux; VM/WSL2 on macOS/Windows). Hardware VM isolation against kernel exploits is outside the scope of a local Docker wrapper.
- When `--allow-net` is explicitly passed, outbound network access from the container is permitted by design.
