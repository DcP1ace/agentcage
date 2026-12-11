# Contributing to agentcage

Contributions, edge-case reports, and security hardening PRs are welcome.

## Design Constraints

- **Zero third-party runtime dependencies**: Keep `agentcage` pure Python standard library (`>=3.10`) so `pip install agentcage-cli` stays fast and auditable.
- **Cross-platform parity**: Changes should work cleanly on Linux, macOS, and Windows (avoid POSIX-only assumptions without fallbacks).
- **Fail closed on ambiguity**: If a secret file cannot be parsed safely or a writeback path looks unsafe (symlinks, reparse points, conflicts), omit or block rather than guessing.

## Local Development

```bash
git clone https://github.com/DcP1ace/agentcage.git
cd agentcage
pip install -e .
```

Run tests and self-audit before opening a PR:

```bash
python -m unittest discover -s tests -v
agentcage audit .
```

## Pull Request Checklist

1. Create a focused branch from `main`.
2. Add or update unit tests in `tests/test_agentcage.py` covering your fix or feature.
3. Never commit real credentials or literal key patterns that trip `agentcage audit .` (construct synthetic test keys dynamically in tests).
4. Ensure all GitHub Actions checks (Ubuntu + Windows across Python 3.10–3.13 and wheel packaging) pass.
