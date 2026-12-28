# Changelog

All notable changes to `wfguard` are documented in this file.

## [1.0.0] - 2026-12-28

### Added
- Initial release of `wfguard`, an offline, zero-dependency GitHub Actions workflow security auditor.
- Strict, bounded, stdlib-only indentation-aware YAML workflow parser (`wfguard/parser.py`) preserving 1-based line numbers and rejecting oversized files, NUL bytes, tab indentation, and excessive YAML alias references.
- 15 deterministic finding rules (`WG-001` through `WG-015`) covering `pull_request_target` pwn requests, expression script injection, SHA pinning, permissions, persisted credentials, secret exposure, `GITHUB_ENV`/`GITHUB_PATH` writes, self-hosted runners, pipe-to-shell commands, workflow-level secret env bindings, missing timeouts, and invisible Unicode / prompt-injection signals.
- JSON and plain-text reporters (`wfguard/report.py`) with literal credential redaction in evidence snippets.
- CLI (`wfguard/cli.py`) with `audit`, `selfcheck`, `--fail-on`, `--json`, `--base-dir` confinement, and exit codes `0` / `1` / `2`.
- Unit, parser, CLI, and adversarial security test suite under `tests/`.
- Hardened, SHA-pinned CI workflow dogfooding `wfguard` itself.
