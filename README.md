# wfguard

**Offline, zero-dependency security auditor for GitHub Actions workflows — built for AI-agent pipelines and lightweight CI gates.**

`wfguard` reads `.github/workflows/*.yml` strictly as untrusted data, checks 15 deterministic supply-chain and security rules (`WG-001`–`WG-015`), emits line-numbered, evidence-cited verdicts (`PASS` / `WARN` / `FAIL`), and exits with CI-friendly status codes (`0` / `1` / `2`).

## Problem and motivation

AI coding agents increasingly generate and edit CI/CD workflow files. Common mistakes in GitHub Actions workflows carry severe blast radius:

- **`pull_request_target` "pwn requests":** Workflows triggered by `pull_request_target` execute with base-repository secret access and write-capable tokens; checking out untrusted PR head code allows fork attackers to steal secrets or compromise releases. In December 2026, GitHub began enforcing default `pull_request_target` blocking on affected public repositories ([GitHub Changelog, Dec 2, 2026](https://blog.github.com/changelog/2026-12-02-github-actions-will-block-pull-request-target-by-default-in-affected-public-repo/)).
- **Mutable action tags:** Force-pushed version tags (as seen in the `tj-actions/changed-files` supply-chain compromise) execute attacker code without changing the workflow file. GitHub added native SHA-pinning enforcement policies in August 2025 ([GitHub Changelog, Aug 15, 2025](https://blog.github.com/changelog/2025-08-15-github-actions-policy-now-supports-blocking-and-sha-pinning-actions/)).
- **Expression script injection:** Directly interpolating `${{ github.event.pull_request.title }}` or similar untrusted fields inside `run:` blocks allows arbitrary shell command execution.

## What makes `wfguard` different

Tools like `zizmor` (Rust) and `actionlint` (Go) provide deep CI auditing when you can install compiled binaries or containers. `wfguard` complements them as a **pure-Python, zero-dependency AI-agent skill** designed specifically for:

- **Offline, sandboxed agent environments:** Zero runtime packages, zero network calls, zero subprocesses, and no PyYAML deserialization surface.
- **Evidence-first, structured agent output:** Every finding includes rule code, severity, exact 1-based line number, redacted evidence, and a concrete remediation hint in deterministic JSON.
- **Prompt-injection & Trojan-Source awareness:** Flags invisible/bidirectional Unicode characters and prompt-injection-like directives inside workflow text (`WG-015`) strictly as untrusted data.

## Rule taxonomy (`WG-001`–`WG-015`)

| Code | Severity | Category | Summary |
|------|----------|----------|---------|
| `WG-001` | CRITICAL | `pwn_request` | `pull_request_target` / `workflow_run` checking out untrusted PR head |
| `WG-002` | CRITICAL | `script_injection` | Untrusted `${{ ... }}` expression interpolated directly inside `run:` |
| `WG-003` | HIGH | `unpinned_action` | Third-party `uses:` action not pinned to a full 40-char commit SHA |
| `WG-004` | HIGH | `write_all_permissions` | Overly broad `permissions: write-all` |
| `WG-005` | MEDIUM | `missing_permissions` | Missing explicit `permissions:` block |
| `WG-006` | HIGH | `elevated_write_permission` | High-risk write scope at workflow level or with privileged trigger |
| `WG-007` | MEDIUM | `persist_credentials` | `actions/checkout` without `persist-credentials: false` |
| `WG-008` | HIGH | `secret_in_run_cli` | `${{ secrets.* }}` interpolated directly in `run:` |
| `WG-009` | HIGH | `secrets_inherit` | Reusable workflow uses `secrets: inherit` |
| `WG-010` | MEDIUM | `untrusted_env_path_write` | Dynamic write to `$GITHUB_ENV` or `$GITHUB_PATH` |
| `WG-011` | HIGH | `self_hosted_runner` | Job targets `self-hosted` runner |
| `WG-012` | HIGH | `pipe_to_shell` | Remote `curl`/`wget` download piped directly into a shell |
| `WG-013` | MEDIUM | `broad_env_secrets` | Secret exposed at workflow-wide `env:` scope |
| `WG-014` | LOW | `missing_timeout` | Job missing explicit `timeout-minutes:` |
| `WG-015` | HIGH | `untrusted_instruction_signal` | Invisible/bidi Unicode or prompt-injection-like directive in workflow |

## Architecture

```text
wfguard/
├── parser.py   # Strict, bounded, line-numbered indentation-aware YAML subset parser
├── checks.py   # 15 deterministic security checks + safe path reader + secret redaction
├── report.py   # Deterministic JSON and plain-text formatters
├── cli.py      # `audit` / `selfcheck` CLI with exit codes 0 / 1 / 2
├── __init__.py # Public library API
└── __main__.py # `python -m wfguard` runner
```

## Installation

Requires Python 3.10+. No runtime dependencies.

```bash
git clone https://github.com/sg9215/wfguard.git
cd wfguard
python -m pip install -e ".[dev]"
```

## Usage

Audit a workflow file or directory:

```bash
wfguard audit .github/workflows/
wfguard audit .github/workflows/ci.yml --fail-on low
wfguard audit examples/vulnerable-workflow.yml --json
wfguard audit .github/workflows/ --base-dir .
```

Run the built-in offline selfcheck and demo:

```bash
wfguard selfcheck
python demo/run_demo.py
```

### Exit codes

- `0`: `PASS` or `WARN` (no findings at or above `--fail-on`, default `high`).
- `1`: `FAIL` (one or more findings at or above `--fail-on`).
- `2`: Usage error, symlink/path escape outside `--base-dir`, unreadable/binary file, or strict parser bound violation.

### Library API

```python
from wfguard import audit_workflow_text

doc, findings = audit_workflow_text(yaml_text, source=".github/workflows/ci.yml")
for f in findings:
    print(f"{f.severity.upper()} {f.code} line {f.line}: {f.message}")
```

## Security model

- **Offline & read-only:** Zero network calls, zero subprocesses, zero code execution.
- **No unsafe deserialization:** Avoids PyYAML entirely; enforces size (`<= 1 MiB`), line (`<= 10,000`), line-length (`<= 8,192`), job (`<= 200`), step (`<= 500`), and alias-count (`<= 20`) bounds.
- **Credential masking:** Redacts common literal token prefixes (`ghp_*`, `github_pat_*`, `sk-*`, `AKIA*`) from rendered evidence.
- **Untrusted content isolation:** Treats all workflow comments, step names, and script strings strictly as data and surfaces suspicious hidden Unicode or injection phrases via `WG-015`.

See [SECURITY.md](SECURITY.md) for the complete threat model and residual limitations.

## Testing

```bash
pytest -q
python -m wfguard selfcheck
python demo/run_demo.py
python -m wfguard audit .github/workflows/ci.yml --fail-on low
```

## Known limitations

- Uses a bounded indentation-aware YAML subset parser rather than a full YAML 1.2 spec parser; multi-line flow mappings or unusual anchors may trigger warnings or require manual review.
- Single-file static analysis: does not follow cross-repository reusable workflows or evaluate runtime GitHub repository/organization policy settings.
- Pattern-based secret redaction does not cover arbitrary custom credential formats.
- A `PASS` verdict means no checked rule fired; it is not a guarantee of complete security. Pair with `zizmor`, `actionlint`, and GitHub native policies.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).
