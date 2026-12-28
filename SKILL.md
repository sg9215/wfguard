---
name: wfguard
description: Audit GitHub Actions workflow YAML files (.github/workflows/*.yml) offline for supply-chain and security risks before committing, opening a PR, or enabling CI. Detects pwn requests (pull_request_target + PR head checkout), expression script injection, unpinned actions, broad permissions, persisted credentials, secret exposure, self-hosted runners, pipe-to-shell commands, and invisible Unicode/prompt-injection payloads. Zero runtime dependencies, deterministic evidence-cited verdicts (PASS/WARN/FAIL), stable JSON output, and CI exit codes (0/1/2).
version: 1.0.0
license: MIT
---

# wfguard

AI coding agents routinely generate or edit `.github/workflows/*.yml`. A subtle mistake—such as checking out a fork's head inside `pull_request_target`, interpolating `${{ github.event.pull_request.title }}` inside `run:`, or referencing a mutable `@v4` tag—can expose repository secrets or allow arbitrary code execution.

`wfguard` is an offline, zero-dependency Python auditor that inspects workflow YAML as untrusted data and emits evidence-cited findings (`WG-001`..`WG-015`), deterministic verdicts (`PASS` / `WARN` / `FAIL`), and CI-gating exit codes (`0` / `1` / `2`).

## When to use this skill

- Before committing, opening a pull request for, or enabling any `.github/workflows/*.yml` or `.yaml` file generated or edited by an AI agent.
- In CI pipelines as a fast, zero-dependency pre-merge gate.
- When reviewing third-party repository workflows before adopting or forking them.

## Core workflow

1. Run `wfguard` on the workflow file or directory:

```bash
wfguard audit .github/workflows/
# exit 0 = PASS or WARN (no findings >= --fail-on)
# exit 1 = FAIL (findings >= --fail-on; default threshold is high)
# exit 2 = usage, path-safety, or strict parse error
```

2. Emit machine-readable JSON for agent supervisors or automated reviews:

```bash
wfguard audit .github/workflows/ci.yml --json --fail-on medium
```

3. Confine filesystem access to a repository root (rejects symlink/path escapes):

```bash
wfguard audit .github/workflows/ --base-dir .
```

4. Verify engine invariants offline:

```bash
wfguard selfcheck
```

## Rule families (`WG-001`..`WG-015`)

- `WG-001` (CRITICAL): `pull_request_target` / `workflow_run` checking out untrusted PR head ref.
- `WG-002` (CRITICAL): Untrusted `${{ ... }}` expression interpolated inside `run:`.
- `WG-003` (HIGH): Third-party `uses:` action not pinned to a full 40-char commit SHA.
- `WG-004` (HIGH): `permissions: write-all`.
- `WG-005` (MEDIUM): Missing explicit `permissions:` block.
- `WG-006` (HIGH): High-risk write scope at workflow level or combined with privileged trigger.
- `WG-007` (MEDIUM): `actions/checkout` without `persist-credentials: false`.
- `WG-008` (HIGH): `${{ secrets.* }}` interpolated directly in `run:`.
- `WG-009` (HIGH): `secrets: inherit` passed to a reusable workflow.
- `WG-010` (MEDIUM): Dynamic write to `$GITHUB_ENV` or `$GITHUB_PATH`.
- `WG-011` (HIGH): `runs-on:` targets `self-hosted` runner.
- `WG-012` (HIGH): Remote download (`curl`/`wget`) piped directly into a shell.
- `WG-013` (MEDIUM): Secret bound at workflow-wide `env:` scope.
- `WG-014` (LOW): Job missing `timeout-minutes:`.
- `WG-015` (HIGH): Invisible/bidirectional Unicode control character or prompt-injection-like directive in workflow text (flagged as untrusted data).

## Library API

```python
from wfguard import audit_workflow_text

doc, findings = audit_workflow_text(yaml_text, source=".github/workflows/ci.yml")
for f in findings:
    print(f.code, f.severity, f.line, f.message)
```

## Security model and limitations

- **Read-only & offline:** Never executes workflow steps, never spawns subprocesses, never makes network requests, and never imports PyYAML or unsafe deserializers.
- **Untrusted input bounds:** Refuses inputs > 1 MiB, > 10,000 lines, tab indentation, NUL bytes, and excessive YAML alias references (> 20).
- **Treat findings as evidence, not proof of safety:** `wfguard` uses a bounded indentation-aware YAML subset parser. It does not perform full GitHub Actions schema validation, cross-file reusable-workflow taint tracking, or ShellCheck AST analysis. Pair it with tools like `zizmor` and `actionlint` for defense in depth.
- **Credential redaction:** Known token patterns (`ghp_*`, `github_pat_*`, `sk-*`, `AKIA*`) are redacted in evidence snippets.
