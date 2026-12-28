# Security Policy

## Threat model

`wfguard` processes untrusted GitHub Actions workflow YAML files (`.yml` / `.yaml`) that may be authored by AI coding agents, external pull-request contributors, or third-party repositories.

## Security controls

- **Zero runtime dependencies & offline execution:** `wfguard` uses only the Python standard library and never makes network requests, launches subprocesses, or executes code from audited files.
- **No YAML deserialization:** Instead of `yaml.load()`, `wfguard/parser.py` implements a strict, bounded indentation-aware subset parser. YAML alias expansion is disabled, and inputs with > 20 alias references are rejected to mitigate alias-bomb DoS.
- **Resource bounds:** Rejects files larger than 1 MiB, > 10,000 lines, lines > 8,192 characters, > 200 jobs, > 500 steps per job, tab indentation, and NUL bytes.
- **Path confinement:** When `--base-dir` is supplied, `safe_read_workflow()` resolves symlinks and rejects any path escaping the confinement root.
- **Prompt injection & Trojan-Source awareness:** Workflow comments, names, and scripts are treated strictly as untrusted data. `WG-015` surfaces invisible/bidi Unicode characters and prompt-injection-like phrases for human review.
- **Evidence sanitization:** Literal token patterns (`ghp_*`, `github_pat_*`, `sk-*`, `AKIA*`) are redacted before rendering evidence snippets.

## Known residual limitations

- `wfguard` is a static, single-file subset parser. Complex YAML syntax (flow mappings spanning multiple lines, deeply nested custom keys, or dynamic reusable-workflow chains across repositories) is not evaluated with full YAML 1.2 compliance.
- A `PASS` verdict does not guarantee a workflow is free of vulnerabilities or supply-chain compromises. Combine `wfguard` with `zizmor`, `actionlint`, branch protection, and GitHub's native SHA-pinning enforcement.
- Secret redaction uses regex patterns for common prefixes and may not catch arbitrary custom secret formats.

## Reporting a vulnerability

Please open a private GitHub Security Advisory on the repository rather than posting exploit payloads publicly.
