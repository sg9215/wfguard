# Contributing

Contributions that improve detection accuracy, reduce false positives, or tighten parser safety are welcome.

## Development setup

```bash
python -m pip install -e ".[dev]"
pytest -q
python -m wfguard selfcheck
python demo/run_demo.py
```

## Guidelines

- Keep runtime dependencies at zero (Python 3.10+ standard library only).
- Never use `eval`, `exec`, `shell=True`, network calls, or unsafe YAML deserialization.
- Every new rule (`WG-xxx`) must include:
  - Unit tests covering both positive detection and clean non-triggering cases.
  - Adversarial tests covering malformed or obfuscated inputs.
  - Clear remediation guidance and sanitized evidence output.
- Run `python -m wfguard audit .github/workflows/ci.yml --fail-on low` before opening a pull request.
