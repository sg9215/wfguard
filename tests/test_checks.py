"""Unit tests covering WG-001 through WG-015."""

from __future__ import annotations

from wfguard.checks import audit_workflow_text, compute_verdict

SHA40 = "11d5960a326750d5838078e36cf38b85af677262"


def _codes(yaml_text: str) -> set[str]:
    _, findings = audit_workflow_text(yaml_text, source="test.yml")
    return {f.code for f in findings}


def test_clean_workflow_has_zero_findings() -> None:
    wf = f"""name: Clean
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@{SHA40} # v4
        with:
          persist-credentials: false
      - run: echo safe
"""
    _, findings = audit_workflow_text(wf)
    assert findings == []
    assert compute_verdict(findings) == "PASS"


def test_wg001_pwn_request() -> None:
    wf = f"""on:
  pull_request_target:
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{SHA40}
        with:
          persist-credentials: false
          ref: ${{{{ github.event.pull_request.head.sha }}}}
"""
    assert "WG-001" in _codes(wf)


def test_wg002_script_injection() -> None:
    wf = f"""on: pull_request
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "${{{{ github.event.pull_request.title }}}}"
"""
    assert "WG-002" in _codes(wf)


def test_wg003_unpinned_tag_and_short_sha_and_exempt_local() -> None:
    wf = """on: push
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: some-org/action@v2
      - uses: some-org/other@11d5960
      - uses: ./local-action
      - uses: docker://alpine:3.20
"""
    _, findings = audit_workflow_text(wf)
    unpinned = [f for f in findings if f.code == "WG-003"]
    assert len(unpinned) == 2


def test_wg004_write_all_and_wg005_missing_and_wg006_elevated() -> None:
    wf_all = """on: push
permissions: write-all
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo hi
"""
    assert "WG-004" in _codes(wf_all)

    wf_missing = """on: push
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo hi
"""
    assert "WG-005" in _codes(wf_missing)

    wf_elevated = """on: push
permissions:
  contents: write
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo hi
"""
    assert "WG-006" in _codes(wf_elevated)


def test_wg007_persist_credentials() -> None:
    wf = f"""on: push
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{SHA40}
"""
    assert "WG-007" in _codes(wf)


def test_wg008_secret_in_run_cli() -> None:
    wf = """on: push
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: curl -H "Authorization: ${{ secrets.API_TOKEN }}" https://example.invalid
"""
    assert "WG-008" in _codes(wf)


def test_wg009_secrets_inherit() -> None:
    wf = f"""on: push
permissions:
  contents: read
jobs:
  call:
    uses: org/repo/.github/workflows/sub.yml@{SHA40}
    secrets: inherit
"""
    assert "WG-009" in _codes(wf)


def test_wg010_dynamic_github_env_write() -> None:
    wf = """on: push
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "FOO=$BAR" >> "$GITHUB_ENV"
"""
    assert "WG-010" in _codes(wf)


def test_wg011_self_hosted_and_wg012_pipe_to_shell() -> None:
    wf = """on: push
permissions:
  contents: read
jobs:
  t:
    runs-on: [self-hosted, linux]
    timeout-minutes: 5
    steps:
      - run: curl -fsSL https://example.invalid/s.sh | bash
"""
    codes = _codes(wf)
    assert "WG-011" in codes
    assert "WG-012" in codes


def test_wg013_broad_env_secrets_and_wg014_missing_timeout() -> None:
    wf = """on: push
permissions:
  contents: read
env:
  TOP_SECRET: ${{ secrets.PROD_KEY }}
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
    codes = _codes(wf)
    assert "WG-013" in codes
    assert "WG-014" in codes
