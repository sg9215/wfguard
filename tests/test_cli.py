"""CLI integration tests for wfguard."""

from __future__ import annotations

import json
from pathlib import Path

from wfguard.cli import main

ROOT = Path(__file__).resolve().parent.parent


def test_cli_selfcheck_passes() -> None:
    assert main(["selfcheck"]) == 0


def test_cli_clean_example_exit_0(capsys) -> None:
    rc = main(["audit", str(ROOT / "examples" / "clean-workflow.yml"), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "PASS"
    assert payload["summary"]["total_findings"] == 0


def test_cli_vulnerable_example_exit_1(capsys) -> None:
    rc = main(["audit", str(ROOT / "examples" / "vulnerable-workflow.yml"), "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "FAIL"
    assert payload["summary"]["by_severity"]["critical"] >= 2


def test_cli_warn_threshold_exit_0(tmp_path: Path, capsys) -> None:
    wf = tmp_path / "only-low.yml"
    wf.write_text(
        """on: push
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""",
        encoding="utf-8",
    )
    rc_high = main(["audit", str(wf), "--fail-on", "high", "--json"])
    assert rc_high == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "WARN"

    rc_low = main(["audit", str(wf), "--fail-on", "low"])
    assert rc_low == 1


def test_cli_missing_file_exit_2() -> None:
    assert main(["audit", "/nonexistent/does-not-exist.yml"]) == 2
