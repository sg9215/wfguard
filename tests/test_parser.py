"""Unit tests for wfguard.parser."""

from __future__ import annotations

import pytest

from wfguard.parser import MAX_INPUT_BYTES, MAX_LINE_LENGTH, ParseError, parse_workflow


def test_parse_minimal_clean_workflow() -> None:
    text = """name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - name: Checkout
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          persist-credentials: false
      - name: Test
        run: |
          echo hello
          pytest -q
"""
    doc = parse_workflow(text, source="ci.yml")
    assert doc.name == "CI"
    assert [t.text for t in doc.triggers] == ["push", "pull_request"]
    assert doc.permissions_map["contents"].text == "read"
    assert len(doc.jobs) == 1
    job = doc.jobs[0]
    assert job.job_id == "build"
    assert [r.text for r in job.runs_on] == ["ubuntu-latest"]
    assert job.timeout_minutes is not None and job.timeout_minutes.text == "10"
    assert len(job.steps) == 2
    assert job.steps[0].with_map["persist-credentials"].text == "false"
    assert "pytest -q" in (job.steps[1].run or "")


def test_parse_inline_and_quoted_on_triggers() -> None:
    text = """'on': [push, workflow_dispatch]
jobs:
  noop:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
"""
    doc = parse_workflow(text)
    assert [t.text for t in doc.triggers] == ["push", "workflow_dispatch"]


def test_reject_nul_byte() -> None:
    with pytest.raises(ParseError, match="NUL"):
        parse_workflow("name: bad\x00ci\n")


def test_reject_tab_indentation() -> None:
    with pytest.raises(ParseError, match="tab"):
        parse_workflow("jobs:\n\tbuild:\n\t\truns-on: ubuntu-latest\n")


def test_reject_oversized_input() -> None:
    with pytest.raises(ParseError, match="maximum size"):
        parse_workflow("a" * (MAX_INPUT_BYTES + 1))


def test_reject_oversized_line() -> None:
    with pytest.raises(ParseError, match="maximum length"):
        parse_workflow("name: " + ("x" * (MAX_LINE_LENGTH + 10)))


def test_reject_alias_bomb() -> None:
    lines = ["name: bomb", "x-a: &a [1, 2]"]
    for i in range(25):
        lines.append(f"x-b{i}: *a")
    with pytest.raises(ParseError, match="alias"):
        parse_workflow("\n".join(lines))
