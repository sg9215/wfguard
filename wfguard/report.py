"""Structured JSON and human-readable text report formatters for wfguard."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Dict, List, Sequence

from .checks import Finding, SEVERITY_ORDER, compute_verdict


@dataclass
class AuditReport:
    """Aggregated audit result across one or more workflow files."""

    files_scanned: List[str]
    findings: List[Finding]
    fail_on: str = "high"
    warnings: List[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return compute_verdict(self.findings, fail_on=self.fail_on)

    def severity_counts(self) -> Dict[str, int]:
        counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {
            "tool": "wfguard",
            "verdict": self.verdict,
            "fail_on": self.fail_on,
            "files_scanned": list(self.files_scanned),
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self.severity_counts(),
            },
            "warnings": list(self.warnings),
            "findings": [f.to_dict() for f in self.findings],
        }


def format_json(report: AuditReport) -> str:
    """Render AuditReport as deterministic, indented JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n"


def format_text(report: AuditReport) -> str:
    """Render AuditReport as concise, scannable plain text."""
    lines: List[str] = [
        f"wfguard verdict: {report.verdict} (fail-on={report.fail_on})",
        f"files scanned: {len(report.files_scanned)}",
    ]
    counts = report.severity_counts()
    lines.append(
        "findings: "
        f"{len(report.findings)} total "
        f"(critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']}, info={counts['info']})"
    )
    if report.warnings:
        lines.append("warnings:")
        for w in report.warnings:
            lines.append(f"  - {w}")
    if report.findings:
        lines.append("")
        ordered: Sequence[Finding] = sorted(
            report.findings,
            key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.source, f.line or 0, f.code),
        )
        for f in ordered:
            loc = f"{f.source}:{f.line}" if f.line else f.source
            lines.append(f"[{f.severity.upper()}] {f.code} {loc} — {f.title}")
            lines.append(f"  Detail: {f.message}")
            lines.append(f"  Evidence: {f.evidence}")
            lines.append(f"  Fix: {f.remediation}")
    return "\n".join(lines) + "\n"
