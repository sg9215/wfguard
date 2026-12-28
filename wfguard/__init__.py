"""wfguard — offline, zero-dependency GitHub Actions workflow security auditor."""

from .checks import Finding, RuleMetadata, RULES, audit_workflow, audit_workflow_text
from .parser import ParseError, WorkflowDocument, parse_workflow
from .report import AuditReport, format_json, format_text

__all__ = [
    "AuditReport",
    "Finding",
    "ParseError",
    "RULES",
    "RuleMetadata",
    "WorkflowDocument",
    "__version__",
    "audit_workflow",
    "audit_workflow_text",
    "format_json",
    "format_text",
    "parse_workflow",
]

__version__ = "1.0.0"
