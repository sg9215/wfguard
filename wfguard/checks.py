"""Deterministic security checks (WG-001..WG-015) for GitHub Actions workflows."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Dict, List, Optional, Sequence, Tuple

from .parser import WorkflowDocument, parse_workflow

SEVERITY_ORDER: Dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True)
class RuleMetadata:
    code: str
    severity: str
    category: str
    title: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    category: str
    title: str
    message: str
    source: str
    line: Optional[int]
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "message": self.message,
            "source": self.source,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


RULES: Dict[str, RuleMetadata] = {
    "WG-001": RuleMetadata(
        "WG-001",
        "critical",
        "pwn_request",
        "Privileged trigger checks out untrusted PR code",
        "Use `pull_request` for untrusted code builds/tests, or never check out PR head refs inside `pull_request_target` / `workflow_run`.",
    ),
    "WG-002": RuleMetadata(
        "WG-002",
        "critical",
        "script_injection",
        "Untrusted GitHub expression interpolated in shell step",
        "Pass untrusted expressions through step `env:` variables and reference them as quoted shell variables (\"$VAR\").",
    ),
    "WG-003": RuleMetadata(
        "WG-003",
        "high",
        "unpinned_action",
        "Third-party action not pinned to full commit SHA",
        "Pin external actions to a full 40-character commit SHA with a version comment (e.g., `actions/checkout@<40-hex> # v4`).",
    ),
    "WG-004": RuleMetadata(
        "WG-004",
        "high",
        "write_all_permissions",
        "Overly broad write-all token permissions",
        "Replace `permissions: write-all` with least-privilege explicit scopes (defaulting to `contents: read`).",
    ),
    "WG-005": RuleMetadata(
        "WG-005",
        "medium",
        "missing_permissions",
        "Missing explicit GITHUB_TOKEN permissions",
        "Declare top-level `permissions: contents: read` (or `permissions: {}`) and grant write scopes only on jobs that require them.",
    ),
    "WG-006": RuleMetadata(
        "WG-006",
        "high",
        "elevated_write_permission",
        "High-risk write permission scope detected",
        "Scope write permissions to the single job that requires them and avoid combining write scopes with `pull_request_target` or `workflow_run`.",
    ),
    "WG-007": RuleMetadata(
        "WG-007",
        "medium",
        "persist_credentials",
        "Checkout persists credentials on disk",
        "Set `with: persist-credentials: false` on `actions/checkout` unless a later step explicitly pushes using the git credential helper.",
    ),
    "WG-008": RuleMetadata(
        "WG-008",
        "high",
        "secret_in_run_cli",
        "Secret interpolated directly inside run script",
        "Pass secrets through step-level `env:` rather than interpolating `${{ secrets.* }}` directly into shell commands.",
    ),
    "WG-009": RuleMetadata(
        "WG-009",
        "high",
        "secrets_inherit",
        "Reusable workflow inherits all repository secrets",
        "Pass only the specific secrets required by the called workflow instead of `secrets: inherit`.",
    ),
    "WG-010": RuleMetadata(
        "WG-010",
        "medium",
        "untrusted_env_path_write",
        "Dynamic write to GITHUB_ENV or GITHUB_PATH",
        "Validate untrusted data strictly before writing to `$GITHUB_ENV` or `$GITHUB_PATH`, and use heredoc delimiters generated at runtime.",
    ),
    "WG-011": RuleMetadata(
        "WG-011",
        "high",
        "self_hosted_runner",
        "Job runs on self-hosted runner",
        "Avoid `self-hosted` runners on public repositories or untrusted fork triggers; use ephemeral GitHub-hosted or JIT runners.",
    ),
    "WG-012": RuleMetadata(
        "WG-012",
        "high",
        "pipe_to_shell",
        "Remote download piped directly to shell",
        "Download scripts to a file, verify checksum or signature, and execute pinned versions instead of piping `curl`/`wget` directly into a shell.",
    ),
    "WG-013": RuleMetadata(
        "WG-013",
        "medium",
        "broad_env_secrets",
        "Secret exposed at workflow-wide env scope",
        "Move `${{ secrets.* }}` bindings from top-level `env:` to the narrowest step-level `env:` that actually requires them.",
    ),
    "WG-014": RuleMetadata(
        "WG-014",
        "low",
        "missing_timeout",
        "Job missing timeout-minutes",
        "Set an explicit `timeout-minutes:` (for example `15` or `30`) on every job to prevent hung runners from consuming quota.",
    ),
    "WG-015": RuleMetadata(
        "WG-015",
        "high",
        "untrusted_instruction_signal",
        "Suspicious instruction or invisible Unicode in workflow",
        "Review the flagged line as untrusted data; remove hidden bidi/zero-width characters or prompt-injection-like directives.",
    ),
}

_PRIVILEGED_TRIGGERS = frozenset({"pull_request_target", "workflow_run"})
_HIGH_RISK_WRITE_SCOPES = frozenset(
    {
        "contents",
        "id-token",
        "security-events",
        "actions",
        "packages",
        "deployments",
        "pull-requests",
        "issues",
        "pages",
        "checks",
    }
)
_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_EXPR_RE = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")
_UNTRUSTED_CONTEXT_RE = re.compile(
    r"(?i)\b("
    r"github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|discussion_comment)\."
    r"(?:title|body|labels?\b.*)"
    r"|github\.event\.pull_request\.head\.(?:ref|label|sha|repo\.full_name)"
    r"|github\.event\.head_commit\.(?:message|author\.name|author\.email)"
    r"|github\.event\.commits\[[^\]]*\]\.(?:message|author\.name|author\.email)"
    r"|github\.event\.pages\[[^\]]*\]\.page_name"
    r"|github\.event\.workflow_run\.(?:head_branch|display_title|head_commit\.message)"
    r"|github\.head_ref"
    r"|github\.event\.inputs\."
    r"|inputs\."
    r")"
)
_UNTRUSTED_REF_RE = re.compile(
    r"(?i)(github\.event\.pull_request\.head|github\.head_ref|pull_request\.head|refs/pull/[^/\s]+/head|workflow_run\.head_sha)"
)
_SECRET_EXPR_RE = re.compile(r"(?i)\bsecrets\.[A-Za-z0-9_]+")
_PIPE_TO_SHELL_RE = re.compile(
    r"(?i)(?:\bcurl\b|\bwget\b)[^\n|;]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|pwsh|powershell|python3?|node)\b"
)
_ENV_PATH_WRITE_RE = re.compile(r"(?i)>>?\s*[\"']?\$\{?GITHUB_(?:ENV|PATH)\}?[\"']?")
_SECRET_VALUE_REDACT_RE = re.compile(
    r"(?i)(gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})"
)
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]"
)
_PROMPT_INJECTION_RE = re.compile(
    r"(?i)(ignore (?:all |any )?(?:previous|prior|above) instructions"
    r"|disregard (?:all |any )?(?:previous|prior) instructions"
    r"|override system prompt"
    r"|exfiltrate (?:all )?secrets"
    r"|bypass security review)"
)


def _sanitize_evidence(text: str, max_len: int = 160) -> str:
    """Redact potential literal credentials and truncate evidence safely."""
    cleaned = _SECRET_VALUE_REDACT_RE.sub("[REDACTED_TOKEN]", text)
    cleaned = cleaned.replace("\r", " ").replace("\n", " | ").strip()
    # Replace invisible characters with visible escape codes so auditors can see them.
    cleaned = _INVISIBLE_UNICODE_RE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned


def _make_finding(
    code: str,
    message: str,
    source: str,
    line: Optional[int],
    evidence: str,
) -> Finding:
    meta = RULES[code]
    return Finding(
        code=meta.code,
        severity=meta.severity,
        category=meta.category,
        title=meta.title,
        message=message,
        source=source,
        line=line,
        evidence=_sanitize_evidence(evidence),
        remediation=meta.remediation,
    )


def _is_local_or_docker_action(uses: str) -> bool:
    return uses.startswith("./") or uses.startswith("../") or uses.startswith("docker://")


def _check_action_ref(uses: str) -> Tuple[bool, str]:
    """Return (is_pinned, reason) for a GitHub Action `uses:` value."""
    if _is_local_or_docker_action(uses):
        return True, "local_or_docker"
    if "@" not in uses:
        return False, "missing @ref"
    _, ref = uses.rsplit("@", 1)
    if _SHA40_RE.match(ref):
        return True, "sha40"
    if re.match(r"^[0-9a-fA-F]{7,39}$", ref):
        return False, f"short SHA ({len(ref)} chars); require 40-char SHA"
    return False, f"mutable ref '@{ref}'"


def audit_workflow(doc: WorkflowDocument) -> List[Finding]:
    """Run all deterministic security checks on a parsed WorkflowDocument."""
    findings: List[Finding] = []
    trigger_names = {t.text.lower() for t in doc.triggers}
    has_privileged_trigger = bool(trigger_names & _PRIVILEGED_TRIGGERS)

    # Top-level permissions checks (WG-004, WG-005, WG-006)
    if doc.permissions_value and doc.permissions_value.lower() == "write-all":
        findings.append(
            _make_finding(
                "WG-004",
                "Workflow grants `permissions: write-all`.",
                doc.source,
                doc.permissions_line,
                f"permissions: {doc.permissions_value}",
            )
        )
    elif doc.permissions_line is None:
        all_jobs_scoped = bool(doc.jobs) and all(j.permissions_line is not None for j in doc.jobs)
        if not all_jobs_scoped:
            findings.append(
                _make_finding(
                    "WG-005",
                    "Workflow does not declare explicit top-level `permissions:`.",
                    doc.source,
                    1,
                    "missing top-level permissions block",
                )
            )

    for scope, lref in doc.permissions_map.items():
        if scope.lower() in _HIGH_RISK_WRITE_SCOPES and lref.text.lower() == "write":
            findings.append(
                _make_finding(
                    "WG-006",
                    f"Workflow-level write permission `{scope}: write` broadens blast radius across all jobs.",
                    doc.source,
                    lref.line,
                    f"{scope}: {lref.text}",
                )
            )

    # Workflow-level env secrets (WG-013)
    for k, lref in doc.env_map.items():
        if _SECRET_EXPR_RE.search(lref.text):
            findings.append(
                _make_finding(
                    "WG-013",
                    f"Workflow-level env variable `{k}` binds a secret globally across jobs and steps.",
                    doc.source,
                    lref.line,
                    f"{k}: {lref.text}",
                )
            )

    # Job & step checks
    for job in doc.jobs:
        if job.permissions_value and job.permissions_value.lower() == "write-all":
            findings.append(
                _make_finding(
                    "WG-004",
                    f"Job `{job.job_id}` grants `permissions: write-all`.",
                    doc.source,
                    job.permissions_line,
                    f"permissions: {job.permissions_value}",
                )
            )
        if has_privileged_trigger:
            for scope, lref in job.permissions_map.items():
                if scope.lower() in _HIGH_RISK_WRITE_SCOPES and lref.text.lower() == "write":
                    findings.append(
                        _make_finding(
                            "WG-006",
                            f"Job `{job.job_id}` combines `{scope}: write` with privileged trigger.",
                            doc.source,
                            lref.line,
                            f"{scope}: {lref.text}",
                        )
                    )

        if job.secrets_inherit is not None:
            findings.append(
                _make_finding(
                    "WG-009",
                    f"Job `{job.job_id}` passes `secrets: inherit` to a reusable workflow.",
                    doc.source,
                    job.secrets_inherit.line,
                    "secrets: inherit",
                )
            )

        if job.uses_reusable is not None:
            ok, reason = _check_action_ref(job.uses_reusable.text)
            if not ok:
                findings.append(
                    _make_finding(
                        "WG-003",
                        f"Job `{job.job_id}` reusable workflow uses {reason}.",
                        doc.source,
                        job.uses_reusable.line,
                        f"uses: {job.uses_reusable.text}",
                    )
                )

        for rref in job.runs_on:
            if "self-hosted" in rref.text.lower():
                findings.append(
                    _make_finding(
                        "WG-011",
                        f"Job `{job.job_id}` targets a `self-hosted` runner.",
                        doc.source,
                        rref.line,
                        f"runs-on: {rref.text}",
                    )
                )

        if job.timeout_minutes is None and job.uses_reusable is None:
            findings.append(
                _make_finding(
                    "WG-014",
                    f"Job `{job.job_id}` does not specify `timeout-minutes:`.",
                    doc.source,
                    job.start_line,
                    f"job: {job.job_id}",
                )
            )

        for step in job.steps:
            label = step.name or f"step #{step.index + 1}"
            if step.uses:
                ok, reason = _check_action_ref(step.uses)
                if not ok:
                    findings.append(
                        _make_finding(
                            "WG-003",
                            f"Job `{job.job_id}` ({label}) action uses {reason}.",
                            doc.source,
                            step.uses_line,
                            f"uses: {step.uses}",
                        )
                    )

                is_checkout = step.uses.lower().startswith("actions/checkout")
                if is_checkout:
                    pc = step.with_map.get("persist-credentials")
                    if pc is None or pc.text.strip().lower() != "false":
                        findings.append(
                            _make_finding(
                                "WG-007",
                                f"Job `{job.job_id}` ({label}) does not set `persist-credentials: false`.",
                                doc.source,
                                pc.line if pc else step.uses_line,
                                f"uses: {step.uses}" + (f" (persist-credentials: {pc.text})" if pc else ""),
                            )
                        )
                    if has_privileged_trigger:
                        ref_entry = step.with_map.get("ref")
                        if ref_entry and _UNTRUSTED_REF_RE.search(ref_entry.text):
                            findings.append(
                                _make_finding(
                                    "WG-001",
                                    f"Job `{job.job_id}` ({label}) checks out untrusted PR head under privileged trigger.",
                                    doc.source,
                                    ref_entry.line,
                                    f"ref: {ref_entry.text}",
                                )
                            )

            if step.run:
                # WG-002: untrusted expression inside run:
                for em in _EXPR_RE.finditer(step.run):
                    expr = em.group(1)
                    if _UNTRUSTED_CONTEXT_RE.search(expr):
                        findings.append(
                            _make_finding(
                                "WG-002",
                                f"Job `{job.job_id}` ({label}) interpolates untrusted expression `${{{{ {expr.strip()} }}}}` in `run:`.",
                                doc.source,
                                step.run_line,
                                em.group(0),
                            )
                        )
                    if _SECRET_EXPR_RE.search(expr):
                        findings.append(
                            _make_finding(
                                "WG-008",
                                f"Job `{job.job_id}` ({label}) interpolates secret `${{{{ {expr.strip()} }}}}` directly in `run:`.",
                                doc.source,
                                step.run_line,
                                em.group(0),
                            )
                        )

                # WG-010: dynamic writes to GITHUB_ENV / GITHUB_PATH
                for run_offset, rline in enumerate(step.run.split("\n")):
                    if _ENV_PATH_WRITE_RE.search(rline):
                        if "$(" in rline or "`" in rline or "${{" in rline or "$" in rline.split(">")[0]:
                            findings.append(
                                _make_finding(
                                    "WG-010",
                                    f"Job `{job.job_id}` ({label}) dynamically writes to GITHUB_ENV/GITHUB_PATH.",
                                    doc.source,
                                    (step.run_line or step.start_line) + run_offset,
                                    rline,
                                )
                            )

                # WG-012: curl/wget piped directly into shell
                pm = _PIPE_TO_SHELL_RE.search(step.run)
                if pm:
                    findings.append(
                        _make_finding(
                            "WG-012",
                            f"Job `{job.job_id}` ({label}) pipes remote download directly into a shell.",
                            doc.source,
                            step.run_line,
                            pm.group(0),
                        )
                    )

    # WG-015: Invisible/bidi Unicode & prompt-injection strings across all raw lines
    for lno, raw_line in enumerate(doc.raw_lines, start=1):
        if _INVISIBLE_UNICODE_RE.search(raw_line):
            findings.append(
                _make_finding(
                    "WG-015",
                    "Invisible or bidirectional Unicode control character detected (possible Trojan-Source or hidden instruction).",
                    doc.source,
                    lno,
                    raw_line,
                )
            )
        elif _PROMPT_INJECTION_RE.search(raw_line):
            findings.append(
                _make_finding(
                    "WG-015",
                    "Prompt-injection-like directive detected in workflow text; treat strictly as untrusted data.",
                    doc.source,
                    lno,
                    raw_line,
                )
            )

    findings.sort(
        key=lambda f: (
            -SEVERITY_ORDER.get(f.severity, 0),
            f.source,
            f.line or 0,
            f.code,
        )
    )
    return findings


def audit_workflow_text(text: str, source: str = "<input>") -> Tuple[WorkflowDocument, List[Finding]]:
    """Parse and audit workflow YAML text in a single call."""
    doc = parse_workflow(text, source=source)
    return doc, audit_workflow(doc)


def compute_verdict(findings: Sequence[Finding], fail_on: str = "high") -> str:
    """Return PASS, WARN, or FAIL according to threshold `fail_on`."""
    threshold = SEVERITY_ORDER[fail_on]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return "FAIL"
    if findings:
        return "WARN"
    return "PASS"


def safe_read_workflow(path: Path, base_dir: Optional[Path] = None) -> str:
    """Safely read a workflow file while rejecting symlink escapes outside base_dir."""
    resolved = path.resolve()
    if base_dir is not None:
        base_resolved = base_dir.resolve()
        try:
            resolved.relative_to(base_resolved)
        except ValueError as exc:
            raise ValueError(f"Path '{path}' escapes allowed directory '{base_dir}'.") from exc
    if not resolved.is_file():
        raise ValueError(f"Path '{path}' is not a regular file.")
    data = resolved.read_bytes()
    if len(data) > 1_048_576:
        raise ValueError(f"File '{path}' exceeds maximum allowed size (1 MiB).")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"File '{path}' is not valid UTF-8 text.") from exc
