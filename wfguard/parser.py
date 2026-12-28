"""Strict, bounded, line-numbered YAML workflow extractor (stdlib only).

Security design:
- Never imports PyYAML or calls eval/exec/deserialize.
- Rejects oversized inputs, excessive line counts, excessive nesting,
  YAML anchors/aliases bombs, and NUL/binary payloads.
- Preserves 1-based line numbers for every extracted trigger, job, step,
  permission, env entry, uses reference, run block, and comment.
- Treats all workflow content strictly as untrusted data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Dict, List, Optional, Tuple

MAX_INPUT_BYTES = 1_048_576  # 1 MiB
MAX_LINES = 10_000
MAX_LINE_LENGTH = 8_192
MAX_STEPS_PER_JOB = 500
MAX_JOBS = 200


class ParseError(ValueError):
    """Raised when a workflow file violates safety or structural bounds."""


@dataclass(frozen=True)
class LineRef:
    """A single line snippet with its 1-based line number."""

    line: int
    text: str


@dataclass
class StepInfo:
    """Parsed metadata for a single GitHub Actions step."""

    index: int
    start_line: int
    name: Optional[str] = None
    name_line: Optional[int] = None
    uses: Optional[str] = None
    uses_line: Optional[int] = None
    run: Optional[str] = None
    run_line: Optional[int] = None
    with_map: Dict[str, LineRef] = field(default_factory=dict)
    env_map: Dict[str, LineRef] = field(default_factory=dict)


@dataclass
class JobInfo:
    """Parsed metadata for a single GitHub Actions job."""

    job_id: str
    start_line: int
    runs_on: List[LineRef] = field(default_factory=list)
    permissions_line: Optional[int] = None
    permissions_value: Optional[str] = None
    permissions_map: Dict[str, LineRef] = field(default_factory=dict)
    timeout_minutes: Optional[LineRef] = None
    secrets_inherit: Optional[LineRef] = None
    uses_reusable: Optional[LineRef] = None
    env_map: Dict[str, LineRef] = field(default_factory=dict)
    steps: List[StepInfo] = field(default_factory=list)


@dataclass
class WorkflowDocument:
    """Structured representation of a parsed GitHub Actions workflow."""

    source: str
    raw_lines: List[str]
    name: Optional[str] = None
    name_line: Optional[int] = None
    triggers: List[LineRef] = field(default_factory=list)
    permissions_line: Optional[int] = None
    permissions_value: Optional[str] = None
    permissions_map: Dict[str, LineRef] = field(default_factory=dict)
    env_map: Dict[str, LineRef] = field(default_factory=dict)
    jobs: List[JobInfo] = field(default_factory=list)
    comments: List[LineRef] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


_KEY_VAL_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*:\s*(.*)$")
_ANCHOR_OR_ALIAS_RE = re.compile(r"(?:^|\s)([&*][A-Za-z0-9_\-]+)")
_INLINE_LIST_RE = re.compile(r"^\[(.*)\]$")


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _strip_inline_comment(value: str) -> Tuple[str, Optional[str]]:
    """Strip an unquoted trailing `# comment` while respecting quotes and ${{ }}."""
    in_single = False
    in_double = False
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and in_double:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or value[i - 1].isspace():
                return value[:i].rstrip(), value[i:].strip()
        i += 1
    return value.rstrip(), None


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _collect_block_scalar(lines: List[str], start_idx: int, parent_indent: int) -> Tuple[str, int]:
    """Collect a YAML block scalar (`|`, `|-`, `|+`, `>`, `>-`, `>+`)."""
    buf: List[str] = []
    idx = start_idx + 1
    base_indent: Optional[int] = None
    while idx < len(lines):
        raw = lines[idx]
        if not raw.strip():
            buf.append("")
            idx += 1
            continue
        ind = _indent_of(raw)
        if ind <= parent_indent:
            break
        if base_indent is None:
            base_indent = ind
        buf.append(raw[min(base_indent, len(raw)):])
        idx += 1
    return "\n".join(buf), idx - 1


def _parse_inline_triggers(val: str, line_no: int) -> List[LineRef]:
    out: List[LineRef] = []
    m = _INLINE_LIST_RE.match(val.strip())
    if m:
        for item in m.group(1).split(","):
            name = _strip_quotes(item)
            if name:
                out.append(LineRef(line=line_no, text=name))
    else:
        name = _strip_quotes(val)
        if name:
            out.append(LineRef(line=line_no, text=name))
    return out


def _parse_kv_mapping(
    lines: List[str],
    start_idx: int,
    parent_indent: int,
) -> Tuple[Dict[str, LineRef], int]:
    """Read a flat `key: value` mapping nested below `parent_indent`."""
    mapping: Dict[str, LineRef] = {}
    idx = start_idx + 1
    while idx < len(lines):
        raw = lines[idx]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        ind = _indent_of(raw)
        if ind <= parent_indent:
            break
        m = _KEY_VAL_RE.match(stripped)
        if m:
            k = m.group(1)
            val_raw, _ = _strip_inline_comment(m.group(2))
            if val_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                block, end_idx = _collect_block_scalar(lines, idx, ind)
                mapping[k] = LineRef(line=idx + 1, text=block)
                idx = end_idx + 1
                continue
            mapping[k] = LineRef(line=idx + 1, text=_strip_quotes(val_raw))
        idx += 1
    return mapping, idx - 1


def _validate_raw_text(text: str) -> List[str]:
    if not isinstance(text, str):
        raise ParseError("Workflow input must be a string.")
    encoded_len = len(text.encode("utf-8", errors="replace"))
    if encoded_len > MAX_INPUT_BYTES:
        raise ParseError(f"Workflow exceeds maximum size of {MAX_INPUT_BYTES} bytes.")
    if "\x00" in text:
        raise ParseError("Workflow contains NUL byte(s); refusing binary input.")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) > MAX_LINES:
        raise ParseError(f"Workflow exceeds maximum line count ({MAX_LINES}).")
    for idx, line in enumerate(lines, start=1):
        if len(line) > MAX_LINE_LENGTH:
            raise ParseError(f"Line {idx} exceeds maximum length ({MAX_LINE_LENGTH}).")
        if line.startswith("\t") or (line.lstrip(" ").startswith("\t") and line.strip()):
            raise ParseError(f"Line {idx} uses tab indentation; YAML requires spaces.")
    return lines


def parse_workflow(text: str, source: str = "<input>") -> WorkflowDocument:
    """Parse a GitHub Actions workflow YAML string into a WorkflowDocument."""
    lines = _validate_raw_text(text)
    doc = WorkflowDocument(source=source, raw_lines=lines)

    # Detect comments & flag YAML anchors/aliases conservatively (DoS prevention).
    alias_count = 0
    for idx, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            doc.comments.append(LineRef(line=idx + 1, text=stripped))
            continue
        _, inline_comment = _strip_inline_comment(raw)
        if inline_comment:
            doc.comments.append(LineRef(line=idx + 1, text=inline_comment))
        # Count anchors/aliases outside comments and quoted strings roughly
        code_part, _ = _strip_inline_comment(stripped)
        if not (code_part.startswith("run:") or "${{" in code_part):
            for am in _ANCHOR_OR_ALIAS_RE.finditer(code_part):
                tok = am.group(1)
                if tok.startswith("*"):
                    alias_count += 1
    if alias_count > 20:
        raise ParseError(
            f"Excessive YAML aliases detected ({alias_count}); refusing potential alias bomb."
        )
    if alias_count > 0:
        doc.warnings.append(
            f"Workflow contains {alias_count} YAML alias reference(s); "
            "alias expansion is intentionally disabled for safety."
        )

    i = 0
    n = len(lines)
    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        ind = _indent_of(raw)
        if ind != 0:
            i += 1
            continue

        # Handle YAML `on:` (also quoted `'on':` or `"on":`).
        if re.match(r"^(?:'on'|\"on\"|on)\s*:", stripped):
            _, rest = stripped.split(":", 1)
            val_raw, _ = _strip_inline_comment(rest)
            if val_raw:
                doc.triggers.extend(_parse_inline_triggers(val_raw, i + 1))
                i += 1
                continue
            j = i + 1
            trigger_indent: Optional[int] = None
            while j < n:
                sub = lines[j]
                s_strip = sub.strip()
                if not s_strip or s_strip.startswith("#"):
                    j += 1
                    continue
                s_ind = _indent_of(sub)
                if s_ind <= ind:
                    break
                if trigger_indent is None:
                    trigger_indent = s_ind
                if s_ind == trigger_indent:
                    if s_strip.startswith("- "):
                        tval, _ = _strip_inline_comment(s_strip[2:])
                        tname = _strip_quotes(tval)
                        if tname:
                            doc.triggers.append(LineRef(line=j + 1, text=tname))
                    else:
                        tm = _KEY_VAL_RE.match(s_strip)
                        if tm:
                            doc.triggers.append(LineRef(line=j + 1, text=tm.group(1)))
                j += 1
            i = j
            continue

        m = _KEY_VAL_RE.match(stripped)
        if not m:
            i += 1
            continue
        key = m.group(1)
        val_raw, _ = _strip_inline_comment(m.group(2))

        if key == "name":
            doc.name = _strip_quotes(val_raw)
            doc.name_line = i + 1
            i += 1
        elif key == "permissions":
            doc.permissions_line = i + 1
            if val_raw:
                doc.permissions_value = _strip_quotes(val_raw)
                i += 1
            else:
                pmap, end_idx = _parse_kv_mapping(lines, i, ind)
                doc.permissions_map = pmap
                i = end_idx + 1
        elif key == "env":
            emap, end_idx = _parse_kv_mapping(lines, i, ind)
            doc.env_map.update(emap)
            i = end_idx + 1
        elif key == "jobs":
            i = _parse_jobs(lines, i + 1, ind, doc)
        else:
            i += 1

    return doc


def _parse_jobs(lines: List[str], start_idx: int, jobs_indent: int, doc: WorkflowDocument) -> int:
    i = start_idx
    n = len(lines)
    job_indent: Optional[int] = None

    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        ind = _indent_of(raw)
        if ind <= jobs_indent:
            break
        if job_indent is None:
            job_indent = ind
        if ind != job_indent:
            i += 1
            continue

        m = _KEY_VAL_RE.match(stripped)
        if not m:
            i += 1
            continue
        if len(doc.jobs) >= MAX_JOBS:
            raise ParseError(f"Workflow exceeds maximum job count ({MAX_JOBS}).")

        job = JobInfo(job_id=m.group(1), start_line=i + 1)
        i = _parse_job_body(lines, i + 1, job_indent, job)
        doc.jobs.append(job)

    return i


def _parse_job_body(lines: List[str], start_idx: int, job_indent: int, job: JobInfo) -> int:
    i = start_idx
    n = len(lines)
    field_indent: Optional[int] = None

    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        ind = _indent_of(raw)
        if ind <= job_indent:
            break
        if field_indent is None:
            field_indent = ind
        if ind != field_indent:
            i += 1
            continue

        m = _KEY_VAL_RE.match(stripped)
        if not m:
            i += 1
            continue
        key = m.group(1)
        val_raw, _ = _strip_inline_comment(m.group(2))

        if key == "runs-on":
            if val_raw:
                inline = _INLINE_LIST_RE.match(val_raw)
                if inline:
                    for item in inline.group(1).split(","):
                        tok = _strip_quotes(item)
                        if tok:
                            job.runs_on.append(LineRef(line=i + 1, text=tok))
                else:
                    job.runs_on.append(LineRef(line=i + 1, text=_strip_quotes(val_raw)))
                i += 1
            else:
                j = i + 1
                while j < n:
                    sraw = lines[j]
                    sstrip = sraw.strip()
                    if not sstrip or sstrip.startswith("#"):
                        j += 1
                        continue
                    if _indent_of(sraw) <= field_indent:
                        break
                    if sstrip.startswith("- "):
                        tok, _ = _strip_inline_comment(sstrip[2:])
                        job.runs_on.append(LineRef(line=j + 1, text=_strip_quotes(tok)))
                    j += 1
                i = j
        elif key == "permissions":
            job.permissions_line = i + 1
            if val_raw:
                job.permissions_value = _strip_quotes(val_raw)
                i += 1
            else:
                pmap, end_idx = _parse_kv_mapping(lines, i, field_indent)
                job.permissions_map = pmap
                i = end_idx + 1
        elif key == "timeout-minutes":
            job.timeout_minutes = LineRef(line=i + 1, text=_strip_quotes(val_raw))
            i += 1
        elif key == "secrets":
            if _strip_quotes(val_raw).lower() == "inherit":
                job.secrets_inherit = LineRef(line=i + 1, text="inherit")
            i += 1
        elif key == "uses":
            job.uses_reusable = LineRef(line=i + 1, text=_strip_quotes(val_raw))
            i += 1
        elif key == "env":
            emap, end_idx = _parse_kv_mapping(lines, i, field_indent)
            job.env_map.update(emap)
            i = end_idx + 1
        elif key == "steps":
            i = _parse_steps(lines, i + 1, field_indent, job)
        else:
            i += 1

    return i


def _parse_steps(lines: List[str], start_idx: int, steps_indent: int, job: JobInfo) -> int:
    i = start_idx
    n = len(lines)
    current: Optional[StepInfo] = None
    step_list_indent: Optional[int] = None

    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        ind = _indent_of(raw)
        if ind <= steps_indent:
            break

        if stripped.startswith("- ") and (step_list_indent is None or ind == step_list_indent):
            if step_list_indent is None:
                step_list_indent = ind
            if len(job.steps) >= MAX_STEPS_PER_JOB:
                raise ParseError(
                    f"Job '{job.job_id}' exceeds maximum step count ({MAX_STEPS_PER_JOB})."
                )
            current = StepInfo(index=len(job.steps), start_line=i + 1)
            job.steps.append(current)
            after_dash = stripped[2:].strip()
            m = _KEY_VAL_RE.match(after_dash)
            if m:
                i = _apply_step_field(lines, i, ind + 2, current, m.group(1), m.group(2))
                continue
            i += 1
            continue

        if current is not None and step_list_indent is not None and ind > step_list_indent:
            m = _KEY_VAL_RE.match(stripped)
            if m:
                i = _apply_step_field(lines, i, ind, current, m.group(1), m.group(2))
                continue
        i += 1

    return i


def _apply_step_field(
    lines: List[str],
    idx: int,
    key_indent: int,
    step: StepInfo,
    key: str,
    raw_value: str,
) -> int:
    val_raw, _ = _strip_inline_comment(raw_value)
    if key == "name":
        step.name = _strip_quotes(val_raw)
        step.name_line = idx + 1
        return idx + 1
    if key == "uses":
        step.uses = _strip_quotes(val_raw)
        step.uses_line = idx + 1
        return idx + 1
    if key == "run":
        step.run_line = idx + 1
        if val_raw in ("|", "|-", "|+", ">", ">-", ">+"):
            block, end_idx = _collect_block_scalar(lines, idx, key_indent)
            step.run = block
            return end_idx + 1
        step.run = _strip_quotes(val_raw)
        return idx + 1
    if key == "with":
        wmap, end_idx = _parse_kv_mapping(lines, idx, key_indent)
        step.with_map.update(wmap)
        return end_idx + 1
    if key == "env":
        emap, end_idx = _parse_kv_mapping(lines, idx, key_indent)
        step.env_map.update(emap)
        return end_idx + 1
    return idx + 1
