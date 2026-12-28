"""Offline demo verifying wfguard separates clean and hostile workflows."""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wfguard.cli import main  # noqa: E402


def run() -> int:
    clean = ROOT / "examples" / "clean-workflow.yml"
    vuln = ROOT / "examples" / "vulnerable-workflow.yml"

    print("=== Auditing clean workflow ===")
    rc_clean = main(["audit", str(clean)])
    print(f"exit_code={rc_clean}\n")

    print("=== Auditing vulnerable workflow ===")
    rc_vuln = main(["audit", str(vuln)])
    print(f"exit_code={rc_vuln}\n")

    if rc_clean != 0:
        print("DEMO FAIL: clean workflow did not return exit 0", file=sys.stderr)
        return 1
    if rc_vuln != 1:
        print("DEMO FAIL: vulnerable workflow did not return exit 1", file=sys.stderr)
        return 1
    print("DEMO PASS: clean=0, vulnerable=1")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
