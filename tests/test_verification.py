from datetime import date, timedelta
from pathlib import Path

from review_agent.models import Confidence, CoverageData, FileEvidence, Finding, Severity
from review_agent.verification import load_suppressions, verify_findings


def make_finding(*, line: int = 1, source: str = "llm-deepagents") -> Finding:
    return Finding(
        id="F-1",
        category="correctness",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Defect",
        file="app.py",
        line=line,
        why_it_matters="Impact",
        recommendation="Fix",
        source=source,
    )


def test_verifier_rejects_invalid_lines_and_marks_coverage_provenance() -> None:
    valid = make_finding(line=2)
    invalid = make_finding(line=20)
    files = [FileEvidence(path="app.py", language="python", size_bytes=4, content="a\nb\n")]
    coverage = [CoverageData(source="coverage.xml", missing_lines={"app.py": {2}})]

    findings, rejected, _ = verify_findings([valid, invalid], files, coverage, set(), {})

    assert rejected == 1
    assert findings[0].provenance == "llm+coverage"


def test_verifier_accepts_location_verified_by_secret_scanner() -> None:
    finding = make_finding(line=7, source="tool:gitleaks")

    findings, rejected, _ = verify_findings(
        [finding], [], [], set(), {}, {("app.py", 7)}
    )

    assert rejected == 0
    assert findings[0].provenance == "deterministic"


def test_expired_suppressions_are_ignored(tmp_path: Path) -> None:
    path = tmp_path / "suppressions.yml"
    path.write_text(
        "suppressions:\n"
        "  - fingerprint: old\n"
        "    reason: expired\n"
        f"    expires: {(date.today() - timedelta(days=1)).isoformat()}\n"
    )
    assert load_suppressions(path) == {}
