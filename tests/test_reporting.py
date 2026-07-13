import json
from pathlib import Path

from review_agent.models import Confidence, Finding, ReviewReport, ScanMetadata, Severity
from review_agent.reporting import render_markdown, write_sarif


def sample_report() -> ReviewReport:
    finding = Finding(
        id="CRA-TEST",
        category="security",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Unsafe call",
        file="src/app.py",
        line=3,
        evidence=["call()"],
        why_it_matters="It is unsafe.",
        recommendation="Use the safe API.",
        source="builtin-static",
    )
    return ReviewReport(
        metadata=ScanMetadata(repository=".", mode="full", files_reviewed=1),
        findings=[finding],
        summary="One finding.",
    )


def test_markdown_contains_finding_and_diagram() -> None:
    output = render_markdown(sample_report())
    assert "Unsafe call" in output
    assert "```mermaid" in output
    assert "Assurance level:" in output
    assert "## File Coverage" in output
    assert "Lifecycle state: `new`" in output
    assert "### Not Enabled" in output
    assert "### Unavailable or Failed" in output


def test_sarif_has_location(tmp_path: Path) -> None:
    path = tmp_path / "report.sarif"
    write_sarif(sample_report(), path)
    sarif = json.loads(path.read_text())
    result = sarif["runs"][0]["results"][0]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/app.py"
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True


def test_virtual_root_finding_path_is_normalized() -> None:
    report = sample_report()
    data = report.findings[0].model_dump()
    data["file"] = "/src/app.py"
    assert Finding.model_validate(data).file == "src/app.py"
