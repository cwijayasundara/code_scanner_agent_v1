from review_agent.evaluation import ExpectedFindings, evaluate_report
from review_agent.models import Confidence, Finding, ReviewReport, ScanMetadata, Severity


def test_evaluation_calculates_quality_and_token_efficiency() -> None:
    finding = Finding(
        id="F",
        category="security",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Defect",
        file="app.py",
        line=1,
        why_it_matters="Impact",
        recommendation="Fix",
        source="deterministic",
    )
    report = ReviewReport(
        metadata=ScanMetadata(repository=".", mode="full", total_tokens=100),
        findings=[finding],
    )
    result = evaluate_report(report, ExpectedFindings(fingerprints=[finding.fingerprint]))
    assert result.precision == 1
    assert result.recall == 1
    assert result.tokens_per_true_positive == 100
