from pathlib import Path

from review_agent.config import AppConfig
from review_agent.models import Confidence, Finding, ReviewReport, ScanMetadata, Severity
from review_agent.pipeline import _apply_gate
from review_agent.pipeline import run_review


def finding(source: str, confidence: Confidence = Confidence.HIGH) -> Finding:
    return Finding(
        id="CRA-X",
        category="security",
        severity=Severity.CRITICAL,
        confidence=confidence,
        title="Critical issue",
        file="app.py",
        line=1,
        why_it_matters="Impact",
        recommendation="Fix",
        source=source,
    )


def test_default_gate_blocks_static_critical() -> None:
    report = ReviewReport(
        metadata=ScanMetadata(repository=str(Path.cwd()), mode="full"),
        findings=[finding("builtin-static")],
    )
    _apply_gate(report, AppConfig())
    assert not report.gate_passed
    assert report.findings[0].blocking


def test_default_gate_blocks_static_high() -> None:
    report = ReviewReport(
        metadata=ScanMetadata(repository=str(Path.cwd()), mode="full"),
        findings=[finding("builtin-static").model_copy(update={"severity": Severity.HIGH})],
    )
    _apply_gate(report, AppConfig())
    assert not report.gate_passed
    assert report.findings[0].blocking


def test_default_gate_does_not_block_llm_only() -> None:
    report = ReviewReport(
        metadata=ScanMetadata(repository=str(Path.cwd()), mode="full"),
        findings=[finding("llm-security")],
    )
    _apply_gate(report, AppConfig())
    assert report.gate_passed
    assert not report.findings[0].blocking


def test_explicit_dotenv_is_loaded_without_overriding_environment(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    (tmp_path / ".env").write_text("OPENAI_API_KEY=test-from-dotenv\n")

    run_review(tmp_path, AppConfig(), use_llm=False, env_file=tmp_path / ".env")

    assert __import__("os").environ["OPENAI_API_KEY"] == "test-from-dotenv"
