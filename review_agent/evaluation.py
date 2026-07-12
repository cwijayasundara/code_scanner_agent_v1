from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

from .models import ReviewReport


class ExpectedFindings(BaseModel):
    fingerprints: list[str] = Field(default_factory=list)


class EvaluationResult(BaseModel):
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1: float
    tokens_per_true_positive: float | None = None


def evaluate_report(report: ReviewReport, expected: ExpectedFindings) -> EvaluationResult:
    actual = {item.fingerprint for item in report.findings if not item.suppressed}
    target = set(expected.fingerprints)
    true_positives = len(actual & target)
    false_positives = len(actual - target)
    false_negatives = len(target - actual)
    precision = true_positives / len(actual) if actual else (1.0 if not target else 0.0)
    recall = true_positives / len(target) if target else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    tokens_per_true_positive = (
        report.metadata.total_tokens / true_positives if true_positives else None
    )
    return EvaluationResult(
        true_positives=true_positives,
        false_positives=false_positives,
        false_negatives=false_negatives,
        precision=precision,
        recall=recall,
        f1=f1,
        tokens_per_true_positive=tokens_per_true_positive,
    )


def load_expected(path: Path) -> ExpectedFindings:
    return ExpectedFindings.model_validate_json(path.read_text(encoding="utf-8"))
