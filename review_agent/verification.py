from __future__ import annotations

from datetime import date
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from .models import CoverageData, FileEvidence, Finding


class Suppression(BaseModel):
    fingerprint: str
    reason: str
    expires: date | None = None


class SuppressionFile(BaseModel):
    suppressions: list[Suppression] = Field(default_factory=list)


class Baseline(BaseModel):
    fingerprints: list[str] = Field(default_factory=list)


def load_suppressions(path: Path) -> dict[str, Suppression]:
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    parsed = SuppressionFile.model_validate(data)
    today = date.today()
    return {
        item.fingerprint: item
        for item in parsed.suppressions
        if item.expires is None or item.expires >= today
    }


def load_baseline(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    return set(Baseline.model_validate_json(path.read_text(encoding="utf-8")).fingerprints)


def write_baseline(findings: list[Finding], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    baseline = Baseline(fingerprints=sorted({item.fingerprint for item in findings if not item.suppressed}))
    path.write_text(baseline.model_dump_json(indent=2), encoding="utf-8")


def verify_findings(
    findings: list[Finding],
    files: list[FileEvidence],
    coverage: list[CoverageData],
    baseline: set[str],
    suppressions: dict[str, Suppression],
    externally_verified_locations: set[tuple[str, int]] | None = None,
) -> tuple[list[Finding], int, list[str]]:
    line_counts = {file.path: max(1, len((file.content or "").splitlines())) for file in files}
    deterministic_locations = {
        (item.file, item.line) for item in findings if not item.source.startswith("llm")
    }
    uncovered = {
        (path, line)
        for artifact in coverage
        for path, lines in artifact.missing_lines.items()
        for line in lines
    }
    accepted: list[Finding] = []
    rejected = 0
    externally_verified_locations = externally_verified_locations or set()
    for finding in findings:
        location = (finding.file, finding.line)
        if (
            (finding.file not in line_counts or finding.line > line_counts[finding.file])
            and location not in externally_verified_locations
        ):
            rejected += 1
            continue
        if finding.source.startswith("llm"):
            if (finding.file, finding.line) in deterministic_locations:
                finding.provenance = "llm+deterministic"
            elif (finding.file, finding.line) in uncovered:
                finding.provenance = "llm+coverage"
            else:
                finding.provenance = "llm-only"
        else:
            finding.provenance = "deterministic"
        finding.state = "existing" if finding.fingerprint in baseline else "new"
        suppression = suppressions.get(finding.fingerprint)
        if suppression:
            finding.suppressed = True
            finding.suppression_reason = suppression.reason
            finding.blocking = False
        accepted.append(finding)
    current = {item.fingerprint for item in accepted if not item.suppressed}
    return accepted, rejected, sorted(baseline - current)
