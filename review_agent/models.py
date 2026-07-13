from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, Field, field_validator


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK = {severity: rank for rank, severity in enumerate(Severity)}


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FindingLifecycleState(StrEnum):
    """Operational state across scans; independent from the review baseline state."""

    NEW = "new"
    OPEN = "open"
    REAPPEARED = "reappeared"


class Finding(BaseModel):
    id: str
    category: str
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    title: str
    file: str
    line: int = Field(default=1, ge=1)
    evidence: list[str] = Field(default_factory=list)
    why_it_matters: str
    recommendation: str
    blocking: bool = False
    source: str
    cwe: str | None = None
    policy_reference: str | None = None
    provenance: str = "unverified"
    state: str = "new"
    lifecycle_state: FindingLifecycleState = FindingLifecycleState.NEW
    suppressed: bool = False
    suppression_reason: str | None = None

    @field_validator("file")
    @classmethod
    def relative_file(cls, value: str) -> str:
        normalized = value.replace("\\", "/")
        # Deep Agents filesystem tools expose the repository root as `/`.
        normalized = normalized.lstrip("/")
        path = Path(normalized)
        if not normalized or path.drive or ".." in path.parts:
            raise ValueError("finding file path escapes the repository root")
        return normalized

    @property
    def fingerprint(self) -> str:
        return f"{self.category}:{self.file}:{self.line}:{self.title.lower()}"


class FileEvidence(BaseModel):
    path: str
    language: str
    size_bytes: int
    changed: bool = False
    content: str | None = None


class PolicyDocument(BaseModel):
    path: str
    content: str


class AnalyzerRun(BaseModel):
    name: str
    status: str
    findings: int = 0
    duration_ms: int = 0
    detail: str | None = None


class CoverageData(BaseModel):
    source: str
    line_rates: dict[str, float] = Field(default_factory=dict)
    covered_lines: dict[str, set[int]] = Field(default_factory=dict)
    missing_lines: dict[str, set[int]] = Field(default_factory=dict)


class AnalyzerBundle(BaseModel):
    findings: list[Finding] = Field(default_factory=list)
    runs: list[AnalyzerRun] = Field(default_factory=list)
    coverage: list[CoverageData] = Field(default_factory=list)


class FileCoverage(BaseModel):
    discovered: int = 0
    selected: int = 0
    excluded: int = 0
    unsupported: int = 0
    oversized: int = 0
    unreadable: int = 0
    symlinks: int = 0
    outside_repository: int = 0
    not_in_diff: int = 0
    limit_reached: bool = False
    selected_files: list[str] = Field(default_factory=list)


class ScanMetadata(BaseModel):
    repository: str
    mode: str
    base: str | None = None
    head: str | None = None
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    models: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    files_reviewed: int = 0
    file_coverage: FileCoverage = Field(default_factory=FileCoverage)
    repository_revision: str | None = None
    working_tree_dirty: bool | None = None
    config_sha256: str | None = None
    agent_version: str | None = None
    scan_duration_ms: int = 0
    measured_evidence: list[str] = Field(default_factory=list)
    inferred_evidence: list[str] = Field(default_factory=list)
    not_enabled_evidence: list[str] = Field(default_factory=list)
    unavailable_evidence: list[str] = Field(default_factory=list)
    analyzer_runs: list[AnalyzerRun] = Field(default_factory=list)
    graph_nodes: int = 0
    graph_edges: int = 0
    graph_files_updated: int = 0
    llm_calls: int = 0
    llm_cache_hits: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    tokens_saved_by_cache: int = 0
    selected_specialists: list[str] = Field(default_factory=list)
    token_budget_exhausted: bool = False
    llm_errors: list[str] = Field(default_factory=list)
    llm_files_reviewed: int = 0
    llm_files_skipped_budget: list[str] = Field(default_factory=list)
    review_depth: str = "standard"
    findings_rejected: int = 0
    baseline_resolved: list[str] = Field(default_factory=list)
    lifecycle_opened: int = 0
    lifecycle_reappeared: int = 0
    lifecycle_resolved: list[str] = Field(default_factory=list)


class ReviewReport(BaseModel):
    metadata: ScanMetadata
    findings: list[Finding] = Field(default_factory=list)
    gate_passed: bool = True
    summary: str = ""
