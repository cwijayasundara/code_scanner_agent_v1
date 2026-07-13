from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .models import Finding, ReviewReport


def _markdown_cell(value: str | None) -> str:
    return (value or "").replace("|", "\\|").replace("\n", "<br>")


def write_json(report: ReviewReport, path: Path) -> None:
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")


def render_markdown(report: ReviewReport) -> str:
    counts = Counter(item.severity.value for item in report.findings)
    gate = "PASS" if report.gate_passed else "FAIL"
    blocking = [item for item in report.findings if item.blocking]
    new_findings = [item for item in report.findings if item.state == "new" and not item.suppressed]
    existing = [item for item in report.findings if item.state == "existing" and not item.suppressed]
    suppressed = [item for item in report.findings if item.suppressed]
    reappeared = [item for item in report.findings if item.lifecycle_state == "reappeared"]
    gate_reason = (
        f"Failed because {len(blocking)} new {'finding' if len(blocking) == 1 else 'findings'} matched the configured blocking policy."
        if blocking
        else "Passed because no new, unsuppressed findings matched the configured blocking policy."
    )
    lines = [
        "# Code Review Report",
        "",
        f"**CI gate:** {gate}",
        "",
        gate_reason,
        "",
        (
            "Assurance level: this result reflects only the analyzers and review methods listed "
            "below; a PASS does not establish that the repository is defect-free."
        ),
        "",
        report.summary,
        "",
        "## Risk Overview",
        "",
        "```mermaid",
        "flowchart LR",
        f"  R[Reviewed {report.metadata.files_reviewed} files] --> C[Critical: {counts['critical']}]",
        f"  R --> H[High: {counts['high']}]",
        f"  R --> M[Medium: {counts['medium']}]",
        f"  R --> L[Low: {counts['low']}]",
        "```",
        "",
        "## Findings",
        "",
        f"- New: {len(new_findings)}",
        f"- Existing baseline: {len(existing)}",
        f"- Suppressed: {len(suppressed)}",
        f"- Resolved since baseline: {len(report.metadata.baseline_resolved)}",
        f"- First observed this scan: {report.metadata.lifecycle_opened}",
        f"- Reappeared since a prior resolution: {len(reappeared)}",
        f"- Resolved in complete snapshot: {len(report.metadata.lifecycle_resolved)}",
        f"- Rejected during verification: {report.metadata.findings_rejected}",
        "",
    ]
    if not report.findings:
        lines.extend(["No findings were detected by the enabled review methods.", ""])
    for finding in report.findings:
        lines.extend(
            [
                f"### [{finding.severity.value.upper()}] {finding.title}",
                "",
                f"- Location: `{finding.file}:{finding.line}`",
                f"- Category: `{finding.category}`",
                f"- Confidence: `{finding.confidence.value}`",
                f"- Source: `{finding.source}`",
                f"- Provenance: `{finding.provenance}`",
                f"- Baseline state: `{finding.state}`",
                f"- Lifecycle state: `{finding.lifecycle_state}`",
                f"- Blocking: `{str(finding.blocking).lower()}`",
                *( [f"- CWE: `{finding.cwe}`"] if finding.cwe else [] ),
                *( [f"- Policy: `{finding.policy_reference}`"] if finding.policy_reference else [] ),
                *( [f"- Suppressed: {finding.suppression_reason}"] if finding.suppressed else [] ),
                f"- Impact: {finding.why_it_matters}",
                f"- Recommendation: {finding.recommendation}",
                "- Evidence:",
                *([f"  - {item}" for item in finding.evidence] or ["  - No evidence text supplied"]),
                "",
            ]
        )
    lines.extend(
        [
            "## Evidence Coverage",
            "",
            "### Measured",
            "",
            *[f"- {item}" for item in report.metadata.measured_evidence],
            "",
            "### LLM-Inferred",
            "",
            *(
                [f"- {item}" for item in report.metadata.inferred_evidence]
                or ["- None (offline scan)"]
            ),
            "",
            "### Not Enabled",
            "",
            *(
                [f"- {item}" for item in report.metadata.not_enabled_evidence]
                or ["- None"]
            ),
            "",
            "### Unavailable or Failed",
            "",
            *(
                [f"- {item}" for item in report.metadata.unavailable_evidence]
                or ["- None"]
            ),
            "",
            "## File Coverage",
            "",
            f"- Repository entries discovered: `{report.metadata.file_coverage.discovered}`",
            f"- Files selected for review: `{report.metadata.file_coverage.selected}`",
            f"- Excluded by configuration or sensitive-path policy: `{report.metadata.file_coverage.excluded}`",
            f"- Unsupported file types: `{report.metadata.file_coverage.unsupported}`",
            f"- Oversized files: `{report.metadata.file_coverage.oversized}`",
            f"- Unreadable files: `{report.metadata.file_coverage.unreadable}`",
            f"- Symlinks skipped: `{report.metadata.file_coverage.symlinks}`",
            f"- Files outside repository boundary: `{report.metadata.file_coverage.outside_repository}`",
            f"- Files outside the selected diff: `{report.metadata.file_coverage.not_in_diff}`",
            f"- File limit reached: `{str(report.metadata.file_coverage.limit_reached).lower()}`",
            "",
            "### Selected Files",
            "",
            *(
                [f"- `{path}`" for path in report.metadata.file_coverage.selected_files]
                or ["- None"]
            ),
            "",
            "## Scan Metadata",
            "",
            f"- Mode: `{report.metadata.mode}`",
            f"- Repository revision: `{report.metadata.repository_revision or 'not available (not a Git repository)'}`",
            f"- Working tree dirty: `{str(report.metadata.working_tree_dirty).lower() if report.metadata.working_tree_dirty is not None else 'not available'}`",
            f"- Configuration SHA-256: `{report.metadata.config_sha256 or 'not available'}`",
            f"- Agent version: `{report.metadata.agent_version or 'not available'}`",
            f"- Scan duration: `{report.metadata.scan_duration_ms} ms`",
            f"- Review depth: `{report.metadata.review_depth}`",
            f"- Models: `{', '.join(report.metadata.models) or 'none (offline)'}`",
            f"- Tools: `{', '.join(report.metadata.tools)}`",
            f"- Graph: `{report.metadata.graph_nodes} nodes, {report.metadata.graph_edges} edges, "
            f"{report.metadata.graph_files_updated} files updated`",
            f"- Specialists: `{', '.join(report.metadata.selected_specialists) or 'none'}`",
            f"- LLM calls/cache hits: `{report.metadata.llm_calls}/{report.metadata.llm_cache_hits}`",
            f"- Tokens: `{report.metadata.input_tokens} input, {report.metadata.output_tokens} output, "
            f"{report.metadata.total_tokens} total`",
            f"- Tokens saved by cache: `{report.metadata.tokens_saved_by_cache}`",
            f"- Token budget exhausted: `{str(report.metadata.token_budget_exhausted).lower()}`",
            f"- LLM batch errors: `{len(report.metadata.llm_errors)}`",
            f"- LLM files reviewed: `{report.metadata.llm_files_reviewed}`",
            f"- LLM files skipped by budget: `{len(report.metadata.llm_files_skipped_budget)}`",
            f"- Generated: `{report.metadata.generated_at.isoformat()}`",
            "",
            "## Analyzer Status",
            "",
            "| Analyzer | Status | Findings | Duration | Detail |",
            "| --- | --- | ---: | ---: | --- |",
            *[
                f"| {run.name} | {run.status} | {run.findings} | {run.duration_ms} ms | "
                f"{_markdown_cell(run.detail)} |"
                for run in report.metadata.analyzer_runs
            ],
            "",
        ]
    )
    return "\n".join(lines)


def write_markdown(report: ReviewReport, path: Path) -> None:
    path.write_text(render_markdown(report), encoding="utf-8")


def _sarif_result(finding: Finding) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning"}.get(
        finding.severity.value, "note"
    )
    return {
        "ruleId": finding.id,
        "level": level,
        "message": {"text": f"{finding.title}: {finding.why_it_matters}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file},
                    "region": {"startLine": finding.line},
                }
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
        "properties": {
            "category": finding.category,
            "confidence": finding.confidence.value,
            "source": finding.source,
            "lifecycleState": finding.lifecycle_state,
        },
    }


def write_sarif(report: ReviewReport, path: Path) -> None:
    rules = [
        {
            "id": finding.id,
            "shortDescription": {"text": finding.title},
            "help": {"text": finding.recommendation},
            "properties": {"tags": [finding.category] + ([finding.cwe] if finding.cwe else [])},
        }
        for finding in report.findings
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Deep Code Review Agent",
                        "version": report.metadata.agent_version,
                        "informationUri": "https://github.com/openai/code-review-agent",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "mode": report.metadata.mode,
                            "repositoryRevision": report.metadata.repository_revision,
                            "configSha256": report.metadata.config_sha256,
                        },
                    }
                ],
                "results": [_sarif_result(finding) for finding in report.findings],
            }
        ],
    }
    path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
