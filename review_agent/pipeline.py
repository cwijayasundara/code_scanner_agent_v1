from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections import Counter
from pathlib import Path
from typing import Callable

from dotenv import load_dotenv

from . import __version__
from .agent import deduplicate, review_with_openai
from .analyzers import run_analyzers
from .codegraph import CodeGraph, GraphStats
from .config import AppConfig
from .lifecycle import FindingLifecycleStore, LifecycleSummary
from .models import Confidence, ReviewReport, ScanMetadata
from .repository import (
    collect_files,
    collect_files_with_coverage,
    collect_policies,
    repository_snapshot,
    validate_head,
)
from .verification import load_baseline, load_suppressions, verify_findings


def _apply_gate(report: ReviewReport, config: AppConfig) -> None:
    for finding in report.findings:
        eligible = (
            finding.severity in config.gate.fail_on
            and finding.state == "new"
            and not finding.suppressed
        )
        if config.gate.require_high_confidence:
            eligible = eligible and finding.confidence == Confidence.HIGH
        if not config.gate.allow_llm_only_blocking and finding.source.startswith("llm"):
            eligible = False
        finding.blocking = eligible
    report.gate_passed = not any(finding.blocking for finding in report.findings)


def run_review(
    repo: Path,
    config: AppConfig,
    *,
    base: str | None = None,
    head: str | None = None,
    use_llm: bool = True,
    progress: Callable[[str], None] | None = None,
    env_file: Path | None = None,
    review_depth: str = "standard",
) -> ReviewReport:
    started = time.monotonic()
    emit = progress or (lambda _: None)
    emit("Loading configuration and repository environment")
    if env_file is not None:
        resolved_env = env_file.resolve()
        if not resolved_env.is_file():
            raise FileNotFoundError(f"Environment file does not exist: {resolved_env}")
        load_dotenv(resolved_env, override=False)
    emit("Collecting source files and organization policies")
    validate_head(repo, head)
    files, file_coverage = collect_files_with_coverage(repo, config, base, head)
    policies = collect_policies(repo, config)
    emit(f"Collected {len(files)} source files and {len(policies)} policy documents")
    emit("Running deterministic analyzers and loading coverage evidence")
    analyzer_bundle = run_analyzers(repo, files, config)
    deterministic = analyzer_bundle.findings
    emit(
        f"Analyzers completed with {len(deterministic)} findings and "
        f"{len(analyzer_bundle.coverage)} coverage artifacts"
    )
    graph_stats = GraphStats(nodes=0, edges=0, files_updated=0)
    graph_context: dict[str, str] = {}
    if config.graph.enabled:
        emit("Updating incremental code graph")
        graph = CodeGraph(repo / config.graph.database)
        try:
            graph_files = files
            prune_missing = base is None
            if base and graph.is_empty():
                emit("Bootstrapping full repository graph before incremental diff review")
                graph_files = collect_files(repo, config)
                prune_missing = True
            graph_stats = graph.update(
                graph_files, analyzer_bundle.coverage, prune_missing=prune_missing
            )
            graph_context = {
                file.path: graph.context_for(file.path, config.graph.max_neighbors) for file in files
            }
        finally:
            graph.close()
        emit(
            f"Code graph ready: {graph_stats.nodes} nodes, {graph_stats.edges} edges, "
            f"{graph_stats.files_updated} files updated"
        )
    deep_review = (
        asyncio.run(
            review_with_openai(
                files,
                policies,
                config,
                repo,
                progress,
                graph_context=graph_context,
                deterministic_findings=deterministic,
                review_depth=review_depth,
            )
        )
        if use_llm
        else None
    )
    llm_findings = deep_review.findings if deep_review else []
    emit(f"Deep review completed with {len(llm_findings)} candidate findings")
    emit("Normalizing, deduplicating, and applying the CI gate")
    findings = deduplicate([*deterministic, *llm_findings])
    baseline = load_baseline(repo / config.gate.baseline_path)
    suppressions = load_suppressions(repo / config.gate.suppressions_path)
    externally_verified_locations = {
        (finding.file, finding.line)
        for finding in findings
        if finding.source == "tool:gitleaks"
    }
    findings, rejected, resolved = verify_findings(
        findings,
        files,
        analyzer_bundle.coverage,
        baseline,
        suppressions,
        externally_verified_locations,
    )
    revision, dirty = repository_snapshot(repo)
    lifecycle_summary = LifecycleSummary()
    lifecycle = FindingLifecycleStore(repo / config.gate.lifecycle_path)
    try:
        lifecycle_summary = lifecycle.reconcile(
            findings,
            revision=revision,
            complete_snapshot=base is None,
        )
    finally:
        lifecycle.close()
    counts = Counter(item.severity.value for item in findings)
    finding_label = "finding" if len(findings) == 1 else "findings"
    llm_executed = bool(deep_review and (deep_review.calls or deep_review.cache_hits))
    tool_names = [run.name for run in analyzer_bundle.runs if run.status == "completed"]
    if config.graph.enabled:
        tool_names.append("codegraph")
    if llm_executed:
        tool_names.append("deepagents")
    config_sha256 = hashlib.sha256(
        json.dumps(config.model_dump(mode="json"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    enabled_analyzer_evidence = [
        run.name for run in analyzer_bundle.runs if run.status == "completed"
    ]
    not_enabled = []
    if not config.analyzers.run_codeql:
        not_enabled.append("CodeQL (set analyzers.run_codeql: true)")
    if not config.analyzers.run_license_scan:
        not_enabled.append("license scanning (set analyzers.run_license_scan: true)")
    if not config.analyzers.runtime_commands:
        not_enabled.append("runtime profiling or benchmarks (configure analyzers.runtime_commands)")
    if not config.analyzers.run_semgrep:
        not_enabled.append("Semgrep (set analyzers.run_semgrep: true)")
    if not config.analyzers.run_gitleaks:
        not_enabled.append("dedicated secret scanning (set analyzers.run_gitleaks: true)")
    if not config.analyzers.run_osv:
        not_enabled.append("dependency vulnerability scanning (set analyzers.run_osv: true)")
    unavailable = [
        f"{run.name} ({run.status})"
        for run in analyzer_bundle.runs
        if run.status in {"failed", "unavailable"}
    ]
    report = ReviewReport(
        metadata=ScanMetadata(
            repository=str(repo.resolve()),
            mode="diff" if base else "full",
            base=base,
            head=head,
            models=[config.models.map_model, config.models.reduce_model] if llm_executed else [],
            tools=tool_names,
            files_reviewed=len(files),
            file_coverage=file_coverage,
            repository_revision=revision,
            working_tree_dirty=dirty,
            config_sha256=config_sha256,
            agent_version=__version__,
            scan_duration_ms=int((time.monotonic() - started) * 1000),
            analyzer_runs=analyzer_bundle.runs,
            graph_nodes=graph_stats.nodes,
            graph_edges=graph_stats.edges,
            graph_files_updated=graph_stats.files_updated,
            llm_calls=deep_review.calls if deep_review else 0,
            llm_cache_hits=deep_review.cache_hits if deep_review else 0,
            input_tokens=deep_review.input_tokens if deep_review else 0,
            output_tokens=deep_review.output_tokens if deep_review else 0,
            total_tokens=deep_review.total_tokens if deep_review else 0,
            tokens_saved_by_cache=deep_review.tokens_saved_by_cache if deep_review else 0,
            selected_specialists=deep_review.specialists if deep_review else [],
            token_budget_exhausted=deep_review.budget_exhausted if deep_review else False,
            llm_errors=deep_review.errors if deep_review else [],
            llm_files_reviewed=deep_review.files_reviewed if deep_review else 0,
            llm_files_skipped_budget=deep_review.files_skipped_budget if deep_review else [],
            review_depth=review_depth,
            findings_rejected=rejected,
            baseline_resolved=resolved,
            lifecycle_opened=lifecycle_summary.opened,
            lifecycle_reappeared=lifecycle_summary.reappeared,
            lifecycle_resolved=list(lifecycle_summary.resolved),
            measured_evidence=[
                "repository file manifest with selection and exclusion counts",
                "git diff file selection" if base else "configured full-scan file selection",
                *( [f"completed analyzer: {name}" for name in enabled_analyzer_evidence] ),
                *( ["measured coverage artifacts"] if analyzer_bundle.coverage else [] ),
                *( ["incremental code graph"] if config.graph.enabled else [] ),
            ],
            inferred_evidence=(
                [
                    label
                    for specialist, label in {
                        "correctness-reviewer": "LLM correctness and code-quality review",
                        "test-reviewer": "LLM test-gap review (not measured coverage)",
                        "security-reviewer": "LLM security review",
                        "agentic-risk-reviewer": "LLM agentic-risk review",
                        "performance-reviewer": "LLM performance review (not profiling)",
                        "policy-reviewer": "LLM organization-policy review",
                    }.items()
                    if deep_review and specialist in deep_review.specialists
                ]
                if llm_executed
                else []
            ),
            not_enabled_evidence=not_enabled,
            unavailable_evidence=unavailable,
        ),
        findings=findings,
        summary=(
            f"Reviewed {len(files)} files and identified {len(findings)} {finding_label}: "
            f"{counts['critical']} critical, {counts['high']} high, "
            f"{counts['medium']} medium, and {counts['low']} low."
        ),
    )
    _apply_gate(report, config)
    emit("Review complete")
    return report
