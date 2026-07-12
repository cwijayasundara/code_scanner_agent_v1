from __future__ import annotations

import json
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from .config import AppConfig
from .models import (
    AnalyzerBundle,
    AnalyzerRun,
    Confidence,
    CoverageData,
    Finding,
    Severity,
)
from .scanners import scan_files


def _severity(value: str | None) -> Severity:
    normalized = (value or "warning").lower()
    return {
        "error": Severity.HIGH,
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "warning": Severity.MEDIUM,
        "medium": Severity.MEDIUM,
        "note": Severity.LOW,
        "low": Severity.LOW,
        "info": Severity.INFO,
    }.get(normalized, Severity.MEDIUM)


def _read_sarif(path: Path, repo: Path) -> list[Finding]:
    data = json.loads(path.read_text(encoding="utf-8"))
    findings: list[Finding] = []
    for run in data.get("runs", []):
        tool = run.get("tool", {}).get("driver", {}).get("name", "sarif")
        for index, result in enumerate(run.get("results", []), start=1):
            locations = result.get("locations") or []
            if not locations:
                continue
            physical = locations[0].get("physicalLocation", {})
            uri = physical.get("artifactLocation", {}).get("uri", "")
            try:
                relative = Path(uri).as_posix().lstrip("/")
                resolved = (repo / relative).resolve()
                resolved.relative_to(repo.resolve())
            except (OSError, ValueError):
                continue
            if not resolved.is_file():
                continue
            line = physical.get("region", {}).get("startLine", 1)
            message = result.get("message", {}).get("text", "Static analysis finding")
            rule_id = result.get("ruleId", f"result-{index}")
            findings.append(
                Finding(
                    id=f"{tool}-{rule_id}-{index}",
                    category="static-analysis",
                    severity=_severity(result.get("level")),
                    confidence=Confidence.HIGH,
                    title=message.splitlines()[0][:160],
                    file=relative,
                    line=max(1, int(line)),
                    evidence=[f"{tool} rule {rule_id}"],
                    why_it_matters=message,
                    recommendation="Follow the referenced static-analysis rule guidance.",
                    source=f"sarif:{tool}",
                )
            )
    return findings


def _read_cobertura(path: Path, repo: Path) -> CoverageData:
    root = ET.parse(path).getroot()
    rates: dict[str, float] = {}
    covered: dict[str, set[int]] = {}
    missing: dict[str, set[int]] = {}
    for class_node in root.findall(".//class"):
        filename = class_node.attrib.get("filename", "")
        relative = Path(filename).as_posix().lstrip("/")
        if not relative or not (repo / relative).is_file():
            continue
        hits = {
            int(line.attrib["number"]): int(line.attrib.get("hits", "0"))
            for line in class_node.findall("./lines/line")
        }
        if not hits:
            continue
        covered[relative] = {line for line, count in hits.items() if count > 0}
        missing[relative] = {line for line, count in hits.items() if count == 0}
        rates[relative] = len(covered[relative]) / len(hits)
    return CoverageData(
        source=path.relative_to(repo).as_posix(),
        line_rates=rates,
        covered_lines=covered,
        missing_lines=missing,
    )


def _read_lcov(path: Path, repo: Path) -> CoverageData:
    rates: dict[str, float] = {}
    covered: dict[str, set[int]] = {}
    missing: dict[str, set[int]] = {}
    current: str | None = None
    hits: dict[int, int] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.startswith("SF:"):
            candidate = Path(raw[3:])
            try:
                relative = candidate.resolve().relative_to(repo.resolve()).as_posix()
            except ValueError:
                relative = candidate.as_posix().lstrip("/")
            current, hits = relative, {}
        elif raw.startswith("DA:") and current:
            line, count, *_ = raw[3:].split(",")
            hits[int(line)] = int(count)
        elif raw == "end_of_record" and current and hits:
            covered[current] = {line for line, count in hits.items() if count > 0}
            missing[current] = {line for line, count in hits.items() if count == 0}
            rates[current] = len(covered[current]) / len(hits)
            current = None
    return CoverageData(
        source=path.relative_to(repo).as_posix(),
        line_rates=rates,
        covered_lines=covered,
        missing_lines=missing,
    )


def _external_run(name: str, command: list[str], repo: Path) -> tuple[AnalyzerRun, object | None]:
    started = time.monotonic()
    executable = command[0]
    if shutil.which(executable) is None:
        return AnalyzerRun(name=name, status="unavailable", detail=f"{executable} not installed"), None
    result = subprocess.run(command, cwd=repo, capture_output=True, text=True, check=False)
    status = "completed" if result.returncode in {0, 1} else "failed"
    detail = None if status == "completed" else result.stderr[-500:]
    payload: object | None = None
    if status == "completed" and result.stdout.strip():
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError:
            status, detail = "failed", "tool did not return valid JSON"
    return (
        AnalyzerRun(
            name=name,
            status=status,
            duration_ms=int((time.monotonic() - started) * 1000),
            detail=detail,
        ),
        payload,
    )


def _tool_finding(
    *, name: str, rule: str, message: str, file: str, line: int, severity: str | None = None
) -> Finding:
    return Finding(
        id=f"{name}-{rule}-{file}-{line}",
        category=(
            "dependency"
            if name == "osv-scanner"
            else "secrets"
            if name == "gitleaks"
            else "static-analysis"
        ),
        severity=_severity(severity),
        confidence=Confidence.HIGH,
        title=message.splitlines()[0][:160],
        file=file,
        line=max(1, line),
        evidence=[f"{name} rule {rule}"],
        why_it_matters=message,
        recommendation=f"Review and remediate {rule} using {name} guidance.",
        source=f"tool:{name}",
    )


def _parse_semgrep(payload: object, repo: Path) -> list[Finding]:
    if not isinstance(payload, dict):
        return []
    findings = []
    for item in payload.get("results", []):
        file = Path(item.get("path", "")).as_posix().lstrip("/")
        if not file or not (repo / file).is_file():
            continue
        extra = item.get("extra", {})
        findings.append(
            _tool_finding(
                name="semgrep",
                rule=item.get("check_id", "unknown"),
                message=extra.get("message", "Semgrep finding"),
                file=file,
                line=int(item.get("start", {}).get("line", 1)),
                severity=extra.get("severity"),
            )
        )
    return findings


def _parse_gitleaks(payload: object, repo: Path) -> list[Finding]:
    if not isinstance(payload, list):
        return []
    findings = []
    for item in payload:
        file = Path(item.get("File", "")).as_posix().lstrip("/")
        if not file or not (repo / file).is_file():
            continue
        findings.append(
            _tool_finding(
                name="gitleaks",
                rule=item.get("RuleID", "secret"),
                message=item.get("Description", "Potential secret detected"),
                file=file,
                line=int(item.get("StartLine", 1)),
                severity="critical",
            )
        )
    return findings


def _parse_osv(payload: object, repo: Path) -> list[Finding]:
    if not isinstance(payload, dict):
        return []
    findings = []
    for result in payload.get("results", []):
        source_path = result.get("source", {}).get("path", "")
        file = Path(source_path).as_posix().lstrip("/")
        if not file or not (repo / file).is_file():
            continue
        for package in result.get("packages", []):
            package_name = package.get("package", {}).get("name", "dependency")
            for vulnerability in package.get("vulnerabilities", []):
                vuln_id = vulnerability.get("id", "OSV")
                findings.append(
                    _tool_finding(
                        name="osv-scanner",
                        rule=vuln_id,
                        message=f"{package_name} is affected by {vuln_id}",
                        file=file,
                        line=1,
                        severity="high",
                    )
                )
    return findings


def run_analyzers(repo: Path, files, config: AppConfig) -> AnalyzerBundle:
    bundle = AnalyzerBundle()
    started = time.monotonic()
    builtin = scan_files(files)
    bundle.findings.extend(builtin)
    bundle.runs.append(
        AnalyzerRun(
            name="builtin-static",
            status="completed",
            findings=len(builtin),
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    )

    seen_paths: set[Path] = set()
    for pattern in config.analyzers.sarif_paths:
        for path in repo.glob(pattern):
            if not path.is_file() or path in seen_paths or path.name == "review-agent.sarif":
                continue
            seen_paths.add(path)
            start = time.monotonic()
            try:
                findings = _read_sarif(path, repo)
                bundle.findings.extend(findings)
                bundle.runs.append(
                    AnalyzerRun(
                        name=f"sarif:{path.relative_to(repo)}",
                        status="completed",
                        findings=len(findings),
                        duration_ms=int((time.monotonic() - start) * 1000),
                    )
                )
            except (OSError, ValueError, json.JSONDecodeError) as error:
                bundle.runs.append(
                    AnalyzerRun(name=f"sarif:{path.relative_to(repo)}", status="failed", detail=str(error))
                )

    for pattern in config.analyzers.coverage_paths:
        for path in repo.glob(pattern):
            if not path.is_file():
                continue
            try:
                coverage = _read_lcov(path, repo) if path.name.endswith("lcov.info") else _read_cobertura(path, repo)
                bundle.coverage.append(coverage)
                bundle.runs.append(
                    AnalyzerRun(name=f"coverage:{path.relative_to(repo)}", status="completed")
                )
            except (OSError, ValueError, ET.ParseError) as error:
                bundle.runs.append(
                    AnalyzerRun(name=f"coverage:{path.relative_to(repo)}", status="failed", detail=str(error))
                )

    optional = [
        (
            config.analyzers.run_semgrep,
            "semgrep",
            ["semgrep", "scan", "--config", "auto", "--json", "--quiet", "."],
            _parse_semgrep,
        ),
        (
            config.analyzers.run_gitleaks,
            "gitleaks",
            [
                "gitleaks",
                "detect",
                "--no-git",
                "--no-banner",
                "--redact",
                "--report-format",
                "json",
                "--report-path",
                "-",
            ],
            _parse_gitleaks,
        ),
        (
            config.analyzers.run_osv,
            "osv-scanner",
            ["osv-scanner", "scan", "source", "--format", "json", "."],
            _parse_osv,
        ),
    ]
    for enabled, name, command, parser in optional:
        if not enabled:
            bundle.runs.append(AnalyzerRun(name=name, status="disabled", detail="not enabled in configuration"))
            continue
        run, payload = _external_run(name, command, repo)
        findings = parser(payload, repo) if payload is not None else []
        run.findings = len(findings)
        bundle.findings.extend(findings)
        bundle.runs.append(run)
    return bundle
