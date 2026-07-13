from __future__ import annotations

import json
import shlex
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Sequence

from .config import AppConfig
from .models import (
    AnalyzerBundle,
    AnalyzerRun,
    Confidence,
    CoverageData,
    FileEvidence,
    Finding,
    Severity,
)
from .scanners import scan_files


CODEQL_LANGUAGE_IDS = {
    "csharp": "csharp",
    "go": "go",
    "java": "java-kotlin",
    "javascript": "javascript-typescript",
    "python": "python",
    "ruby": "ruby",
    "rust": "rust",
}
CODEQL_QUERY_PACKS = {
    "csharp": "codeql/csharp-queries",
    "go": "codeql/go-queries",
    "java-kotlin": "codeql/java-queries",
    "javascript-typescript": "codeql/javascript-queries",
    "python": "codeql/python-queries",
    "ruby": "codeql/ruby-queries",
    "rust": "codeql/rust-queries",
}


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


def _command_run(name: str, command: list[str], repo: Path) -> AnalyzerRun:
    """Run a trusted configuration command whose successful execution is evidence itself."""
    started = time.monotonic()
    if not command:
        return AnalyzerRun(name=name, status="failed", detail="command is not configured")
    if shutil.which(command[0]) is None:
        return AnalyzerRun(name=name, status="unavailable", detail=f"{command[0]} not installed")
    result = subprocess.run(command, cwd=repo, capture_output=True, text=True, check=False)
    status = "completed" if result.returncode == 0 else "failed"
    detail = None if status == "completed" else (result.stderr or result.stdout)[-500:]
    return AnalyzerRun(
        name=name,
        status=status,
        duration_ms=int((time.monotonic() - started) * 1000),
        detail=detail,
    )


def _repo_path(repo: Path, configured: str) -> Path:
    candidate = Path(configured)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError("configured path must be relative to the repository root")
    path = (repo / candidate).resolve()
    path.relative_to(repo.resolve())
    return path


def _dependency_manifest(repo: Path) -> str:
    for name in ("pyproject.toml", "package.json", "go.mod", "Cargo.toml", "pom.xml"):
        if (repo / name).is_file():
            return name
    return "LICENSE"


def _parse_licenses(payload: object, repo: Path, denied: set[str]) -> list[Finding]:
    if not isinstance(payload, list) or not denied:
        return []
    findings: list[Finding] = []
    manifest = _dependency_manifest(repo)
    for item in payload:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or item.get("name") or "dependency")
        version = str(item.get("Version") or item.get("version") or "unknown")
        license_name = str(item.get("License") or item.get("license") or "Unknown")
        normalized = license_name.casefold()
        matched = next((license_id for license_id in denied if license_id.casefold() in normalized), None)
        if not matched:
            continue
        findings.append(
            Finding(
                id=f"license-{name}-{version}",
                category="license",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title=f"Disallowed license {matched} in {name}",
                file=manifest,
                line=1,
                evidence=[f"{name} {version} reports license: {license_name}"],
                why_it_matters="The dependency license violates the configured organization policy.",
                recommendation="Replace the dependency, obtain an approved exception, or update policy.",
                source="tool:license",
                policy_reference=f"denied license: {matched}",
            )
        )
    return findings


def _codeql_languages(files: Sequence[FileEvidence], configured: Sequence[str]) -> list[str]:
    if configured:
        unsupported = sorted(set(configured) - set(CODEQL_QUERY_PACKS))
        if unsupported:
            raise ValueError(f"unsupported CodeQL language identifiers: {', '.join(unsupported)}")
        return sorted(set(configured))
    return sorted({CODEQL_LANGUAGE_IDS[file.language] for file in files if file.language in CODEQL_LANGUAGE_IDS})


def _codeql_create_command(
    repo: Path, database: Path, language: str, build_command: Sequence[str]
) -> list[str]:
    command = [
        "codeql",
        "database",
        "create",
        str(database),
        f"--language={language}",
        f"--source-root={repo}",
    ]
    if build_command:
        command.append(f"--command={shlex.join(build_command)}")
    return command


def _codeql_analyze_command(database: Path, output: Path, queries: Sequence[str]) -> list[str]:
    return [
        "codeql",
        "database",
        "analyze",
        str(database),
        *queries,
        "--format=sarif-latest",
        f"--output={output}",
    ]


def _run_ephemeral_codeql(
    repo: Path, files: Sequence[FileEvidence], config: AppConfig
) -> tuple[list[AnalyzerRun], list[Finding]]:
    if shutil.which("codeql") is None:
        return [AnalyzerRun(name="codeql", status="unavailable", detail="codeql not installed")], []
    try:
        languages = _codeql_languages(files, config.analyzers.codeql_languages)
    except ValueError as error:
        return [AnalyzerRun(name="codeql", status="failed", detail=str(error))], []
    if not languages:
        return [AnalyzerRun(name="codeql", status="failed", detail="no supported source language found")], []

    runs: list[AnalyzerRun] = []
    findings: list[Finding] = []
    with tempfile.TemporaryDirectory(prefix="review-agent-codeql-") as temp_dir:
        workspace = Path(temp_dir)
        for language in languages:
            database = workspace / "databases" / language
            output = workspace / f"{language}.sarif"
            database.parent.mkdir(parents=True, exist_ok=True)
            create_run = _command_run(
                f"codeql:{language}:create",
                _codeql_create_command(repo, database, language, config.analyzers.codeql_build_command),
                repo,
            )
            runs.append(create_run)
            if create_run.status != "completed":
                continue
            queries = config.analyzers.codeql_queries or [CODEQL_QUERY_PACKS[language]]
            analyze_run = _command_run(
                f"codeql:{language}:analyze",
                _codeql_analyze_command(database, output, queries),
                repo,
            )
            if analyze_run.status == "completed":
                try:
                    language_findings = _read_sarif(output, repo)
                except (OSError, ValueError, json.JSONDecodeError) as error:
                    analyze_run.status = "failed"
                    analyze_run.detail = str(error)
                else:
                    analyze_run.findings = len(language_findings)
                    findings.extend(language_findings)
            runs.append(analyze_run)
    return runs, findings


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
    if not config.analyzers.run_codeql:
        bundle.runs.append(
            AnalyzerRun(name="codeql", status="disabled", detail="not enabled in configuration")
        )
    elif config.analyzers.codeql_mode == "ephemeral":
        codeql_runs, codeql_findings = _run_ephemeral_codeql(repo, files, config)
        bundle.runs.extend(codeql_runs)
        bundle.findings.extend(codeql_findings)
    elif not config.analyzers.codeql_database:
        bundle.runs.append(
            AnalyzerRun(
                name="codeql",
                status="failed",
                detail="codeql_database must be configured when codeql_mode is prebuilt",
            )
        )
    else:
        try:
            database = _repo_path(repo, config.analyzers.codeql_database)
            output = _repo_path(repo, config.analyzers.codeql_output)
            output.parent.mkdir(parents=True, exist_ok=True)
            if not config.analyzers.codeql_queries:
                raise ValueError("codeql_queries must be configured when codeql_mode is prebuilt")
            command = _codeql_analyze_command(database, output, config.analyzers.codeql_queries)
            run = _command_run("codeql", command, repo)
            if run.status == "completed":
                findings = _read_sarif(output, repo)
                run.findings = len(findings)
                bundle.findings.extend(findings)
                seen_paths.add(output)
            bundle.runs.append(run)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            bundle.runs.append(AnalyzerRun(name="codeql", status="failed", detail=str(error)))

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

    if not config.analyzers.run_license_scan:
        bundle.runs.append(
            AnalyzerRun(name="license", status="disabled", detail="not enabled in configuration")
        )
    else:
        run, payload = _external_run("license", config.analyzers.license_command, repo)
        findings = _parse_licenses(payload, repo, set(config.analyzers.denied_licenses))
        run.findings = len(findings)
        bundle.findings.extend(findings)
        bundle.runs.append(run)

    for index, command in enumerate(config.analyzers.runtime_commands, start=1):
        bundle.runs.append(_command_run(f"runtime:{index}", command, repo))
    return bundle
