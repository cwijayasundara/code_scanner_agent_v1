from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable

from .models import Confidence, FileEvidence, Finding, Severity


Rule = tuple[re.Pattern[str], str, str, Severity, str, str, str | None]

RULES: list[Rule] = [
    (
        re.compile(r"\b(?:eval|exec)\s*\("),
        "security",
        "Dynamic code execution",
        Severity.HIGH,
        "Untrusted input reaching dynamic execution can lead to arbitrary code execution.",
        "Remove dynamic execution or constrain input with an explicit allowlist.",
        "CWE-95",
    ),
    (
        re.compile(r"subprocess\.(?:run|Popen|call)\([^\n]*shell\s*=\s*True"),
        "security",
        "Shell command execution enabled",
        Severity.HIGH,
        "Shell parsing can turn data into executable syntax.",
        "Pass an argument list with shell disabled and validate all external input.",
        "CWE-78",
    ),
    (
        re.compile(r"(?:password|passwd|api[_-]?key|secret|token)\s*=\s*['\"][^'\"]{8,}['\"]", re.I),
        "secrets",
        "Potential hardcoded credential",
        Severity.CRITICAL,
        "Credentials committed to source can be recovered from repository history.",
        "Revoke the credential and load its replacement from an approved secret store.",
        "CWE-798",
    ),
    (
        re.compile(r"requests\.(?:get|post|put|delete|patch)\([^\n]*verify\s*=\s*False"),
        "security",
        "TLS certificate verification disabled",
        Severity.HIGH,
        "Disabling certificate validation permits machine-in-the-middle attacks.",
        "Enable verification and configure a trusted CA bundle if required.",
        "CWE-295",
    ),
    (
        re.compile(r"\bTODO\b|\bFIXME\b"),
        "maintainability",
        "Unresolved implementation marker",
        Severity.LOW,
        "Incomplete work can hide missing behavior in a production path.",
        "Resolve the marker or link it to a tracked issue with explicit acceptance.",
        None,
    ),
]


def _finding_id(file: str, line: int, title: str) -> str:
    digest = hashlib.sha256(f"{file}:{line}:{title}".encode()).hexdigest()[:10].upper()
    return f"CRA-{digest}"


def scan_files(files: Iterable[FileEvidence]) -> list[Finding]:
    findings: list[Finding] = []
    for file in files:
        if file.content is None:
            continue
        for line_number, line in enumerate(file.content.splitlines(), start=1):
            if "review-agent: ignore" in line:
                continue
            for pattern, category, title, severity, impact, recommendation, cwe in RULES:
                if not pattern.search(line):
                    continue
                evidence = line.strip()
                if category == "secrets":
                    evidence = "Potential credential assignment redacted"
                findings.append(
                    Finding(
                        id=_finding_id(file.path, line_number, title),
                        category=category,
                        severity=severity,
                        confidence=Confidence.HIGH,
                        title=title,
                        file=file.path,
                        line=line_number,
                        evidence=[evidence[:240]],
                        why_it_matters=impact,
                        recommendation=recommendation,
                        blocking=severity in {Severity.CRITICAL, Severity.HIGH},
                        source="builtin-static",
                        cwe=cwe,
                    )
                )
    return findings
