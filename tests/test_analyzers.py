import json
from pathlib import Path

import review_agent.analyzers as analyzers
from review_agent.analyzers import (
    _codeql_analyze_command,
    _codeql_create_command,
    _command_run,
    _parse_licenses,
    _parse_semgrep,
    _run_ephemeral_codeql,
    run_analyzers,
)
from review_agent.config import AppConfig
from review_agent.models import AnalyzerRun, FileEvidence


def test_ingests_sarif_and_cobertura(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('ok')\n")
    reports = tmp_path / "reports"
    reports.mkdir()
    sarif = {
        "runs": [
            {
                "tool": {"driver": {"name": "ExampleSAST"}},
                "results": [
                    {
                        "ruleId": "EX-1",
                        "level": "error",
                        "message": {"text": "Example defect"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ]
    }
    (reports / "external.sarif").write_text(json.dumps(sarif))
    (tmp_path / "coverage.xml").write_text(
        '<coverage><packages><package><classes><class filename="app.py">'
        '<lines><line number="1" hits="0"/></lines></class></classes></package></packages></coverage>'
    )
    files = [FileEvidence(path="app.py", language="python", size_bytes=12, content="print('ok')")]

    bundle = run_analyzers(tmp_path, files, AppConfig())

    assert any(item.source == "sarif:ExampleSAST" for item in bundle.findings)
    assert bundle.coverage[0].missing_lines["app.py"] == {1}


def test_semgrep_output_is_normalized(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("eval(value)\n")  # review-agent: ignore - fixture
    payload = {
        "results": [
            {
                "check_id": "python.eval",
                "path": "app.py",
                "start": {"line": 1},
                "extra": {"message": "Avoid eval", "severity": "ERROR"},
            }
        ]
    }
    findings = _parse_semgrep(payload, tmp_path)
    assert findings[0].source == "tool:semgrep"
    assert findings[0].file == "app.py"


def test_license_report_enforces_configured_policy(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname = 'fixture'\n")
    findings = _parse_licenses(
        [{"Name": "copyleft-package", "Version": "1.0", "License": "GPL-3.0-only"}],
        tmp_path,
        {"GPL-3.0"},
    )

    assert findings[0].category == "license"
    assert findings[0].file == "pyproject.toml"
    assert findings[0].policy_reference == "denied license: GPL-3.0"


def test_runtime_command_records_successful_benchmark_evidence(tmp_path: Path) -> None:
    run = _command_run("runtime:1", ["true"], tmp_path)

    assert run.status == "completed"


def test_codeql_commands_build_an_ephemeral_database_and_sarif_plan(tmp_path: Path) -> None:
    database = tmp_path / "database"
    output = tmp_path / "result.sarif"

    create = _codeql_create_command(tmp_path, database, "python", ["uv", "run", "pytest"])
    analyze = _codeql_analyze_command(database, output, ["codeql/python-queries"])

    assert create[:4] == ["codeql", "database", "create", str(database)]
    assert "--language=python" in create
    assert "--command=uv run pytest" in create
    assert analyze[1:3] == ["database", "analyze"]
    assert f"--output={output}" in analyze


def test_ephemeral_codeql_cleans_up_its_database(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "app.py").write_text("print('ok')\n")
    created_databases: list[Path] = []

    def fake_command(name: str, command: list[str], repo: Path) -> AnalyzerRun:
        if name.endswith(":create"):
            created_databases.append(Path(command[3]))
        if name.endswith(":analyze"):
            output = next(Path(arg.removeprefix("--output=")) for arg in command if arg.startswith("--output="))
            output.write_text('{"runs": []}')
        return AnalyzerRun(name=name, status="completed")

    monkeypatch.setattr(analyzers.shutil, "which", lambda _: "/usr/bin/codeql")
    monkeypatch.setattr(analyzers, "_command_run", fake_command)
    config = AppConfig()
    config.analyzers.run_codeql = True
    runs, findings = _run_ephemeral_codeql(
        tmp_path,
        [FileEvidence(path="app.py", language="python", size_bytes=12, content="print('ok')")],
        config,
    )

    assert [run.status for run in runs] == ["completed", "completed"]
    assert findings == []
    assert created_databases
    assert all(not path.exists() for path in created_databases)
