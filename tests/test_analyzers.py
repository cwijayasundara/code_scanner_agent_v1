import json
from pathlib import Path

from review_agent.analyzers import _parse_semgrep, run_analyzers
from review_agent.config import AppConfig
from review_agent.models import FileEvidence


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
