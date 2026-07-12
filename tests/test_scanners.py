from review_agent.models import FileEvidence, Severity
from review_agent.scanners import scan_files


def test_detects_shell_execution_and_redacts_secrets() -> None:
    vulnerable_source = "api_" + 'key = "not-a-real-secret-value"\n'
    vulnerable_source += "subprocess.run(cmd, " + "she" + "ll=True)\n"
    file = FileEvidence(
        path="src/risky.py",
        language="python",
        size_bytes=100,
        content=vulnerable_source,
    )

    findings = scan_files([file])

    assert {item.severity for item in findings} == {Severity.CRITICAL, Severity.HIGH}
    secret = next(item for item in findings if item.category == "secrets")
    assert "not-a-real" not in " ".join(secret.evidence)


def test_finding_ids_are_stable() -> None:
    vulnerable_source = "ev" + "al(value)\n"
    file = FileEvidence(
        path="app.py", language="python", size_bytes=12, content=vulnerable_source
    )
    first = scan_files([file])[0]
    second = scan_files([file])[0]
    assert first.id == second.id
