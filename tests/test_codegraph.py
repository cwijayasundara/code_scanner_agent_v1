from pathlib import Path

from review_agent.codegraph import CodeGraph
from review_agent.models import CoverageData, FileEvidence


def test_incremental_graph_extracts_symbols_and_coverage(tmp_path: Path) -> None:
    graph = CodeGraph(tmp_path / "graph.sqlite")
    source = "import json\n\ndef test_value():\n    return json.dumps({})\n"
    files = [
        FileEvidence(path="test_app.py", language="python", size_bytes=len(source), content=source)
    ]
    coverage = [
        CoverageData(
            source="coverage.xml",
            missing_lines={"test_app.py": {4}},
            covered_lines={"test_app.py": {1, 3}},
        )
    ]

    first = graph.update(files, coverage)
    second = graph.update(files, coverage)
    context = graph.context_for("test_app.py", 20)
    graph.close()

    assert first.files_updated == 1
    assert second.files_updated == 0
    assert "test test_value@3" in context
    assert "Measured uncovered lines: 4" in context


def test_partial_update_does_not_prune_unchanged_files(tmp_path: Path) -> None:
    graph = CodeGraph(tmp_path / "graph.sqlite")
    first = FileEvidence(path="a.py", language="python", size_bytes=1, content="a = 1")
    second = FileEvidence(path="b.py", language="python", size_bytes=1, content="b = 1")
    graph.update([first, second], [])
    stats = graph.update([first], [], prune_missing=False)
    graph.close()
    assert stats.nodes == 2


def test_typescript_symbols_are_extracted(tmp_path: Path) -> None:
    graph = CodeGraph(tmp_path / "graph.sqlite")
    source = "export interface User {}\nexport function loadUser() {}\n"
    file = FileEvidence(path="user.ts", language="typescript", size_bytes=len(source), content=source)
    graph.update([file], [])
    context = graph.context_for("user.ts", 20)
    graph.close()
    assert "interface User@1" in context
    assert "function loadUser@2" in context
