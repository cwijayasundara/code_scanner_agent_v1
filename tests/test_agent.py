import asyncio
from pathlib import Path

from langgraph.graph.state import CompiledStateGraph

from review_agent.agent import (
    _files_within_budget,
    _cache_key,
    DeepReviewResult,
    build_deep_review_agent,
    create_models,
    review_with_openai,
    select_specialists,
)
from review_agent.config import AppConfig
from review_agent.models import FileEvidence


def test_models_are_created_through_langchain(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    map_model, reduce_model = create_models(AppConfig())
    assert map_model._llm_type == "openai-chat"
    assert reduce_model._llm_type == "openai-chat"


def test_deep_agent_graph_compiles(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    agent = build_deep_review_agent(AppConfig(), tmp_path)
    assert isinstance(agent, CompiledStateGraph)


def test_specialists_are_selected_from_path_risk() -> None:
    files = [
        FileEvidence(
            path=".github/workflows/review.yml", language="yaml", size_bytes=10, content="jobs: {}"
        )
    ]
    selected = select_specialists(files, [])
    assert "security-reviewer" in selected
    assert "performance-reviewer" not in selected


def test_token_budget_prefers_changed_files() -> None:
    unchanged = FileEvidence(
        path="old.py", language="python", size_bytes=100, content="x" * 100, changed=False
    )
    changed = FileEvidence(
        path="new.py", language="python", size_bytes=100, content="x" * 100, changed=True
    )
    selected, skipped = _files_within_budget([unchanged, changed], {}, 2, 60)
    assert [item.path for item in selected] == ["new.py"]
    assert skipped == ["old.py"]


def test_cache_hit_reports_saved_not_current_tokens(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    config = AppConfig()
    file = FileEvidence(path="app.py", language="python", size_bytes=1, content="x = 1")
    specialists = select_specialists([file], [], config.models.max_specialists)
    key = _cache_key([file], [], {}, config, specialists)
    cache = tmp_path / config.models.cache_directory / f"{key}.json"
    cache.parent.mkdir(parents=True)
    cache.write_text(
        DeepReviewResult(total_tokens=100, input_tokens=80, output_tokens=20, calls=1).model_dump_json()
    )

    result = asyncio.run(review_with_openai([file], [], config, tmp_path, graph_context={}))

    assert result.calls == 0
    assert result.total_tokens == 0
    assert result.tokens_saved_by_cache == 100
    assert result.cache_hits == 1
