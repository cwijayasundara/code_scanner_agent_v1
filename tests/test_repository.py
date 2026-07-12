from pathlib import Path

from review_agent.config import AppConfig
from review_agent.repository import collect_files, collect_files_with_coverage, collect_policies
from review_agent.repository import RepositoryError, changed_files


def test_collects_source_and_policies(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('ok')\n")
    (tmp_path / ".review-agent" / "policies").mkdir(parents=True)
    policy = tmp_path / ".review-agent" / "policies" / "testing.md"
    policy.write_text("# Testing\n")

    files = collect_files(tmp_path, AppConfig())
    policies = collect_policies(tmp_path, AppConfig())

    assert [item.path for item in files] == ["src/app.py"]
    assert [item.path for item in policies] == [".review-agent/policies/testing.md"]


def test_include_patterns_and_sensitive_paths_are_enforced(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "other").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('ok')\n")
    (tmp_path / "other" / "skip.py").write_text("print('skip')\n")
    (tmp_path / "src" / "private.key").write_text("secret")
    config = AppConfig.model_validate({"scan": {"include": ["src/**"]}})

    files = collect_files(tmp_path, config)

    assert [item.path for item in files] == ["src/app.py"]


def test_file_coverage_records_exclusions(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('ok')\n")
    (tmp_path / "notes.md").write_text("notes\n")
    (tmp_path / ".env").write_text("secret\n")

    files, coverage = collect_files_with_coverage(tmp_path, AppConfig())

    assert [item.path for item in files] == ["app.py"]
    assert coverage.selected == 1
    assert coverage.unsupported == 1
    assert coverage.excluded == 1


def test_policy_symlinks_are_rejected(tmp_path: Path) -> None:
    policy_dir = tmp_path / ".review-agent" / "policies"
    policy_dir.mkdir(parents=True)
    outside = tmp_path.parent / "outside-policy.md"
    outside.write_text("secret")
    (policy_dir / "linked.md").symlink_to(outside)

    assert collect_policies(tmp_path, AppConfig()) == []


def test_failed_diff_is_an_error(tmp_path: Path) -> None:
    try:
        changed_files(tmp_path, "missing-base", "HEAD")
    except RepositoryError as error:
        assert "Unable to calculate git diff" in str(error)
    else:
        raise AssertionError("expected RepositoryError")
