from __future__ import annotations

import fnmatch
import subprocess
from pathlib import Path

from .config import AppConfig
from .models import FileEvidence, PolicyDocument
from .models import FileCoverage


LANGUAGES = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".tf": "terraform",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".sh": "shell",
}


class RepositoryError(RuntimeError):
    """Raised when the requested repository snapshot cannot be constructed safely."""


def _git(repo: Path, *args: str) -> str | None:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=False
    )
    return result.stdout if result.returncode == 0 else None


def changed_files(repo: Path, base: str | None, head: str | None) -> set[str]:
    if not base:
        return set()
    output = _git(repo, "diff", "--name-only", "--diff-filter=ACMRT", base, head or "HEAD")
    if output is None:
        raise RepositoryError(f"Unable to calculate git diff {base}..{head or 'HEAD'}")
    return {line for line in output.splitlines() if line}


def validate_head(repo: Path, head: str | None) -> None:
    if not head or head == "HEAD":
        return
    requested = _git(repo, "rev-parse", head)
    current = _git(repo, "rev-parse", "HEAD")
    if requested is None or current is None or requested.strip() != current.strip():
        raise RepositoryError(
            f"Requested head {head} is not the checked-out revision; refusing to review mismatched content"
        )


def _matches(relative: str, patterns: list[str]) -> bool:
    return any(
        fnmatch.fnmatch(relative, pattern)
        or (pattern.startswith("**/") and fnmatch.fnmatch(relative, pattern[3:]))
        for pattern in patterns
    )


def _safe_repo_file(repo: Path, path: Path) -> bool:
    if path.is_symlink():
        return False
    try:
        path.resolve().relative_to(repo.resolve())
    except (OSError, ValueError):
        return False
    return path.is_file()


def repository_snapshot(repo: Path) -> tuple[str | None, bool | None]:
    """Return the checked-out revision and dirty state when Git metadata is available."""
    revision = _git(repo, "rev-parse", "HEAD")
    if revision is None:
        return None, None
    status = _git(repo, "status", "--porcelain")
    return revision.strip(), None if status is None else bool(status.strip())


def collect_files(
    repo: Path, config: AppConfig, base: str | None = None, head: str | None = None
) -> list[FileEvidence]:
    return collect_files_with_coverage(repo, config, base, head)[0]


def collect_files_with_coverage(
    repo: Path, config: AppConfig, base: str | None = None, head: str | None = None
) -> tuple[list[FileEvidence], FileCoverage]:
    changed = changed_files(repo, base, head)
    candidates = changed if base else None
    files: list[FileEvidence] = []
    coverage = FileCoverage()
    for path in repo.rglob("*"):
        if path.is_symlink():
            coverage.discovered += 1
            coverage.symlinks += 1
            continue
        if not path.is_file():
            continue
        coverage.discovered += 1
        if not _safe_repo_file(repo, path):
            coverage.outside_repository += 1
            continue
        relative = path.relative_to(repo).as_posix()
        if candidates is not None and relative not in candidates:
            coverage.not_in_diff += 1
            continue
        if not _matches(relative, config.scan.include):
            coverage.excluded += 1
            continue
        if _matches(relative, [*config.scan.exclude, *config.scan.sensitive_paths]):
            coverage.excluded += 1
            continue
        if path.suffix.lower() not in LANGUAGES:
            coverage.unsupported += 1
            continue
        size = path.stat().st_size
        if size > config.scan.max_file_bytes:
            coverage.oversized += 1
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            coverage.unreadable += 1
            continue
        files.append(
            FileEvidence(
                path=relative,
                language=LANGUAGES[path.suffix.lower()],
                size_bytes=size,
                changed=relative in changed,
                content=content,
            )
        )
        if len(files) >= config.scan.max_files:
            coverage.limit_reached = True
            break
    files = sorted(files, key=lambda item: item.path)
    coverage.selected = len(files)
    coverage.selected_files = [item.path for item in files]
    return files, coverage


def collect_policies(repo: Path, config: AppConfig) -> list[PolicyDocument]:
    found: dict[str, PolicyDocument] = {}
    total_bytes = 0
    for pattern in config.policy_paths:
        for path in repo.glob(pattern):
            if not _safe_repo_file(repo, path):
                continue
            size = path.stat().st_size
            if size > config.scan.max_policy_file_bytes:
                continue
            if total_bytes + size > config.scan.max_policy_total_bytes:
                return [found[key] for key in sorted(found)]
            try:
                content = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            relative = path.relative_to(repo).as_posix()
            if _matches(relative, config.scan.sensitive_paths):
                continue
            found[relative] = PolicyDocument(path=relative, content=content)
            total_bytes += size
    return [found[key] for key in sorted(found)]
