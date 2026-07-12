from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from .models import ReviewReport

from .config import load_config
from .evaluation import evaluate_report, load_expected
from .pipeline import run_review
from .reporting import write_json, write_markdown, write_sarif
from .verification import write_baseline

app = typer.Typer(no_args_is_help=True, help="Evidence-first deep code review for local and CI use.")


def _execute(
    repo: Path,
    out: Path,
    config_path: Path | None,
    base: str | None,
    head: str | None,
    offline: bool,
    quiet: bool,
    env_file: Path | None,
    depth: str,
) -> bool:
    repo = repo.resolve()
    if not repo.is_dir():
        raise typer.BadParameter(f"Repository does not exist: {repo}")
    config = load_config(repo, config_path)
    def progress(message: str) -> None:
        if not quiet:
            typer.echo(f"[review-agent] {message}", err=True)

    report = run_review(
        repo,
        config,
        base=base,
        head=head,
        use_llm=not offline,
        progress=progress,
        env_file=env_file,
        review_depth=depth,
    )
    progress("Writing Markdown, JSON, and SARIF reports")
    out.mkdir(parents=True, exist_ok=True)
    write_json(report, out / "review-agent.json")
    write_markdown(report, out / "review-agent.md")
    write_sarif(report, out / "review-agent.sarif")
    typer.echo(report.summary)
    typer.echo(f"Gate: {'PASS' if report.gate_passed else 'FAIL'}")
    typer.echo(f"Reports: {out.resolve()}")
    return report.gate_passed


@app.command()
def scan(
    repo: Annotated[Path, typer.Option(help="Repository root.")] = Path("."),
    out: Annotated[Path, typer.Option(help="Report output directory.")] = Path("reports"),
    config: Annotated[Path | None, typer.Option(help="Configuration YAML.")] = None,
    base: Annotated[str | None, typer.Option(help="Base git revision for diff mode.")] = None,
    head: Annotated[str | None, typer.Option(help="Head git revision.")] = "HEAD",
    offline: Annotated[bool, typer.Option(help="Disable OpenAI review.")] = False,
    quiet: Annotated[bool, typer.Option(help="Suppress progress output.")] = False,
    env_file: Annotated[
        Path | None, typer.Option(help="Explicit trusted dotenv file for local use.")
    ] = None,
    depth: Annotated[
        str, typer.Option(help="Review depth: standard or deep.")
    ] = "standard",
) -> None:
    """Review a repository and write Markdown, JSON, and SARIF reports."""
    if depth not in {"standard", "deep"}:
        raise typer.BadParameter("depth must be standard or deep")
    _execute(repo, out, config, base, head, offline, quiet, env_file, depth)


@app.command()
def ci(
    repo: Annotated[Path, typer.Option(help="Repository root.")] = Path("."),
    out: Annotated[Path, typer.Option(help="Report output directory.")] = Path("reports"),
    config: Annotated[Path | None, typer.Option(help="Configuration YAML.")] = None,
    base: Annotated[str | None, typer.Option(help="Base git revision for diff mode.")] = None,
    head: Annotated[str | None, typer.Option(help="Head git revision.")] = "HEAD",
    offline: Annotated[bool, typer.Option(help="Disable OpenAI review.")] = False,
    quiet: Annotated[bool, typer.Option(help="Suppress progress output.")] = False,
    depth: Annotated[
        str, typer.Option(help="Review depth: standard or deep.")
    ] = "standard",
) -> None:
    """Run review and return a non-zero status when the configured gate fails."""
    if depth not in {"standard", "deep"}:
        raise typer.BadParameter("depth must be standard or deep")
    if not _execute(repo, out, config, base, head, offline, quiet, None, depth):
        raise typer.Exit(code=2)


@app.command()
def baseline(
    report: Annotated[
        Path, typer.Option(help="Existing review-agent JSON report.")
    ] = Path("reports/review-agent.json"),
    out: Annotated[
        Path, typer.Option(help="Baseline output path.")
    ] = Path(".review-agent/baseline.json"),
) -> None:
    """Accept the current unsuppressed findings as the comparison baseline."""
    parsed = ReviewReport.model_validate_json(report.read_text(encoding="utf-8"))
    write_baseline(parsed.findings, out)
    typer.echo(f"Baseline: {out.resolve()} ({len(parsed.findings)} report findings)")


@app.command()
def evaluate(
    report: Annotated[
        Path, typer.Option(help="Review-agent JSON report to score.")
    ] = Path("reports/review-agent.json"),
    expected: Annotated[
        Path, typer.Option(help="JSON file containing expected finding fingerprints.")
    ] = Path("evaluation/expected.json"),
) -> None:
    """Score a report against expected findings."""
    parsed = ReviewReport.model_validate_json(report.read_text(encoding="utf-8"))
    result = evaluate_report(parsed, load_expected(expected))
    typer.echo(result.model_dump_json(indent=2))


if __name__ == "__main__":
    app()
