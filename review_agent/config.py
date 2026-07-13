from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from .models import Severity


class ModelConfig(BaseModel):
    enabled: bool = True
    map_model: str = "gpt-5.6-luna"
    reduce_model: str = "gpt-5.6-sol"
    reasoning_effort: str = "medium"
    max_concurrency: int = Field(default=4, ge=1, le=32)
    dynamic_subagents: bool = True
    batch_chars: int = Field(default=60_000, ge=4_000, le=250_000)
    max_estimated_input_tokens: int = Field(default=150_000, ge=1_000)
    cache_enabled: bool = True
    cache_directory: str = ".review-agent/cache/reviews"
    prompt_version: str = "v1"
    max_specialists: int = Field(default=3, ge=1, le=6)


class GateConfig(BaseModel):
    fail_on: list[Severity] = Field(
        default_factory=lambda: [Severity.CRITICAL, Severity.HIGH]
    )
    require_high_confidence: bool = True
    allow_llm_only_blocking: bool = False
    baseline_path: str = ".review-agent/baseline.json"
    suppressions_path: str = ".review-agent/suppressions.yml"
    lifecycle_path: str = ".review-agent/findings.sqlite"


class AnalyzerConfig(BaseModel):
    sarif_paths: list[str] = Field(default_factory=lambda: ["reports/**/*.sarif"])
    coverage_paths: list[str] = Field(
        default_factory=lambda: ["coverage.xml", "reports/coverage.xml", "coverage/lcov.info"]
    )
    run_semgrep: bool = False
    run_gitleaks: bool = False
    run_osv: bool = False
    run_codeql: bool = False
    codeql_mode: Literal["ephemeral", "prebuilt"] = "ephemeral"
    codeql_database: str | None = None
    codeql_languages: list[str] = Field(default_factory=list)
    codeql_build_command: list[str] = Field(default_factory=list)
    codeql_queries: list[str] = Field(default_factory=list)
    codeql_output: str = "reports/codeql.sarif"
    run_license_scan: bool = False
    license_command: list[str] = Field(
        default_factory=lambda: ["pip-licenses", "--format=json", "--with-urls"]
    )
    denied_licenses: list[str] = Field(default_factory=list)
    runtime_commands: list[list[str]] = Field(default_factory=list)


class GraphConfig(BaseModel):
    enabled: bool = True
    database: str = ".review-agent/cache/codegraph.sqlite"
    max_neighbors: int = Field(default=20, ge=1, le=200)


class ScanConfig(BaseModel):
    include: list[str] = Field(default_factory=lambda: ["**/*"])
    exclude: list[str] = Field(
        default_factory=lambda: [
            ".git/**",
            ".venv/**",
            "node_modules/**",
            "dist/**",
            "build/**",
            "vendor/**",
            "reports/**",
            ".review-agent/cache/**",
        ]
    )
    max_file_bytes: int = 120_000
    max_files: int = Field(default=1_000, ge=1)
    max_policy_file_bytes: int = Field(default=64_000, ge=1)
    max_policy_total_bytes: int = Field(default=256_000, ge=1)
    sensitive_paths: list[str] = Field(
        default_factory=lambda: [
            ".env",
            "**/.env",
            "**/*.pem",
            "**/*.key",
            "**/credentials.json",
            "**/.aws/**",
            "**/.ssh/**",
        ]
    )


class AppConfig(BaseModel):
    models: ModelConfig = Field(default_factory=ModelConfig)
    gate: GateConfig = Field(default_factory=GateConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    analyzers: AnalyzerConfig = Field(default_factory=AnalyzerConfig)
    graph: GraphConfig = Field(default_factory=GraphConfig)
    policy_paths: list[str] = Field(
        default_factory=lambda: [
            ".review-agent/policies/**/*.md",
            ".review-agent/skills/**/*.md",
            "AGENTS.md",
            "CLAUDE.md",
            "GEMINI.md",
            ".github/copilot-instructions.md",
            ".github/instructions/**/*.instructions.md",
        ]
    )


def load_config(repo: Path, config_path: Path | None = None) -> AppConfig:
    path = config_path or repo / ".review-agent" / "config.yml"
    if not path.exists():
        return AppConfig()
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return AppConfig.model_validate(raw)
