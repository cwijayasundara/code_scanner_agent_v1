# Deep Code Review Agent

An evidence-first code review CLI for CI pipelines. It combines deterministic checks with
parallel OpenAI specialist reviews, organization policies, structured findings, and SARIF output.

The current release is an MVP. It reviews a full repository or git diff, loads Markdown policies,
runs built-in high-signal checks, optionally uses a Deep Agents coordinator with specialist
subagents, deduplicates findings, applies a conservative CI gate, and writes Markdown, JSON, and
SARIF.

## Quick Start

```bash
uv sync --extra dev --frozen

# Deterministic local scan, no API call
uv run --no-editable review-agent scan --repo . --offline

# Deep scan with OpenAI
# Pass a trusted dotenv file explicitly for local use.
uv run --no-editable review-agent scan --repo . --env-file .env

# Scheduled or deliberate full-depth review with all specialists
uv run --no-editable review-agent scan --repo . --env-file .env --depth deep

# Pull-request diff with a CI exit code
uv run --no-editable review-agent ci --repo . --base origin/main --head HEAD --out reports
```

Scans print operational progress by default: ingestion counts, deterministic-check completion, LLM
batch start/completion, elapsed-time heartbeats, reduction, gating, and report writing. This does not
print model reasoning or source content. Use `--quiet` in CI when only the final summary is wanted.

Use the project-local `uv` environment. Do not run `pip install .` in a shared Python environment:
Deep Agents and LangChain are fast-moving stacks, and unrelated globally installed agent packages
often require mutually exclusive versions. To verify isolation, run `uv pip check`.

### Repairing the local environment

If `uv run review-agent` reports `ModuleNotFoundError: No module named 'review_agent'`, use the
documented `uv run --no-editable` form. To rebuild the project environment completely:
the project virtual environment from the committed lockfile:

```bash
deactivate 2>/dev/null || true
rm -rf .venv
uv sync --extra dev --frozen
uv run --no-editable python -c "import review_agent; print(review_agent.__file__)"
uv pip check
```

Then run the scanner normally:

```bash
uv run --no-editable review-agent scan --repo .
```

Do not repair this by installing into the active global or shared environment. The `.venv` directory
contains no project source or reports and can always be recreated from `uv.lock`.

The CLI never loads repository environment files implicitly. Use `--env-file .env` for a trusted
local checkout, or inject `OPENAI_API_KEY` through the CI secret store. Existing process environment
variables take precedence. `.env` is excluded from git and denied to the Deep Agent filesystem.

Generated artifacts:

- `reports/review-agent.md`: human review report with Mermaid risk overview
- `reports/review-agent.json`: machine-readable normalized findings
- `reports/review-agent.sarif`: GitHub code-scanning compatible output

## Current Analysis Coverage

The report separates measured evidence from LLM-inferred review and unavailable integrations.
Today, deterministic analysis consists of repository/diff ingestion and five built-in regex rules.
Deep Agent specialists review correctness, security, tests, organization policy, code quality, and
performance, but those results are reasoned findings rather than measurements.

The scanner ingests Cobertura XML, LCOV, and configured SARIF reports. Optional Semgrep, Gitleaks,
OSV, CodeQL, license inventory, and runtime/benchmark commands can be enabled in
`.review-agent/config.yml`; unavailable tools are recorded rather than silently ignored. A
performance finding remains static reasoning unless configured runtime evidence is listed in the
report.

### Optional Evidence Adapters

The following evidence sources are opt-in, so the scanner never downloads or executes an external
tool without repository configuration:

- **CodeQL:** by default, creates language-specific CodeQL databases in a temporary directory,
  analyzes them, normalizes SARIF, then deletes the directory. For CI systems that already create
  CodeQL databases, `codeql_mode: prebuilt` uses the supplied repository-local database instead.
- **License policy:** configure a JSON-producing license command (the default is `pip-licenses`) and
  an explicit `denied_licenses` list. Inventory alone does not create a policy finding.
- **Runtime profiling/benchmarks:** configure trusted `runtime_commands`; each successful command is
  recorded as measured evidence, and failures are visible in the analyzer-status report.
- **OSV:** enable `run_osv` to execute `osv-scanner` and normalize dependency vulnerabilities.

Example `.review-agent/config.yml`:

```yaml
analyzers:
  run_codeql: true
  # Ephemeral is the default. Override language detection or provide a build command when needed.
  codeql_languages: ["python"]
  codeql_build_command: ["uv", "run", "pytest"]
  run_license_scan: true
  denied_licenses: ["GPL-3.0", "AGPL-3.0"]
  run_osv: true
  runtime_commands:
    - ["uv", "run", "pytest", "--benchmark-only"]
```

For a prebuilt CodeQL database, configure `codeql_mode: prebuilt`, `codeql_database`, and
`codeql_queries`.

### Full Scanner Setup

The repository configuration enables CodeQL, OSV Scanner, license inventory, Semgrep, Gitleaks, and
the test suite as runtime evidence. Install the project environment, then install the two native
scanner CLIs and the CodeQL query pack:

```bash
# Project dependencies, including pip-licenses
uv sync --extra dev --frozen

# macOS (Homebrew)
brew install --cask codeql
brew install osv-scanner

# Query packs are distributed separately from the CodeQL CLI bundle.
codeql pack download codeql/python-queries
```

Verify the tools before a full scan:

```bash
codeql version
osv-scanner --version
uv run --no-editable pip-licenses --version
```

Run the full deterministic scanner locally:

```bash
uv run --no-editable python -m review_agent.cli scan --repo . --offline --quiet
```

The command writes Markdown, JSON, and SARIF reports under `reports/`. CodeQL creates temporary
per-language databases under the system temporary directory and removes them after analysis. The
CodeQL CLI and query packs must also be installed in CI; `pip-licenses` is provided by this
project's locked Python environment. If an enabled binary is missing or fails, the report lists it
under **Unavailable or Failed** rather than claiming the source was scanned.

For an LLM-assisted scan, provide a trusted local environment file explicitly:

```bash
uv run --no-editable python -m review_agent.cli scan --repo . --env-file .env --depth deep
```

## Incremental Code Graph

The SQLite graph is stored at `.review-agent/cache/codegraph.sqlite`. It records content hashes,
files, Python functions/classes/tests, imports, call references, measured coverage, and graph edges.
Only changed file hashes are reparsed. Per-file graph neighborhoods are included in bounded LLM
context packs; the graph database itself is never sent wholesale to the model.

## Token Controls

The planner selects specialists from file paths and deterministic evidence instead of running every
specialist unconditionally. Standard scans cap the specialist set; `--depth deep` enables all
relevant specialists for scheduled assurance. Results are cached by source, policy and graph hashes, model IDs,
specialist set, and prompt version. Configure `batch_chars`, `max_estimated_input_tokens`, and cache
settings under `models` in `.review-agent/config.yml`. Reports include token metadata, cache hits,
selected specialists, and whether the configured budget truncated the scan.

## Baselines And Suppressions

Accept a reviewed report as the comparison baseline:

```bash
uv run --no-editable review-agent baseline \
  --report reports/review-agent.json \
  --out .review-agent/baseline.json
```

Future scans mark matching findings as `existing` and do not block on them. Add reviewed exceptions
to `.review-agent/suppressions.yml` using the exact fingerprint, a reason, and an optional expiry
date. New, existing, suppressed, resolved, and verifier-rejected findings are reported separately.

## Evaluation

Store expected finding fingerprints in a JSON file and score a report:

```json
{"fingerprints": ["security:src/app.py:42:authorization bypass"]}
```

```bash
uv run --no-editable review-agent evaluate \
  --report reports/review-agent.json \
  --expected evaluation/expected.json
```

The command reports true/false positives, false negatives, precision, recall, F1, and tokens per
true positive. Use this corpus to compare routing, prompts, models, and token budgets before changing
CI gates.

## Architecture

```mermaid
flowchart LR
  CLI[CLI / CI] --> INGEST[Repository + policy ingestion]
  INGEST --> STATIC[Deterministic checks]
  INGEST --> MAP[Deep Agent + dynamic specialist reviewers]
  STATIC --> NORMALIZE[Normalize + deduplicate]
  MAP --> NORMALIZE
  NORMALIZE --> GATE[Policy gate]
  GATE --> OUT[Markdown / JSON / SARIF]
```

Repository source and Markdown are treated as untrusted content. Organization policies are supplied
as context, but findings remain non-blocking unless the configured gate accepts their severity,
confidence, and evidence source. By default, only high-confidence critical findings from a
deterministic source block CI.

## Configuration

Edit `.review-agent/config.yml`. Policy and skill documents live under
`.review-agent/policies/` and `.review-agent/skills/`. The loader also discovers `AGENTS.md`,
`CLAUDE.md`, `GEMINI.md`, and GitHub custom-instruction files.

Models are constructed with `from langchain.chat_models import init_chat_model`. The routing uses
`gpt-5.6-luna` for specialist reviews and `gpt-5.6-sol` for coordinator/reducer reasoning. The Deep
Agent uses a repository-rooted read-only `FilesystemBackend`; QuickJS dynamic subagents provide the
RLM-style map/reduce workflow. Run with `--offline` when the API is unavailable or source is not
approved for external processing.

This design adapts OpenWiki's current runtime pattern: environment loading before model creation, a
repository-rooted virtual backend, explicit virtual-path instructions, LangChain retry handling,
and OpenAI Responses API transport. Unlike OpenWiki's documentation writer, this backend denies all
writes and denies model access to `.env`.

## Security Boundary

- Do not send repositories to a model provider unless organizational policy permits it.
- Rotate any credential identified in source; deleting the line does not remove git history.
- Keep deterministic SAST, dependency, secret, and license scanners in CI. This agent complements
  them and will ingest their outputs in the next implementation phase.
- Start with warning-only LLM findings and calibrate against real review outcomes before changing
  the gate.

## Development

```bash
uv run --no-editable pytest
uv run --no-editable ruff check .
```

The full architecture and phased roadmap are in
[`docs/code-review-agent-proposal.md`](docs/code-review-agent-proposal.md). The implemented runtime,
graph, token flow, and trust boundaries are documented in
[`docs/implementation-architecture.md`](docs/implementation-architecture.md).
