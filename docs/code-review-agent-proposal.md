# Code Review Agent Proposal

Date: 2026-07-12

## Executive Summary

Build this as a CI-first, deep-agent code review system that combines deterministic scanners with LLM-based reasoning. The agent should not try to replace SAST, dependency scanning, tests, or human review. It should act as an evidence-backed review layer that understands repository context, organization standards, generated-code risk patterns, and the relationships between changed files.

Recommended shape:

- A CLI, similar to OpenWiki, that can run locally and in CI.
- A repository ingestion/indexing layer that builds compact source, policy, dependency, and test manifests.
- A deep-agent orchestrator using OpenAI models through the Responses API or OpenAI Agents SDK.
- RLM-style dynamic subagents for large-repo map/reduce review: file, module, dependency, test, and security specialists run concurrently and synthesize into a single report.
- Deterministic tools for evidence: Semgrep, CodeQL/SARIF inputs, dependency scanners, secret scanners, coverage reports, test output, git diff metadata, and org `.md` policy documents.
- Outputs in Markdown, JSON, SARIF, PR comments, and CI gate decisions.

The strongest MVP is a Python package named something like `code-review-agent` with:

```text
review-agent scan --repo . --base origin/main --head HEAD --out reports/
review-agent report --format markdown,json,sarif
review-agent ci --fail-on critical,security-high
```

## Why This Is Needed

AI-generated and agent-written code tends to increase review volume and can introduce issues that are not always caught by generic linting:

- missing edge-case handling
- fragile business logic
- incorrect assumptions about organization-specific rules
- shallow tests that only validate happy paths
- insecure defaults, hardcoded secrets, and authorization gaps
- overbroad agent/tool permissions in agentic applications
- dependency and CI workflow misconfigurations

Current AI review systems are useful, but research and industry experience point to a practical limitation: LLM reviewers are strongest when grounded in deterministic evidence and explicit policies, and weakest when asked to perform security assurance alone. The proposed agent should therefore be evidence-first, not chat-first.

## External Landscape

### OpenWiki Pattern

OpenWiki is a CLI that writes and maintains agent-facing codebase documentation. Its relevant architectural ideas are:

- local-first CLI
- code mode vs personal mode
- deterministic source ingestion
- generated repository artifacts
- CI workflow support
- model/provider configuration
- generated `AGENTS.md` and `CLAUDE.md` blocks to steer coding agents
- connector ingestion with raw manifests before synthesis

For this project, adapt the pattern as follows:

| OpenWiki | Review Agent Equivalent |
| --- | --- |
| Generates wiki pages | Generates findings, SARIF, Markdown reports, PR comments |
| Ingests repositories and connectors | Ingests code, diffs, policies, tests, coverage, scanner outputs |
| Maintains `openwiki/` | Maintains `.review-agent/` cache and `reports/` |
| Writes `AGENTS.md` / `CLAUDE.md` guidance | Reads org policy `.md`, `AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md` |
| CI updates docs | CI blocks or annotates PRs based on risk thresholds |

### RLM / Dynamic Subagents

Your `rlm_deepagents_v1` RepoRisk Auditor is directly relevant. Its core idea is that code review is a distributional task: many independent files need local assessment, then a reducer must rank and group findings across the whole repo.

Use RLM-style orchestration for:

- fanning out review tasks across files/modules
- computing risk counts by category, severity, module, owner, and language
- aggregating similar findings
- selecting top risks for human attention
- comparing full-codebase baseline vs PR diff

Do not use RLM as a replacement for deterministic static analysis. Use it as the agentic orchestration strategy for large-context review.

### Commercial And Open Patterns

Common patterns seen across AI review products and research:

- PR-native review comments, not just standalone reports.
- Repo-specific custom instructions.
- Multi-agent review for correctness, security, tests, maintainability, and performance.
- Context engines that index the whole repository and prior PRs.
- SARIF/code-scanning output for security tools.
- Human-in-the-loop handling for high-confidence vs uncertain findings.
- Benchmarks and regression suites to measure review usefulness, not only issue count.

Important caution: security studies show LLM-only code review can miss critical vulnerabilities. The agent must integrate SAST, dependency, secret, and CI workflow scanners, then use LLMs to triage, explain, deduplicate, and detect cross-file/business-logic issues.

## Proposed Architecture

```mermaid
flowchart TD
    A[CI or Local CLI Trigger] --> B[Repo Snapshot]
    B --> C[Ingestion Layer]
    C --> C1[Git diff and blame metadata]
    C --> C2[Source tree manifest]
    C --> C3[Org policy markdown]
    C --> C4[Build/test/coverage artifacts]
    C --> C5[SAST, secrets, dependency, license outputs]

    C1 --> D[Evidence Store]
    C2 --> D
    C3 --> D
    C4 --> D
    C5 --> D

    D --> E[Deep Review Orchestrator]
    E --> F1[Security Agent]
    E --> F2[Correctness Agent]
    E --> F3[Test Coverage Agent]
    E --> F4[Performance Agent]
    E --> F5[Org Standards Agent]
    E --> F6[Agentic-Code Risk Agent]

    F1 --> G[Finding Normalizer]
    F2 --> G
    F3 --> G
    F4 --> G
    F5 --> G
    F6 --> G

    G --> H[Reducer and Risk Scorer]
    H --> I1[Markdown Report]
    H --> I2[JSON Findings]
    H --> I3[SARIF]
    H --> I4[PR Comments]
    H --> I5[CI Gate Decision]
```

## Review Pipeline

```mermaid
sequenceDiagram
    participant CI as CI/CD
    participant CLI as review-agent CLI
    participant Scan as Deterministic Scanners
    participant Index as Evidence Store
    participant Agent as Deep Agent
    participant PR as GitHub/GitLab

    CI->>CLI: review-agent ci --base origin/main --head HEAD
    CLI->>Scan: run configured scanners
    Scan-->>CLI: SARIF/JSON/test/coverage outputs
    CLI->>Index: write manifests and evidence
    CLI->>Agent: review diff plus selected full-repo context
    Agent->>Agent: fan out specialist subagents
    Agent-->>CLI: normalized findings with evidence
    CLI->>PR: upload SARIF and/or post review comments
    CLI-->>CI: exit code based on policy threshold
```

## Agent Design

### Top-Level Orchestrator

Responsibilities:

- determine review scope: full repo, PR diff, changed modules, or scheduled baseline
- select relevant policies and source context
- launch specialist agents in parallel
- require each finding to include file, line, severity, category, evidence, confidence, and remediation
- deduplicate and rank findings
- decide CI gate status according to configured policy

### Specialist Agents

| Agent | Purpose | Primary Evidence |
| --- | --- | --- |
| Security Reviewer | injection, authz/authn, secrets, unsafe deserialization, SSRF, path traversal, agent tool abuse | Semgrep, CodeQL, secret scan, source slices |
| Agentic-Code Risk Reviewer | prompt injection, unsafe tools, shell/file/network permissions, MCP over-privilege, tool input validation | agent config, MCP config, tools, prompts |
| Correctness Reviewer | logic flaws, edge cases, error handling, data consistency | changed code, tests, call graph, issue/PR description |
| Test Coverage Reviewer | missing or shallow tests, untested changed paths | coverage XML/LCOV, test files, diff |
| Performance Reviewer | N+1 queries, inefficient loops, memory, latency paths | code, profiling hints, framework conventions |
| Org Standards Reviewer | internal best practices and architecture rules | `.md` policy files, `AGENTS.md`, `CLAUDE.md`, `.github/instructions` |
| Dependency/License Reviewer | risky upgrades, vulnerable dependencies, license drift | lockfiles, SBOM, dependency scanner output |
| Reducer | dedupe, rank, explain, produce report | all normalized findings |

## Skills And Policy Files

The agent should support pluggable "review skills" stored as Markdown plus optional checks:

```text
.review-agent/
  config.yml
  skills/
    security.md
    python-fastapi.md
    react.md
    terraform.md
    agentic-tools.md
  policies/
    org-engineering-standards.md
    secure-coding.md
    testing-standards.md
```

Each skill should define:

- scope: file globs, language, framework, or module
- required checks
- anti-patterns
- severity mapping
- examples of good/bad findings
- allowed auto-fix behavior
- CI blocking rules

The agent should also read existing repository guidance:

- `AGENTS.md`
- `CLAUDE.md`
- `GEMINI.md`
- `.github/copilot-instructions.md`
- `.github/instructions/**/*.instructions.md`
- architecture decision records
- security policy docs

## Finding Schema

Every finding should be structured before it is rendered:

```json
{
  "id": "CRA-SEC-001",
  "category": "security",
  "severity": "high",
  "confidence": "medium",
  "title": "User-controlled path reaches filesystem read",
  "file": "src/api/files.py",
  "line": 42,
  "evidence": ["source snippet hash", "semgrep rule id", "policy reference"],
  "why_it_matters": "Allows path traversal if the route is externally reachable.",
  "recommendation": "Normalize and constrain the path to the configured base directory.",
  "blocking": true,
  "source": "llm+semgrep",
  "cwe": "CWE-22"
}
```

This structure enables:

- deterministic sorting
- SARIF export
- PR inline comments
- trend reporting
- false-positive suppression
- evaluation against benchmarks

## CI/CD Integration

### GitHub Actions

```yaml
name: Code Review Agent

on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "0 3 * * 1"

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  review-agent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0

      - uses: astral-sh/setup-uv@v6

      - name: Install review agent
        run: uv sync --frozen

      - name: Run review
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: |
          uv run review-agent ci \
            --base origin/${{ github.base_ref || 'main' }} \
            --head HEAD \
            --out reports \
            --format markdown,json,sarif

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: reports/review-agent.sarif
```

### Gate Policy

Recommended initial gate:

- fail PR on confirmed critical security findings
- fail PR on high-severity secrets
- warn only for maintainability and performance until false-positive rate is measured
- warn only for LLM-only security findings unless corroborated by code evidence or deterministic scanner output
- scheduled full-repo scans should create issues or reports, not block unrelated PRs

## Model Strategy

Use OpenAI GPT-5.6 family through the Responses API or Agents SDK.

Recommended default:

- `gpt-5.6-terra` for balanced quality/cost in CI.
- `gpt-5.6-luna` for high-volume file-level map tasks.
- `gpt-5.6-sol` or `gpt-5.6` alias for reducer/synthesis, complex cross-file reasoning, or security adjudication.

Suggested routing:

| Task | Model |
| --- | --- |
| file-level review fanout | `gpt-5.6-luna` |
| module-level reasoning | `gpt-5.6-terra` |
| final synthesis/gate decision | `gpt-5.6-sol` |
| local embeddings/search | embedding model or lexical index first |

Use medium reasoning for normal PR review; use high/xhigh/max only for scheduled deep scans, high-risk modules, or findings that require cross-file proof.

## Context Management

Avoid stuffing the whole repository into a single prompt. Use a layered context plan:

1. Build a compact repo manifest: languages, frameworks, packages, entrypoints, tests, owners.
2. Build a diff manifest: changed files, changed functions, risky file types.
3. Retrieve relevant policies by language/framework/path.
4. Retrieve call graph neighbors for changed code.
5. Run deterministic scanners and include their summarized results.
6. Fan out file/module reviews with only the context needed.
7. Reduce over normalized findings.

```mermaid
flowchart LR
    A[Full Repository] --> B[Manifests]
    A --> C[Indexes]
    A --> D[Scanner Outputs]
    B --> E[Scoped Context Packs]
    C --> E
    D --> E
    E --> F[Specialist Reviews]
    F --> G[Normalized Findings]
    G --> H[Ranked Report]
```

## Report Contents

The generated report should include:

- executive summary
- CI gate decision
- top blocking findings
- security findings
- correctness findings
- test coverage gaps
- performance risks
- org-standard violations
- agentic-code-specific risks
- dependency/license findings
- false-positive suppressions
- changed files reviewed
- tools executed
- model/cost/latency metadata
- diagrams for architecture, risk flow, and affected modules

## MVP Implementation Plan

### Phase 1: CLI And Evidence Skeleton

- Create Python package.
- Implement `scan`, `report`, and `ci` commands.
- Read repo metadata, git diff, policy `.md` files, and test/coverage artifacts.
- Produce Markdown and JSON.
- Add GitHub Actions sample.

### Phase 2: Deterministic Scanner Integration

- Semgrep integration.
- Secret scan integration, likely Gitleaks or TruffleHog.
- Dependency scanning via ecosystem tools.
- CodeQL/SARIF ingestion where available.
- Coverage ingestion: LCOV, Cobertura XML, pytest coverage.

### Phase 3: Deep-Agent Review

- Add OpenAI model provider.
- Implement orchestrator and specialist agents.
- Add RLM-style fanout over changed files and high-risk modules.
- Normalize findings into schema.
- Add reducer and severity scoring.

### Phase 4: CI/PR Productization

- SARIF export.
- GitHub/GitLab PR comments.
- suppression file support.
- trend reports.
- configurable fail policy.
- local developer mode.

### Phase 5: Evaluation

- Build a benchmark corpus of seeded issues.
- Track precision, recall, duplicate rate, accepted-comment rate, and PR time impact.
- Compare LLM-only, scanner-only, and hybrid modes.
- Create org-specific regression suites from real historical incidents and review comments.

## Risk Register

| Risk | Mitigation |
| --- | --- |
| LLM hallucinated findings | Require file/line evidence, code snippets, deterministic support where possible |
| Missed critical vulnerabilities | Run dedicated SAST/secrets/dependency tools; do not rely on LLM-only security |
| Too many PR comments | Rank and cap comments; put lower-priority issues in summary |
| Cost blow-up on large repos | diff-first mode, cache manifests, use `luna` for fanout, scheduled deep scans |
| Sensitive code exposure | support enterprise OpenAI controls, no raw secrets in prompts, redact scanner output |
| CI latency | parallel scanners and subagents, changed-file mode, severity-gated deep review |
| Org policy drift | version policy files in repo; show policy reference per finding |
| Prompt injection from repository content | treat code/docs as untrusted data; hard-separate system policy from repo text |

## Recommended Build Stack

- Language: Python 3.11+
- Agent runtime: OpenAI Agents SDK or LangGraph/deepagents
- Model API: OpenAI Responses API
- CLI: Typer or Click
- Config: YAML with JSON schema validation
- Data: SQLite cache plus JSON artifacts
- Parsing: tree-sitter where useful, fallback lexical manifest
- Security tools: Semgrep, CodeQL ingestion, Gitleaks/TruffleHog, OSV/Dependabot outputs
- Reporting: Markdown, JSON, SARIF
- Diagrams: Mermaid in Markdown reports
- Observability: OpenAI tracing/LangSmith-compatible tracing, structured logs

## Decision: Should RLM Be Used?

Yes, but specifically for orchestration and aggregation. RLM-style dynamic subagents are a good fit for reviewing many files and reducing results into ranked findings. They are not a substitute for scanners, policy-as-code, or deterministic evidence.

Recommended use:

- Use RLM/dynamic subagents in scheduled full-repo scans.
- Use diff-scoped RLM fanout in PRs when more than a small number of files changed.
- Use normal single-agent mode for tiny PRs to reduce latency and cost.

## Decision: Should This Be Like OpenWiki?

Yes, architecturally:

- CLI-first.
- Local artifacts.
- CI mode.
- configured model/provider.
- source ingestion before agent synthesis.
- generated repo guidance artifacts.

But the product surface should be closer to Veracode/CodeQL/Semgrep:

- findings, severities, evidence, SARIF, gates, and audit trail.

## Initial Repository State

The repository began as an empty workspace. The implemented MVP now follows the proposed hybrid
architecture with deterministic checks, LangChain `init_chat_model`, a Deep Agents coordinator,
structured specialist subagents, a read-only repository backend, optional QuickJS dynamic-subagent
dispatch for RLM-style orchestration, and Markdown/JSON/SARIF output.

## Sources

- LangChain OpenWiki repository and README: https://github.com/langchain-ai/openwiki
- OpenWiki raw README: https://raw.githubusercontent.com/langchain-ai/openwiki/main/README.md
- `rlm_deepagents_v1` RepoRisk Auditor README: https://github.com/cwijayasundara/rlm_deepagents_v1
- OpenAI Agents SDK docs: https://openai.github.io/openai-agents-python/
- OpenAI model guidance for GPT-5.6: https://developers.openai.com/api/docs/guides/latest-model
- GitHub SARIF upload docs: https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file
- GitHub Copilot code review docs: https://docs.github.com/en/copilot/how-tos/use-copilot-agents/request-a-code-review/use-code-review
- GitHub repository custom instructions docs: https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/add-custom-instructions/add-repository-instructions
- Code Review Agent Benchmark paper: https://arxiv.org/abs/2603.23448
- Automated Code Review in Practice paper: https://arxiv.org/abs/2412.18531
- LLM security code review study: https://arxiv.org/abs/2401.16310
- Agent Audit paper: https://arxiv.org/abs/2603.22853
