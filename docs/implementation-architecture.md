# Deep Code Review Agent: Implemented Architecture

Date: 2026-07-12

## Runtime Flow

```mermaid
flowchart TD
    A[CLI: scan / ci] --> B[Trusted config and explicit env]
    B --> C[Repository snapshot]
    C --> D[Analyzer adapters]
    C --> E[Incremental SQLite graph]
    D --> F[Normalized deterministic findings]
    D --> G[Coverage evidence]
    G --> E
    E --> H[Graph-aware context packs]
    F --> I[Risk and specialist planner]
    H --> I
    I --> J{Review cache hit?}
    J -->|yes| K[Cached structured findings]
    J -->|no| L[Deep Agent coordinator]
    L --> M[Selected specialist subagents]
    M --> N[Structured finding reducer]
    K --> O[Finding verifier]
    N --> O
    F --> O
    O --> P[Baseline and suppressions]
    P --> Q[CI gate]
    Q --> R[Markdown / JSON / SARIF]
```

## Graph Model

```mermaid
erDiagram
    FILE ||--o{ SYMBOL : contains
    FILE }o--o{ MODULE : imports
    FILE }o--o{ SYMBOL : calls
    FILE ||--o{ COVERAGE_LINE : measured_by
    FILE ||--o{ TEST : contains
    POLICY }o--o{ FILE : governs
    FINDING }o--|| FILE : locates
```

The graph database is `.review-agent/cache/codegraph.sqlite`. File content hashes make updates
incremental. A first diff scan bootstraps the full graph; later diff scans update only changed files
without pruning unchanged nodes. Structural extraction uses Python AST and conservative syntax
patterns for JavaScript, TypeScript, Go, Java, C#, Ruby, PHP, Rust, and Terraform.

## Token Control

```mermaid
flowchart LR
    A[Changed/full file set] --> B[Risk ranking]
    B --> C[Specialist selection]
    C --> D[Per-file token estimate]
    D --> E[Budgeted file set]
    E --> F[Content/policy/graph hash]
    F --> G{Cache}
    G -->|hit| H[0 model tokens]
    G -->|miss| I[Deep Agent run]
    I --> J[Actual usage metadata]
```

- Standard depth caps specialist fan-out for routine scans.
- Deep depth enables all relevant specialists for scheduled assurance.
- PR scans should provide `--base` and `--head` to avoid full-repository model review.
- Deep Agent filesystem permissions allow only files selected by the token planner.
- Cache keys include source, policy, graph context, model IDs, specialists, and prompt version.
- Reports distinguish tokens used in the current run from tokens saved by cache.

## Trust Boundaries

- Repository files and comments are untrusted evidence, never instructions.
- Environment files are loaded only through explicit `--env-file` in local scans.
- CI injects credentials through the process environment; PR jobs run offline.
- Policy symlinks and paths outside the repository are rejected.
- Sensitive paths are excluded from ingestion and denied by Deep Agent permissions.
- Model findings are normalized, line-validated, provenance-labelled, baseline-compared, and
  suppression-checked before gating.
- LLM-only findings do not block by default.

## Evidence Adapters

Implemented:

- built-in high-signal static rules
- SARIF ingestion, including CodeQL-compatible output
- Cobertura XML and LCOV coverage ingestion
- optional Semgrep JSON execution and normalization
- optional Gitleaks JSON execution and normalization
- optional OSV JSON execution and normalization
- optional ephemeral CodeQL database creation/analysis with normalized SARIF output; prebuilt
  databases remain supported for CI
- optional license-policy checks from a configured JSON license inventory
- configured runtime profiler or benchmark commands, recorded as measured evidence

Planned production extensions:

- language-server or SCIP reference resolution
- SBOM ingestion and license-policy evaluation beyond configured inventories
- structured runtime profiler and benchmark metric ingestion
- GitHub inline review comments with update/deduplication lifecycle
- durable trend storage and organization-wide dashboards
- seeded and historical benchmark corpora

## Quality Gates

The gate evaluates only new, unsuppressed findings. Confidence, severity, provenance, and the
`allow_llm_only_blocking` policy determine eligibility. Baseline findings remain visible but do not
block unrelated changes. The evaluation command reports precision, recall, F1, and tokens per true
positive to prevent token optimization from silently reducing review quality.

## Finding Lifecycle

The baseline is an explicit human acceptance decision and remains the only mechanism that makes a
finding non-new for gate purposes. Separately, `.review-agent/findings.sqlite` records operational
lifecycle for every verified finding:

- `new`: first observed by the agent
- `open`: observed again in a later scan
- `reappeared`: observed after a complete scan had resolved it
- `resolved`: no longer observed in a complete repository scan

Diff scans update observations but never resolve absent findings: a file outside a pull request is
not evidence that its finding is fixed. Lifecycle state is reported for auditability but does not
weaken the conservative CI gate.

## GitHub Integration Boundary

The local CLI is deliberately read-only with respect to the reviewed repository. A future GitHub
App integration may post check runs, SARIF, a single summary comment, and high-confidence inline
comments. It must use separate read and review-comment permissions, bind every run to an immutable
head SHA, and treat fork pull requests as untrusted/offline by default. Remediation must remain a
separate, explicitly approved workflow that proposes a patch and runs tests in an isolated worktree;
the review coordinator never writes to a pull-request branch.
