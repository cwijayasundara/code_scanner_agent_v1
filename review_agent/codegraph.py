from __future__ import annotations

import ast
import hashlib
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from .models import CoverageData, FileEvidence


@dataclass(frozen=True)
class GraphStats:
    nodes: int
    edges: int
    files_updated: int


SCHEMA = """
CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, hash TEXT NOT NULL, language TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS nodes(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL, line INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS edges(
  source TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
  PRIMARY KEY(source, target, kind)
);
CREATE TABLE IF NOT EXISTS coverage(path TEXT NOT NULL, line INTEGER NOT NULL, covered INTEGER NOT NULL,
  PRIMARY KEY(path, line));
CREATE TABLE IF NOT EXISTS refs(path TEXT NOT NULL, name TEXT NOT NULL, line INTEGER NOT NULL, kind TEXT NOT NULL,
  PRIMARY KEY(path, name, line, kind));
CREATE INDEX IF NOT EXISTS nodes_path_idx ON nodes(path);
CREATE INDEX IF NOT EXISTS edges_source_idx ON edges(source);
CREATE INDEX IF NOT EXISTS edges_target_idx ON edges(target);
"""


class CodeGraph:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path)
        self.connection.executescript(SCHEMA)

    def close(self) -> None:
        self.connection.close()

    def is_empty(self) -> bool:
        return self.connection.execute("SELECT COUNT(*) FROM files").fetchone()[0] == 0

    def update(
        self, files: list[FileEvidence], coverage: list[CoverageData], *, prune_missing: bool = True
    ) -> GraphStats:
        updated = 0
        current_paths = {file.path for file in files}
        known_paths = {row[0] for row in self.connection.execute("SELECT path FROM files")}
        if prune_missing:
            for removed in known_paths - current_paths:
                self._delete_file(removed)
        for file in files:
            digest = hashlib.sha256((file.content or "").encode()).hexdigest()
            existing = self.connection.execute(
                "SELECT hash FROM files WHERE path = ?", (file.path,)
            ).fetchone()
            if existing and existing[0] == digest:
                continue
            self._delete_file(file.path)
            self.connection.execute(
                "INSERT INTO files(path, hash, language) VALUES (?, ?, ?)",
                (file.path, digest, file.language),
            )
            self._insert_file(file)
            updated += 1
        self.connection.execute("DELETE FROM coverage")
        for item in coverage:
            for path, lines in item.covered_lines.items():
                self.connection.executemany(
                    "INSERT OR REPLACE INTO coverage(path, line, covered) VALUES (?, ?, 1)",
                    [(path, line) for line in lines],
                )
            for path, lines in item.missing_lines.items():
                self.connection.executemany(
                    "INSERT OR REPLACE INTO coverage(path, line, covered) VALUES (?, ?, 0)",
                    [(path, line) for line in lines],
                )
        self._resolve_references()
        self.connection.commit()
        nodes = self.connection.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
        edges = self.connection.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
        return GraphStats(nodes=nodes, edges=edges, files_updated=updated)

    def _delete_file(self, path: str) -> None:
        ids = [row[0] for row in self.connection.execute("SELECT id FROM nodes WHERE path = ?", (path,))]
        for node_id in ids:
            self.connection.execute("DELETE FROM edges WHERE source = ? OR target = ?", (node_id, node_id))
        self.connection.execute("DELETE FROM nodes WHERE path = ?", (path,))
        self.connection.execute("DELETE FROM files WHERE path = ?", (path,))
        self.connection.execute("DELETE FROM refs WHERE path = ?", (path,))

    def _insert_file(self, file: FileEvidence) -> None:
        file_id = f"file:{file.path}"
        self.connection.execute(
            "INSERT INTO nodes(id, kind, name, path, line) VALUES (?, 'file', ?, ?, 1)",
            (file_id, Path(file.path).name, file.path),
        )
        symbols: list[tuple[str, str, int]] = []
        imports: list[str] = []
        calls: list[tuple[str, int]] = []
        if file.language == "python" and file.content:
            try:
                tree = ast.parse(file.content)
            except SyntaxError:
                tree = None
            if tree:
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        symbols.append(("test" if node.name.startswith("test_") else "function", node.name, node.lineno))
                    elif isinstance(node, ast.ClassDef):
                        symbols.append(("class", node.name, node.lineno))
                    elif isinstance(node, ast.Import):
                        imports.extend(alias.name for alias in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imports.append(node.module)
                    elif isinstance(node, ast.Call):
                        name = self._call_name(node.func)
                        if name:
                            calls.append((name, node.lineno))
        elif file.content:
            symbols.extend(self._generic_symbols(file.language, file.content))
            imports.extend(
                match.group(1) or match.group(2)
                for match in re.finditer(r"(?:from\s+['\"]([^'\"]+)|require\(['\"]([^'\"]+))", file.content)
            )
        for kind, name, line in symbols:
            node_id = f"symbol:{file.path}:{name}:{line}"
            self.connection.execute(
                "INSERT INTO nodes(id, kind, name, path, line) VALUES (?, ?, ?, ?, ?)",
                (node_id, kind, name, file.path, line),
            )
            self.connection.execute(
                "INSERT OR IGNORE INTO edges(source, target, kind) VALUES (?, ?, 'contains')",
                (file_id, node_id),
            )
        for module in imports:
            target = f"module:{module}"
            self.connection.execute(
                "INSERT OR IGNORE INTO nodes(id, kind, name, path, line) VALUES (?, 'module', ?, '', 1)",
                (target, module),
            )
            self.connection.execute(
                "INSERT OR IGNORE INTO edges(source, target, kind) VALUES (?, ?, 'imports')",
                (file_id, target),
            )
        self.connection.executemany(
            "INSERT OR REPLACE INTO refs(path, name, line, kind) VALUES (?, ?, ?, 'calls')",
            [(file.path, name, line) for name, line in calls],
        )

    def _resolve_references(self) -> None:
        self.connection.execute("DELETE FROM edges WHERE kind = 'calls'")
        for path, name in self.connection.execute("SELECT path, name FROM refs WHERE kind = 'calls'"):
            source = f"file:{path}"
            targets = self.connection.execute(
                "SELECT id FROM nodes WHERE name = ? AND kind IN ('function', 'class', 'test')", (name,)
            ).fetchall()
            for (target,) in targets:
                self.connection.execute(
                    "INSERT OR IGNORE INTO edges(source, target, kind) VALUES (?, ?, 'calls')",
                    (source, target),
                )

    @staticmethod
    def _call_name(node: ast.expr) -> str | None:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        return None

    @staticmethod
    def _generic_symbols(language: str, content: str) -> list[tuple[str, str, int]]:
        patterns: dict[str, list[tuple[str, re.Pattern[str]]]] = {
            "javascript": [
                ("class", re.compile(r"^\s*(?:export\s+)?class\s+([A-Za-z_$][\w$]*)", re.M)),
                ("function", re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)", re.M)),
            ],
            "typescript": [
                ("class", re.compile(r"^\s*(?:export\s+)?class\s+([A-Za-z_$][\w$]*)", re.M)),
                ("interface", re.compile(r"^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)", re.M)),
                ("function", re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)", re.M)),
            ],
            "go": [
                ("function", re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)", re.M)),
                ("type", re.compile(r"^type\s+([A-Za-z_]\w*)\s+(?:struct|interface)", re.M)),
            ],
            "java": [("class", re.compile(r"\b(?:class|interface|enum)\s+([A-Za-z_]\w*)"))],
            "csharp": [("class", re.compile(r"\b(?:class|interface|record)\s+([A-Za-z_]\w*)"))],
            "ruby": [("function", re.compile(r"^\s*def\s+([A-Za-z_]\w*[!?=]?)", re.M))],
            "php": [("function", re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\("))],
            "rust": [
                ("function", re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)", re.M)),
                ("type", re.compile(r"^\s*(?:pub\s+)?(?:struct|enum|trait)\s+([A-Za-z_]\w*)", re.M)),
            ],
            "terraform": [("resource", re.compile(r'^\s*resource\s+"[^"]+"\s+"([^"]+)"', re.M))],
        }
        symbols: list[tuple[str, str, int]] = []
        for kind, pattern in patterns.get(language, []):
            for match in pattern.finditer(content):
                line = content.count("\n", 0, match.start()) + 1
                name = match.group(1)
                symbols.append(("test" if name.lower().startswith("test") else kind, name, line))
        return symbols

    def context_for(self, path: str, max_neighbors: int) -> str:
        symbols = self.connection.execute(
            "SELECT kind, name, line FROM nodes WHERE path = ? AND kind != 'file' ORDER BY line",
            (path,),
        ).fetchall()
        neighbors = self.connection.execute(
            """SELECT e.kind, n.kind, n.name, n.path FROM edges e JOIN nodes n ON n.id = e.target
               WHERE e.source = ? LIMIT ?""",
            (f"file:{path}", max_neighbors),
        ).fetchall()
        inbound = self.connection.execute(
            """SELECT e.kind, n.kind, n.name, n.path FROM edges e JOIN nodes n ON n.id = e.source
               WHERE e.target IN (SELECT id FROM nodes WHERE path = ?) LIMIT ?""",
            (path, max_neighbors),
        ).fetchall()
        missing = [row[0] for row in self.connection.execute(
            "SELECT line FROM coverage WHERE path = ? AND covered = 0 ORDER BY line LIMIT 50", (path,)
        )]
        parts = [f"Graph context for /{path}:"]
        if symbols:
            parts.append("Symbols: " + ", ".join(f"{kind} {name}@{line}" for kind, name, line in symbols))
        if neighbors:
            parts.append("Edges: " + ", ".join(f"{edge}->{kind}:{name}({target_path})" for edge, kind, name, target_path in neighbors))
        if inbound:
            parts.append("Inbound: " + ", ".join(f"{edge}<-{kind}:{name}({source_path})" for edge, kind, name, source_path in inbound))
        if missing:
            parts.append("Measured uncovered lines: " + ", ".join(map(str, missing)))
        return "\n".join(parts)
