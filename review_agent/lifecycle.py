from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from .models import Finding, FindingLifecycleState


SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_lifecycle(
  fingerprint TEXT PRIMARY KEY,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  last_seen_revision TEXT,
  status TEXT NOT NULL CHECK(status IN ('open', 'resolved'))
);
CREATE INDEX IF NOT EXISTS finding_lifecycle_status_idx ON finding_lifecycle(status);
"""


@dataclass(frozen=True)
class LifecycleSummary:
    opened: int = 0
    reappeared: int = 0
    resolved: tuple[str, ...] = ()


class FindingLifecycleStore:
    """Tracks observed findings without changing baseline or suppression policy.

    Resolution is only safe after a complete repository scan. Diff scans therefore update
    observations but never resolve findings that happen to be outside the current diff.
    """

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path)
        self.connection.executescript(SCHEMA)

    def close(self) -> None:
        self.connection.close()

    def reconcile(
        self,
        findings: Sequence[Finding],
        *,
        revision: str | None,
        complete_snapshot: bool,
    ) -> LifecycleSummary:
        now = datetime.now(timezone.utc).isoformat()
        observed = {finding.fingerprint for finding in findings}
        opened = 0
        reappeared = 0
        for finding in findings:
            row = self.connection.execute(
                "SELECT status FROM finding_lifecycle WHERE fingerprint = ?", (finding.fingerprint,)
            ).fetchone()
            if row is None:
                finding.lifecycle_state = FindingLifecycleState.NEW
                opened += 1
                self.connection.execute(
                    """INSERT INTO finding_lifecycle(
                    fingerprint, first_seen_at, last_seen_at, last_seen_revision, status
                    ) VALUES (?, ?, ?, ?, 'open')""",
                    (finding.fingerprint, now, now, revision),
                )
            elif row[0] == "resolved":
                finding.lifecycle_state = FindingLifecycleState.REAPPEARED
                reappeared += 1
                self.connection.execute(
                    """UPDATE finding_lifecycle
                    SET last_seen_at = ?, last_seen_revision = ?, status = 'open'
                    WHERE fingerprint = ?""",
                    (now, revision, finding.fingerprint),
                )
            else:
                finding.lifecycle_state = FindingLifecycleState.OPEN
                self.connection.execute(
                    """UPDATE finding_lifecycle
                    SET last_seen_at = ?, last_seen_revision = ? WHERE fingerprint = ?""",
                    (now, revision, finding.fingerprint),
                )

        resolved: tuple[str, ...] = ()
        if complete_snapshot:
            rows = self.connection.execute(
                "SELECT fingerprint FROM finding_lifecycle WHERE status = 'open'"
            ).fetchall()
            resolved = tuple(sorted(fingerprint for (fingerprint,) in rows if fingerprint not in observed))
            if resolved:
                self.connection.executemany(
                    "UPDATE finding_lifecycle SET status = 'resolved' WHERE fingerprint = ?",
                    [(fingerprint,) for fingerprint in resolved],
                )
        self.connection.commit()
        return LifecycleSummary(opened=opened, reappeared=reappeared, resolved=resolved)
