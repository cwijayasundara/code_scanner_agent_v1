from pathlib import Path

from review_agent.lifecycle import FindingLifecycleStore
from review_agent.models import Confidence, Finding, FindingLifecycleState, Severity


def finding() -> Finding:
    return Finding(
        id="F-1",
        category="security",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Unsafe call",
        file="app.py",
        why_it_matters="Impact",
        recommendation="Fix it",
        source="builtin-static",
    )


def test_lifecycle_tracks_open_resolved_and_reappeared_findings(tmp_path: Path) -> None:
    store = FindingLifecycleStore(tmp_path / "findings.sqlite")
    try:
        first = finding()
        initial = store.reconcile([first], revision="one", complete_snapshot=True)
        assert initial.opened == 1
        assert first.lifecycle_state == FindingLifecycleState.NEW

        repeated = finding()
        second = store.reconcile([repeated], revision="two", complete_snapshot=True)
        assert second.opened == 0
        assert repeated.lifecycle_state == FindingLifecycleState.OPEN

        resolved = store.reconcile([], revision="three", complete_snapshot=True)
        assert resolved.resolved == (repeated.fingerprint,)

        returned = finding()
        reappeared = store.reconcile([returned], revision="four", complete_snapshot=True)
        assert reappeared.reappeared == 1
        assert returned.lifecycle_state == FindingLifecycleState.REAPPEARED
    finally:
        store.close()


def test_diff_scan_never_resolves_unseen_findings(tmp_path: Path) -> None:
    store = FindingLifecycleStore(tmp_path / "findings.sqlite")
    try:
        item = finding()
        store.reconcile([item], revision="one", complete_snapshot=True)
        result = store.reconcile([], revision="two", complete_snapshot=False)
        assert result.resolved == ()
    finally:
        store.close()
