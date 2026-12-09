"""Ledger: every scan, verdict, approval, and deny-list change is a
NexusOne hash-chained event (SQLiteBackend).

Fail-soft by design: if the ledger append fails, the scan still
produces its verdict and a warning is printed to stderr. A broken
ledger must never turn a scan into a silent non-answer.
"""
from __future__ import annotations

import sys
from pathlib import Path

from nexus_one.memory import SQLiteBackend

VERDICT_EVENT = "skill_gate_verdict"
DENYLIST_EVENT = "skill_gate_denylist_add"
ALLOWLIST_EVENT = "skill_gate_allowlist_add"
APPROVAL_EVENT = "skill_gate_approval"


class SkillGateLedger:
    """Thin fail-soft wrapper around the NexusOne SQLite ledger."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.backend = SQLiteBackend(self.db_path)

    def append(self, event_type: str, payload: dict):
        """Append an event; return the Event, or None (with a printed
        warning) if the append failed. The caller keeps going."""
        try:
            return self.backend.append_event(event_type, payload)
        except Exception as exc:  # noqa: BLE001 — fail-soft is the point
            print(f"WARNING: ledger append failed ({event_type}): {exc}", file=sys.stderr)
            return None

    def verify_chain(self) -> bool:
        """True only if the whole hash chain recomputes cleanly."""
        try:
            return bool(self.backend.verify_chain())
        except Exception:  # noqa: BLE001 — an unreadable chain is not valid
            return False

    def list_verdicts(self) -> list:
        """All recorded verdict payloads, in ledger order."""
        return [ev.payload for ev in self.backend.replay() if ev.type == VERDICT_EVENT]

    def list_events(self) -> list:
        """All recorded events, in ledger order."""
        return [ev.to_dict() for ev in self.backend.replay()]

    def event_count(self) -> int:
        return len(self.backend.replay())

    def close(self) -> None:
        self.backend.close()
