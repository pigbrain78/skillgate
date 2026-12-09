"""Deny-list and pattern allow-list, both keyed by content hash.

Deny-list: denied content hashes with the reason, the violations that
denied them, the date added, and a review date. A deny never silently
becomes an allow — there is no removal API.

Pattern allow-list: the human-review path for code the gate denies
but a named human has read and approved (DESIGN.md §4 scenario 7:
an installer that legitimately uses ``subprocess`` + ``open``).
An entry covers one exact content hash only — the exact code the
human read — plus the approver, the reason, and the date added.
Precedence when a hash is on both lists: the most recent decision
wins (compared on the recorded timestamp), and both decisions stay
in the ledger. A human review that post-dates the automatic denial
supersedes it; a later denial supersedes an earlier allow-listing.
Neither decision is ever silent or deleted.

Both stores are plain JSON files in the state directory.
"""
from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

REVIEW_AFTER_DAYS = 90


def _load(path: Path) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _save(path: Path, entries: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(entries, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


class DenyList:
    """Deny-list by content hash."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._entries = _load(self.path)

    def get(self, content_hash: str) -> dict | None:
        return self._entries.get(content_hash)

    def add(self, content_hash: str, reason: str, violations: list) -> dict:
        today = date.today()
        entry = {
            "contentHash": content_hash,
            "reason": reason,
            "violations": list(violations),
            "addedDate": today.isoformat(),
            "addedDateTime": datetime.now(timezone.utc).isoformat(),
            "reviewDate": (today + timedelta(days=REVIEW_AFTER_DAYS)).isoformat(),
        }
        self._entries[content_hash] = entry
        _save(self.path, self._entries)
        return entry

    def list_entries(self) -> list:
        return [self._entries[k] for k in sorted(self._entries)]


class PatternAllowList:
    """Human-reviewed known-pattern allow-list, by content hash."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._entries = _load(self.path)

    def get(self, content_hash: str) -> dict | None:
        return self._entries.get(content_hash)

    def add(self, content_hash: str, *, approver: str, reason: str) -> dict:
        if not approver or not approver.strip():
            raise ValueError("an allow-list entry requires a named human approver")
        if not reason or not reason.strip():
            raise ValueError("an allow-list entry requires a recorded reason")
        entry = {
            "contentHash": content_hash,
            "approver": approver.strip(),
            "reason": reason.strip(),
            "addedDate": date.today().isoformat(),
            "addedDateTime": datetime.now(timezone.utc).isoformat(),
        }
        self._entries[content_hash] = entry
        _save(self.path, self._entries)
        return entry

    def list_entries(self) -> list:
        return [self._entries[k] for k in sorted(self._entries)]
