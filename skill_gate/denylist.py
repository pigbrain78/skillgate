"""Deny-list and pattern allow-list, both keyed by content hash.

Deny-list: denied content hashes with the reason, the violations that
denied them, the date added, and a review date. A deny never silently
becomes an allow — there is no removal API.

Pattern allow-list: the human-review path for code the gate denies
but a named human has read and approved (DESIGN.md §4 scenario 7:
an installer that legitimately uses ``subprocess`` + ``open``).
An entry covers one exact content hash only — the exact code the
human read — plus the approver, the reason, and the date added.
Allow-listing is an approval and follows the same fail-closed rule
as quarantine approval (SEC-014): by default the entry must carry a
``signed-trusted`` authentication, the verified approver key
fingerprint, and the recorded author key fingerprint, with the two
keys distinct. The only exception is the explicit, labelled legacy
opt-out (``allow_legacy_unsigned=True``), recorded on the entry.
Signature *verification* happens in the caller
(``SkillGateScanner.allowlist_add``); this store refuses to persist
an entry whose recorded authentication does not meet the rule, so
an unsigned allow-list entry cannot be written by accident.
Precedence when a hash is on both lists: the most recent decision
wins (compared on the recorded timestamp), and both decisions stay
in the ledger. A human review that post-dates the automatic denial
supersedes it; a later denial supersedes an earlier allow-listing.
Neither decision is ever silent or deleted.

Both stores are plain JSON files in the state directory.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")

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

    def add(self, content_hash: str, *, approver: str, reason: str,
            claimed_author: str | None = None,
            author_key_fingerprint: str | None = None,
            approver_key_fingerprint: str | None = None,
            authentication: str = "unauthenticated-name-only",
            approval_signature: dict | None = None,
            allow_legacy_unsigned: bool = False) -> dict:
        if not approver or not approver.strip():
            raise ValueError("an allow-list entry requires a named human approver")
        if not reason or not reason.strip():
            raise ValueError("an allow-list entry requires a recorded reason")
        author_fp = (author_key_fingerprint or "").strip().casefold() or None
        approver_fp = (approver_key_fingerprint or "").strip().casefold() or None
        for label, fp in (("author", author_fp), ("approver", approver_fp)):
            if fp is not None and not _FINGERPRINT_RE.match(fp):
                raise ValueError(
                    f"allow-list {label} key fingerprint is malformed")
        if claimed_author and " ".join(approver.split()).casefold() == \
                " ".join(str(claimed_author).split()).casefold():
            raise ValueError(
                "self-approval is forbidden: approver is the claimed author")
        if author_fp and approver_fp and author_fp == approver_fp:
            raise ValueError(
                "self-approval by key is forbidden: approver key is the "
                "author key, whatever display name was used")
        if not allow_legacy_unsigned:
            if authentication != "signed-trusted":
                raise ValueError(
                    "allow-listing requires a registered signature by "
                    f"default; authentication is {authentication!r}, not "
                    "'signed-trusted' (explicit legacy opt-out required "
                    "for unsigned entries)")
            if not approver_fp:
                raise ValueError(
                    "signed-trusted allow-list entry carries no verified "
                    "approver key fingerprint")
            if not author_fp:
                raise ValueError(
                    "recorded author key fingerprint required for "
                    "allow-listing: none was stored with the submission, "
                    "so self-approval by key cannot be ruled out")
        entry = {
            "contentHash": content_hash,
            "approver": approver.strip(),
            "reason": reason.strip(),
            "claimedAuthor": claimed_author,
            "authorKeyFingerprint": author_fp,
            "approverKeyFingerprint": approver_fp,
            "authentication": authentication,
            "approvalSignature": approval_signature,
            "legacyUnsignedOptOut": bool(allow_legacy_unsigned),
            "addedDate": date.today().isoformat(),
            "addedDateTime": datetime.now(timezone.utc).isoformat(),
        }
        self._entries[content_hash] = entry
        _save(self.path, self._entries)
        return entry

    def list_entries(self) -> list:
        return [self._entries[k] for k in sorted(self._entries)]
