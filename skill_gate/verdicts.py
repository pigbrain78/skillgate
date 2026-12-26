"""Verdict vocabulary and the evasion list.

Verdicts: allow / quarantine / deny / unknown, each with reasons
attached, never a bare boolean. ``unknown`` is a first-class answer,
never a default allow.

Every verdict carries the evasion list: the classes of attack this
scanner *cannot* rule out. A clean verdict says "no violation found"
plus these blind spots — never "proven safe". Static analysis can
prove the presence of danger, never its absence.
"""
from __future__ import annotations

VERDICTS = ("allow", "quarantine", "deny", "unknown")

# Evasion classes the static gate + sandbox replay cannot rule out.
EVASION_CLASSES = [
    "dynamic code construction",
    "encoded payloads",
    "environment/time-gated behavior",
    "non-Python dependencies",
]

EVASION_NOTE = (
    "Static analysis can prove the presence of danger, never its absence. "
    "A clean verdict means 'no violation found' with the blind spots below "
    "still open; it never means the code is proven safe."
)


def make_verdict(
    *,
    verdict: str,
    content_hash: str,
    source: str,
    arrival_time: str,
    claimed_author: str | None,
    reasons: list,
    violations: list | None = None,
    ast_report: dict | None = None,
    replay: dict | None = None,
    deny_list_hit: bool = False,
    allow_list_hit: bool = False,
    deny_list_recorded: bool | None = None,
    pending_id: str | None = None,
    author_key_fingerprint: str | None = None,
    analysis_reused: bool = False,
    duplicate_of: str | None = None,
) -> dict:
    """Build one verdict record. Every verdict carries the evasion list."""
    if verdict not in VERDICTS:
        raise ValueError(f"unknown verdict: {verdict!r}")
    return {
        "verdict": verdict,
        "contentHash": content_hash,
        "source": source,
        "arrivalTime": arrival_time,
        "claimedAuthor": claimed_author,
        "authorKeyFingerprint": author_key_fingerprint,
        "reasons": list(reasons),
        "violations": list(violations or []),
        "ast": ast_report,
        "replay": replay,
        "evasion": {
            "cannotRuleOut": list(EVASION_CLASSES),
            "note": EVASION_NOTE,
        },
        "denyListHit": deny_list_hit,
        "allowListHit": allow_list_hit,
        "denyListRecorded": deny_list_recorded,
        "pendingId": pending_id,
        # Batch evidence (SEC-006): analysis may be reused for an
        # exact-byte duplicate, but this verdict record is this
        # submission's own. duplicateOf names the first submission
        # of the same exact bytes in the batch, if any.
        "analysisReused": analysis_reused,
        "duplicateOf": duplicate_of,
    }
