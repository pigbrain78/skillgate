"""Intake: identity + provenance for every scanned file.

Every verdict attaches to a SHA-256 content hash plus provenance
(source path, arrival time, claimed author and the author's key
fingerprint when given at submission time). The hash is the
identity: the deny-list and the allow-list are both keyed by it,
never by file name.

The author key fingerprint recorded here is the *stored submission
metadata* the approval rule later compares the approver's verified
key against (SEC-014). It is captured at scan/submission time and
is never accepted from the approver at approval time.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


def validate_author_key_fingerprint(fingerprint: str | None) -> str | None:
    """Normalize a recorded author key fingerprint, or raise.

    A fingerprint is the full SHA-256 hex of a raw Ed25519 public
    key (see ``local_identity.fingerprint``). Malformed values fail
    closed at intake rather than being stored as unusable metadata
    that later approvals would have to guess about.
    """
    if fingerprint is None:
        return None
    normalized = str(fingerprint).strip().casefold()
    if not normalized:
        return None
    if not _FINGERPRINT_RE.match(normalized):
        raise ValueError(
            "author key fingerprint must be 64 hex characters "
            "(SHA-256 of the author's raw Ed25519 public key)")
    return normalized


@dataclass(frozen=True)
class IntakeRecord:
    """Provenance attached to a verdict."""

    content_hash: str
    source: str
    arrival_time: str
    claimed_author: str | None
    size_bytes: int
    suffix: str
    author_key_fingerprint: str | None = None

    def to_dict(self) -> dict:
        return {
            "contentHash": self.content_hash,
            "source": self.source,
            "arrivalTime": self.arrival_time,
            "claimedAuthor": self.claimed_author,
            "authorKeyFingerprint": self.author_key_fingerprint,
            "sizeBytes": self.size_bytes,
            "suffix": self.suffix,
        }


def sha256_hex(data: bytes) -> str:
    """SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def read_intake(path: str | Path, claimed_author: str | None = None,
                author_key_fingerprint: str | None = None,
                ) -> tuple[bytes, IntakeRecord]:
    """Read a file and build its intake record.

    Raises FileNotFoundError if the path does not exist, and
    IsADirectoryError for directories. Reading is the only file
    access intake performs.
    """
    p = Path(path)
    data = p.read_bytes()
    record = IntakeRecord(
        content_hash=sha256_hex(data),
        source=str(p),
        arrival_time=datetime.now(timezone.utc).isoformat(),
        claimed_author=claimed_author,
        size_bytes=len(data),
        suffix=p.suffix.lower(),
        author_key_fingerprint=validate_author_key_fingerprint(
            author_key_fingerprint),
    )
    return data, record
