"""Intake: identity + provenance for every scanned file.

Every verdict attaches to a SHA-256 content hash plus provenance
(source path, arrival time, claimed author when given). The hash is
the identity: the deny-list and the allow-list are both keyed by it,
never by file name.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class IntakeRecord:
    """Provenance attached to a verdict."""

    content_hash: str
    source: str
    arrival_time: str
    claimed_author: str | None
    size_bytes: int
    suffix: str

    def to_dict(self) -> dict:
        return {
            "contentHash": self.content_hash,
            "source": self.source,
            "arrivalTime": self.arrival_time,
            "claimedAuthor": self.claimed_author,
            "sizeBytes": self.size_bytes,
            "suffix": self.suffix,
        }


def sha256_hex(data: bytes) -> str:
    """SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def read_intake(path: str | Path, claimed_author: str | None = None) -> tuple[bytes, IntakeRecord]:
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
    )
    return data, record
