"""Approvals: the human gate for quarantined skills.

A quarantined skill leaves quarantine only by a named human approval
through the drquinn_v3 PendingApprovalStore. The store holds the exact
code that was evaluated, so an approval applies to what was checked —
never to a hash or a description alone. The store's rows are never
deleted; deciding one only changes its status, so the history of
approvals stays auditable.

An approval requires a non-empty approver name. There is no
agent self-approval path: an empty approver is rejected.
"""
from __future__ import annotations

from pathlib import Path

from drquinn_v3.runtime.governance import PendingApprovalStore

from .ledger import APPROVAL_EVENT


class ApprovalQueue:
    """Quarantine queue backed by the drquinn_v3 PendingApprovalStore."""

    def __init__(self, db_path: str | Path, ledger=None):
        self.store = PendingApprovalStore(db_path)
        self.ledger = ledger

    def submit_quarantine(self, *, candidate_name: str, code: str, verdict: dict) -> str:
        """Hold a quarantined skill for human review. Returns the
        pending id the approver uses later."""
        return self.store.submit(
            candidate_name=candidate_name,
            code=code,
            failure_context={},
            expected_output=None,
            is_foreign=True,
            evaluation=verdict,
        )

    def approve(self, pending_id: str, approver: str) -> dict:
        """Approve a quarantined skill by named human approval.

        Raises ValueError for a missing approver, KeyError for an
        unknown id, and ValueError if the item was already decided.
        """
        if not approver or not approver.strip():
            raise ValueError("approval requires a named human approver (--approver <name>)")
        record = self.store.decide(pending_id, "approved", approver.strip())
        if self.ledger is not None:
            self.ledger.append(APPROVAL_EVENT, {
                "pendingId": pending_id,
                "candidateName": record["candidateName"],
                "approver": approver.strip(),
                "status": "approved",
            })
        return record

    def list_pending(self) -> list:
        return self.store.list_pending()

    def get(self, pending_id: str) -> dict:
        return self.store.get(pending_id)
