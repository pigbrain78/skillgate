"""Approvals: the human gate for quarantined skills.

A quarantined skill leaves quarantine only by a named human approval
through the drquinn_v3 PendingApprovalStore. The store holds the exact
code that was evaluated, so an approval applies to what was checked —
never to a hash or a description alone. The store's rows are never
deleted; deciding one only changes its status, so the history of
approvals stays auditable.

The approval rule (``approval_rule.py``, policy version
``skillgate-approval-v1``, mirrored in Cedar at
``policies/approval.cedar``): the approver must be a named human, the
item must still be a pending quarantine, and the approver must not be
the skill's claimed author -- no self-approval, and no agent approver.
Names are unauthenticated strings; the rule governs the recorded
identities (see ``approval_rule`` for the honest limits). Cedar is a
checker of this rule, never the authority that approves.
"""
from __future__ import annotations

from pathlib import Path

from drquinn_v3.runtime.governance import PendingApprovalStore

from .approval_rule import python_approval_decision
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

    def approve(self, pending_id: str, approver: str,
                approver_kind: str = "human") -> dict:
        """Approve a quarantined skill by named human approval.

        Raises ValueError when the approval rule denies (missing or
        non-human approver, self-approval by the claimed author, item
        not a pending quarantine), KeyError for an unknown id.
        """
        if not approver or not approver.strip():
            raise ValueError("approval requires a named human approver (--approver <name>)")
        pending = self.store.get(pending_id)  # KeyError for unknown id
        evaluation = pending.get("evaluation") or {}
        decision = python_approval_decision(
            approver=approver,
            approver_kind=approver_kind,
            claimed_author=evaluation.get("claimedAuthor"),
            status=pending.get("status", ""),
            verdict=evaluation.get("verdict", ""),
        )
        if decision["decision"] != "allow":
            raise ValueError(
                "approval denied by rule "
                f"{decision['policyVersion']}: " + "; ".join(decision["reasons"]))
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
