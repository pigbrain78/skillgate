"""Approvals: the human gate for quarantined skills.

A quarantined skill leaves quarantine only by a named human approval
through the drquinn_v3 PendingApprovalStore. The store holds the exact
code that was evaluated, so an approval applies to what was checked —
never to a hash or a description alone. The store's rows are never
deleted; deciding one only changes its status, so the history of
approvals stays auditable.

The approval rule (``approval_rule.py``, policy version
``skillgate-approval-v2``, mirrored in Cedar at
``policies/approval.cedar``): the approver must be a named human, the
item must still be a pending quarantine, and the approver must not be
the skill's claimed author -- no self-approval by name or by key, and
no agent approver. Spike D: an approval may carry an Ed25519
signature over (pending id, content hash, decision, timestamp) from
a local identity key (``local_identity``, key outside any repo).
Modes are labelled in the ledger and never silently upgraded:
``unauthenticated-name-only``, ``signed-untrusted-key``,
``signed-trusted`` (registered key). ``require_signed=True`` accepts
only ``signed-trusted``. A signature proves key-holder approval, not
legal identity. Cedar is a checker of this rule, never the authority
that approves; Python verifies the signature, Cedar reasons over the
verified key fingerprint.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from drquinn_v3.runtime.governance import PendingApprovalStore

from .approval_rule import python_approval_decision
from .ledger import APPROVAL_EVENT
from .local_identity import load_registry, verify_signature_block

APPROVAL_SIGNATURE_DOMAIN = "skillgate-approval-v2"


def approval_payload(*, pending_id: str, content_hash: str,
                     decision: str = "approved",
                     timestamp: str | None = None,
                     approver: str | None = None) -> dict:
    """The exact tuple a signed approval covers."""
    return {
        "pendingId": pending_id,
        "contentHash": content_hash,
        "decision": decision,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "approver": approver,
    }


def sign_approval(signer, *, pending_id: str, content_hash: str,
                  decision: str = "approved",
                  timestamp: str | None = None,
                  approver: str | None = None) -> dict:
    """Signature block over the approval payload (public material only)."""
    payload = approval_payload(pending_id=pending_id,
                               content_hash=content_hash, decision=decision,
                               timestamp=timestamp, approver=approver)
    block = signer.signature_block(APPROVAL_SIGNATURE_DOMAIN, payload,
                                   signed_at=payload["timestamp"])
    block["payload"] = payload
    return block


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
                approver_kind: str = "human", *,
                signer=None, signature_block: dict | None = None,
                author_key_fingerprint: str | None = None,
                registry=None, require_signed: bool = False,
                timestamp: str | None = None) -> dict:
        """Approve a quarantined skill by named human approval.

        Raises ValueError when the approval rule denies (missing or
        non-human approver, self-approval by name or key, item not a
        pending quarantine, invalid/mismatched signature, or a
        required registered signature absent), KeyError for an
        unknown id. ``signer`` (a LocalIdentity) signs here;
        ``signature_block`` is a pre-made ``sign_approval`` block.
        ``registry`` is a registry dict/path; default is the local
        Spike D registry when it exists.
        """
        if not approver or not approver.strip():
            raise ValueError("approval requires a named human approver (--approver <name>)")
        pending = self.store.get(pending_id)  # KeyError for unknown id
        evaluation = pending.get("evaluation") or {}
        content_hash = evaluation.get("contentHash") or hashlib.sha256(
            str(pending.get("code") or "").encode("utf-8")).hexdigest()
        author_fp = (author_key_fingerprint
                     or evaluation.get("authorKeyFingerprint"))
        signature_mode = "unauthenticated-name-only"
        approver_fp = None
        block = signature_block
        if signer is not None and block is None:
            block = sign_approval(
                signer, pending_id=pending_id, content_hash=content_hash,
                timestamp=timestamp, approver=approver.strip())
        if block is not None:
            payload = block.get("payload") if isinstance(block, dict) else None
            if not isinstance(payload, dict):
                raise ValueError("approval signature block has no payload")
            expected = {"pendingId": pending_id, "contentHash": content_hash,
                        "decision": "approved"}
            mismatched = [k for k, v in expected.items()
                          if payload.get(k) != v]
            if mismatched or not payload.get("timestamp"):
                raise ValueError(
                    "approval signature payload does not match this "
                    f"quarantine item (mismatched: {mismatched or ['timestamp']})")
            reg = registry
            if reg is None:
                try:
                    reg = load_registry()
                except Exception:
                    reg = {}
            elif not isinstance(reg, dict):
                reg = load_registry(reg)
            outcome = verify_signature_block(
                block, APPROVAL_SIGNATURE_DOMAIN, payload, registry=reg)
            if outcome["mode"] == "signed-invalid":
                raise ValueError(
                    "approval signature invalid: " + "; ".join(outcome["errors"]))
            signature_mode = outcome["mode"]
            approver_fp = outcome["fingerprint"]
        decision = python_approval_decision(
            approver=approver,
            approver_kind=approver_kind,
            claimed_author=evaluation.get("claimedAuthor"),
            status=pending.get("status", ""),
            verdict=evaluation.get("verdict", ""),
            approver_key_fingerprint=approver_fp,
            author_key_fingerprint=author_fp,
            signature_mode=signature_mode,
            require_signed=require_signed,
        )
        if decision["decision"] != "allow":
            raise ValueError(
                "approval denied by rule "
                f"{decision['policyVersion']}: " + "; ".join(decision["reasons"]))
        record = dict(self.store.decide(pending_id, "approved", approver.strip()))
        record["authentication"] = signature_mode
        record["approverKeyFingerprint"] = approver_fp
        record["contentHash"] = content_hash
        if block is not None:
            record["approvalSignature"] = block
        if self.ledger is not None:
            self.ledger.append(APPROVAL_EVENT, {
                "pendingId": pending_id,
                "candidateName": record["candidateName"],
                "approver": approver.strip(),
                "status": "approved",
                "authentication": signature_mode,
                "approverKeyFingerprint": approver_fp,
                "authorKeyFingerprint": author_fp,
                "contentHash": content_hash,
                "approvalSignature": block,
                "policyVersion": decision["policyVersion"],
            })
        return record

    def list_pending(self) -> list:
        return self.store.list_pending()

    def get(self, pending_id: str) -> dict:
        return self.store.get(pending_id)
