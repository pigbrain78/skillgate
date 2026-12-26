"""Approvals: the human gate for quarantined skills.

A quarantined skill leaves quarantine only by a signed human approval by default
through the drquinn_v3 PendingApprovalStore. The store holds the exact
code that was evaluated, so an approval applies to what was checked —
never to a hash or a description alone. The store's rows are never
deleted; deciding one only changes its status, so the history of
approvals stays auditable.

The approval rule (``approval_rule.py``, policy version
``skillgate-approval-v3``, mirrored in Cedar at
``policies/approval.cedar``): the approver must be a named human, the
item must still be a pending quarantine, and the approver must not be
the skill's claimed author -- no self-approval by name or by key, and
no agent approver. SEC-014 fail-closed default: the approval must be
``signed-trusted`` (an Ed25519 signature over pending id, content
hash, decision, timestamp and approver, verified against a
registered key from ``local_identity``) *and* the submission must
carry a recorded author key fingerprint to compare against. The
author fingerprint comes only from the stored submission metadata;
a caller-supplied value that differs from (or tries to fill in for)
the stored one is refused, never used. The sole exception is the
explicit, labelled legacy opt-out ``allow_legacy_unsigned=True`` for
pre-v3 queues; records made under it carry their real authentication
mode (``unauthenticated-name-only`` / ``signed-untrusted-key``) and
``legacyUnsignedOptOut: true``. A signature proves key-holder
approval, not legal identity. Cedar is a checker of this rule, never
the authority that approves; Python verifies the signature, Cedar
reasons over the verified key fingerprint.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from drquinn_v3.runtime.governance import PendingApprovalStore

from .approval_rule import normalize_fingerprint, normalize_name, python_approval_decision
from .ledger import APPROVAL_EVENT
from .local_identity import load_registry, verify_signature_block

APPROVAL_SIGNATURE_DOMAIN = "skillgate-approval-v3"
ALLOWLIST_SIGNATURE_DOMAIN = "skillgate-allowlist-v3"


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


def allowlist_payload(*, content_hash: str, approver: str, reason: str,
                      claimed_author: str | None = None,
                      author_key_fingerprint: str | None = None,
                      timestamp: str | None = None) -> dict:
    """The exact tuple a signed allow-list approval covers."""
    return {
        "contentHash": content_hash,
        "decision": "allowlist-add",
        "approver": approver,
        "reason": reason,
        "claimedAuthor": claimed_author,
        "authorKeyFingerprint": author_key_fingerprint,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
    }


def sign_allowlist(signer, **kwargs) -> dict:
    """Signature block over the allow-list payload (public material only)."""
    payload = allowlist_payload(**kwargs)
    block = signer.signature_block(ALLOWLIST_SIGNATURE_DOMAIN, payload,
                                   signed_at=payload["timestamp"])
    block["payload"] = payload
    return block


def _resolve_registry(registry):
    """Registry dict from a dict, a path, or the SkillGate default.

    A malformed/unreadable registry raises (fail closed); it is never
    silently treated as empty, which would downgrade trust quietly.
    """
    if registry is None:
        return load_registry()
    if isinstance(registry, dict):
        return registry
    return load_registry(registry)


def verify_signed_block(block, domain: str, expected: dict, registry) -> tuple[str, str]:
    """Verify a pre-made signature block against expected payload fields.

    Returns ``(signature_mode, approver_key_fingerprint)``. Raises
    ValueError on a missing/mismatched payload or an invalid
    signature. ``expected`` values must match the payload exactly,
    except ``approver``, which is compared after name normalization.
    """
    payload = block.get("payload") if isinstance(block, dict) else None
    if not isinstance(payload, dict):
        raise ValueError("approval signature block has no payload")
    mismatched = []
    for key, value in expected.items():
        if key == "approver":
            if normalize_name(payload.get(key)) != normalize_name(value):
                mismatched.append(key)
        elif payload.get(key) != value:
            mismatched.append(key)
    if mismatched or not payload.get("timestamp"):
        raise ValueError(
            "approval signature payload does not match this item "
            f"(mismatched: {mismatched or ['timestamp']})")
    outcome = verify_signature_block(
        block, domain, payload, registry=_resolve_registry(registry))
    if outcome["mode"] == "signed-invalid":
        raise ValueError(
            "approval signature invalid: " + "; ".join(outcome["errors"]))
    return outcome["mode"], outcome["fingerprint"]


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
                registry=None, require_signed: bool = True,
                allow_legacy_unsigned: bool = False,
                timestamp: str | None = None) -> dict:
        """Approve a quarantined skill by named human approval.

        Fail-closed default (SEC-014): a ``signed-trusted`` signature
        and a recorded author key fingerprint are both required.
        Raises ValueError when the approval rule denies (missing or
        non-human approver, self-approval by name or key, item not a
        pending quarantine, invalid/mismatched signature, missing
        author key, or a required registered signature absent),
        KeyError for an unknown id. ``signer`` (a LocalIdentity)
        signs here; ``signature_block`` is a pre-made
        ``sign_approval`` block. ``registry`` is a registry dict/path;
        default is the SkillGate registry
        (``~/.config/skillgate/registry.json``).

        ``author_key_fingerprint`` is accepted only as a consistency
        check: the stored submission metadata is authoritative, and
        a caller-supplied value that differs from it -- or that
        tries to supply one where none was stored -- is refused.
        ``allow_legacy_unsigned=True`` is the explicit, labelled
        compatibility opt-out; it never waives self-approval checks.
        """
        if not approver or not approver.strip():
            raise ValueError("approval requires a named human approver (--approver <name>)")
        pending = self.store.get(pending_id)  # KeyError for unknown id
        evaluation = pending.get("evaluation") or {}
        content_hash = evaluation.get("contentHash") or hashlib.sha256(
            str(pending.get("code") or "").encode("utf-8")).hexdigest()
        stored_author_fp = normalize_fingerprint(
            evaluation.get("authorKeyFingerprint")) or None
        if author_key_fingerprint is not None:
            supplied = normalize_fingerprint(author_key_fingerprint) or None
            if supplied != stored_author_fp:
                raise ValueError(
                    "caller-supplied author key fingerprint does not "
                    "match the stored submission metadata; the stored "
                    "metadata is authoritative and cannot be overridden "
                    "or filled in at approval time")
        author_fp = stored_author_fp
        signature_mode = "unauthenticated-name-only"
        approver_fp = None
        block = signature_block
        if signer is not None and block is None:
            block = sign_approval(
                signer, pending_id=pending_id, content_hash=content_hash,
                timestamp=timestamp, approver=approver.strip())
        if block is not None:
            signature_mode, approver_fp = verify_signed_block(
                block, APPROVAL_SIGNATURE_DOMAIN,
                {"pendingId": pending_id, "contentHash": content_hash,
                 "decision": "approved", "approver": approver.strip()},
                registry)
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
            allow_legacy_unsigned=allow_legacy_unsigned,
        )
        if decision["decision"] != "allow":
            raise ValueError(
                "approval denied by rule "
                f"{decision['policyVersion']}: " + "; ".join(decision["reasons"]))
        record = dict(self.store.decide(pending_id, "approved", approver.strip()))
        record["authentication"] = signature_mode
        record["approverKeyFingerprint"] = approver_fp
        record["authorKeyFingerprint"] = author_fp
        record["legacyUnsignedOptOut"] = bool(allow_legacy_unsigned)
        record["policyVersion"] = decision["policyVersion"]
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
                "legacyUnsignedOptOut": bool(allow_legacy_unsigned),
                "contentHash": content_hash,
                "approvalSignature": block,
                "policyVersion": decision["policyVersion"],
            })
        return record

    def list_pending(self) -> list:
        return self.store.list_pending()

    def get(self, pending_id: str) -> dict:
        return self.store.get(pending_id)
