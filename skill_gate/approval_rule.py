"""The quarantine-approval rule in plain Python (the reference verdict).

Rule (policy version ``skillgate-approval-v1``, mirrored in
``policies/approval.cedar``): a quarantined skill may be approved only
when *all* of these hold --

- the approver is a human (an agent approver is never enough),
- the approver is named (non-empty after normalization),
- the item is still ``pending`` with verdict ``quarantine``, and
- the approver is not the skill's claimed author (no self-approval).

Before this spike the Python gate checked only the non-empty name, so
the claimed author could approve their own quarantined skill by typing
their name. The self-approval and approver-kind conditions close that
path where a claimed author was recorded.

Honest limits: names are unauthenticated strings. Normalization
(strip, collapse whitespace, case-fold) stops trivial respellings of
the same name; it cannot stop a person typing a different name, and
when no claimed author was recorded there is nothing to compare
against. This rule governs the recorded identities, not real-world
identity. No scanner output feeds this decision.
"""
from __future__ import annotations

POLICY_VERSION = "skillgate-approval-v1"


def normalize_name(name: str | None) -> str:
    """Canonical form for identity comparison: '' for missing/blank."""
    if not name:
        return ""
    return " ".join(str(name).split()).casefold()


def python_approval_decision(
    *,
    approver: str | None,
    approver_kind: str = "human",
    claimed_author: str | None = None,
    status: str = "pending",
    verdict: str = "quarantine",
) -> dict:
    """Reference decision: {'decision': 'allow'|'deny', 'reasons': [...]}."""
    reasons: list[str] = []
    approver_norm = normalize_name(approver)
    author_norm = normalize_name(claimed_author)
    if (approver_kind or "").strip().casefold() != "human":
        reasons.append(f"approver kind {approver_kind!r} is not human")
    if not approver_norm:
        reasons.append("approval requires a named human approver")
    if status != "pending":
        reasons.append(f"item is not pending (status={status!r})")
    if verdict != "quarantine":
        reasons.append(f"verdict is not quarantine (verdict={verdict!r})")
    if approver_norm and author_norm and approver_norm == author_norm:
        reasons.append("self-approval is forbidden: approver is the claimed author")
    return {
        "decision": "deny" if reasons else "allow",
        "reasons": reasons or ["named human approver, pending quarantine, not the claimed author"],
        "policyVersion": POLICY_VERSION,
    }
