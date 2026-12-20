"""The quarantine-approval rule in plain Python (the reference verdict).

Rule (policy version ``skillgate-approval-v2``, mirrored in
``policies/approval.cedar``): a quarantined skill may be approved only
when *all* of these hold --

- the approver is a human (an agent approver is never enough),
- the approver is named (non-empty after normalization),
- the item is still ``pending`` with verdict ``quarantine``,
- the approver is not the skill's claimed author (no self-approval),
  by name *and*, when key fingerprints are known, by key: the same
  Ed25519 key under a different display name is still self-approval
  (Spike D), and
- when a registered signature is required, the approval signature
  verified against a registry key (``signed-trusted``); name-only and
  untrusted-key approvals are denied in that mode, and labelled
  ``unauthenticated-name-only`` / ``signed-untrusted-key`` otherwise.

Before this spike the Python gate checked only the non-empty name, so
the claimed author could approve their own quarantined skill by typing
their name. The self-approval and approver-kind conditions close that
path where a claimed author was recorded.

Honest limits: names are unauthenticated strings; normalization
stops trivial respellings, not a different typed name. A verified
signature proves the holder of that key approved, not legal identity.
When no author key fingerprint was recorded there is no key to compare
against. No scanner output feeds this decision.
"""
from __future__ import annotations

POLICY_VERSION = "skillgate-approval-v2"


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
    approver_key_fingerprint: str | None = None,
    author_key_fingerprint: str | None = None,
    signature_mode: str = "unauthenticated-name-only",
    require_signed: bool = False,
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
    approver_fp = (approver_key_fingerprint or "").strip().casefold()
    author_fp = (author_key_fingerprint or "").strip().casefold()
    if approver_fp and author_fp and approver_fp == author_fp:
        reasons.append(
            "self-approval by key is forbidden: approver key is the "
            "author key, whatever display name was used")
    if require_signed and signature_mode != "signed-trusted":
        reasons.append(
            "registered signature required but approval authentication "
            f"is {signature_mode!r}, not 'signed-trusted'")
    return {
        "decision": "deny" if reasons else "allow",
        "reasons": reasons or [
            "named human approver, pending quarantine, not the claimed "
            f"author (authentication: {signature_mode})"],
        "policyVersion": POLICY_VERSION,
        "signatureMode": signature_mode,
    }
