"""The quarantine-approval rule in plain Python (the reference verdict).

Rule (policy version ``skillgate-approval-v3``, mirrored in
``policies/approval.cedar``): a quarantined skill may be approved only
when *all* of these hold --

- the approver is a human (an agent approver is never enough),
- the approver is named (non-empty after normalization),
- the item is still ``pending`` with verdict ``quarantine``,
- the approver is not the skill's claimed author (no self-approval),
  by name *and* by key: the same Ed25519 key under a different
  display name is still self-approval, and
- by default (SEC-014, fail closed) the approval is
  ``signed-trusted`` -- a signature verified against a registered
  key -- *and* a recorded author key fingerprint exists to compare
  against. Name-only and untrusted-key approvals are denied, as is
  an approval where no author key was recorded at submission time.

The only way past the last condition is the explicit, labelled
legacy opt-out ``allow_legacy_unsigned=True``. It exists for
compatibility with pre-v3 queues; every record made under it is
labelled with its real authentication mode and
``legacyUnsignedOptOut: true``. Passing ``require_signed=False``
without that flag is itself a denial, so there is no unlabelled
opt-out. Self-approval by name or by a known key is denied even
under the legacy opt-out.

Honest limits: names are unauthenticated strings; normalization
stops trivial respellings, not a different typed name. A verified
signature proves the holder of that key approved, not legal identity.
The author key fingerprint is only as trustworthy as the submission
metadata that recorded it -- which is why it must come from that
stored metadata, never from the approver at approval time. No
scanner output feeds this decision.
"""
from __future__ import annotations

POLICY_VERSION = "skillgate-approval-v3"


def normalize_name(name: str | None) -> str:
    """Canonical form for identity comparison: '' for missing/blank."""
    if not name:
        return ""
    return " ".join(str(name).split()).casefold()


def normalize_fingerprint(fingerprint: str | None) -> str:
    """Canonical fingerprint form: '' for missing/blank."""
    return (fingerprint or "").strip().casefold()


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
    require_signed: bool = True,
    allow_legacy_unsigned: bool = False,
) -> dict:
    """Reference decision: {'decision': 'allow'|'deny', 'reasons': [...]}.

    Fail-closed default: a registered signature and a recorded author
    key fingerprint are both required. ``allow_legacy_unsigned`` is
    the explicit, labelled compatibility opt-out; it waives only
    those two requirements, never the self-approval checks.
    """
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
    approver_fp = normalize_fingerprint(approver_key_fingerprint)
    author_fp = normalize_fingerprint(author_key_fingerprint)
    if approver_fp and author_fp and approver_fp == author_fp:
        reasons.append(
            "self-approval by key is forbidden: approver key is the "
            "author key, whatever display name was used")
    if not require_signed and not allow_legacy_unsigned:
        reasons.append(
            "require_signed=False without the explicit labelled "
            "allow_legacy_unsigned opt-out is not accepted")
    if not allow_legacy_unsigned:
        if signature_mode != "signed-trusted":
            reasons.append(
                "registered signature required but approval authentication "
                f"is {signature_mode!r}, not 'signed-trusted'")
        if signature_mode == "signed-trusted" and not approver_fp:
            reasons.append(
                "signed-trusted approval carries no verified approver "
                "key fingerprint")
        if not author_fp:
            reasons.append(
                "recorded author key fingerprint required: none was "
                "stored with the submission, so self-approval by key "
                "cannot be ruled out")
    return {
        "decision": "deny" if reasons else "allow",
        "reasons": reasons or [
            "named human approver, pending quarantine, not the claimed "
            f"author (authentication: {signature_mode}"
            + (", legacy unsigned opt-out" if allow_legacy_unsigned else "")
            + ")"],
        "policyVersion": POLICY_VERSION,
        "signatureMode": signature_mode,
        "legacyUnsignedOptOut": bool(allow_legacy_unsigned),
    }
