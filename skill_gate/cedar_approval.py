"""Cedar mirror of the quarantine-approval rule (optional dependency).

The Cedar policy in ``policies/approval.cedar`` (version
``skillgate-approval-v3``) is a second, independent expression of
``approval_rule.python_approval_decision``. This module evaluates it
with cedarpy, compares the two decisions on fixtures, and checks the
policy for a forbidden self-approval path.

Authority boundary: Cedar is a *checker*, not an authority. The Python
gate in ``approvals.py`` decides approvals; a Cedar Allow never
approves anything by itself, and no external scanner output is fed to
either decision. A disagreement is reported (with policy version and
input hash) for a human to resolve -- it is never silently resolved
in Cedar's favour.

cedarpy is optional (see pyproject.toml ``[project.optional-dependencies]``
``cedar``). If it is not installed, every function here that needs it
raises :class:`CedarUnavailableError`. Absence is an honest failure,
never a silent pass and never a fabricated Allow.
"""
from __future__ import annotations

import hashlib
import itertools
import json
from pathlib import Path

from .approval_rule import POLICY_VERSION, normalize_name, python_approval_decision

_POLICIES_DIR = Path(__file__).resolve().parent / "policies"
POLICY_PATH = _POLICIES_DIR / "approval.cedar"
SCHEMA_PATH = _POLICIES_DIR / "approval.cedarschema"


class CedarUnavailableError(RuntimeError):
    """cedarpy is not installed, so no Cedar decision can be made."""


def _load_cedarpy():
    try:
        import cedarpy
    except ImportError as exc:
        raise CedarUnavailableError(
            "cedarpy is not installed; the Cedar approval check cannot run "
            "and has NOT passed. Install the optional dependency "
            "(pip install 'skill-gate[cedar]' or cedarpy>=4.12.2,<5) to run it."
        ) from exc
    return cedarpy


def load_policy() -> str:
    return POLICY_PATH.read_text(encoding="utf-8")


def load_schema() -> str:
    return SCHEMA_PATH.read_text(encoding="utf-8")


def approval_input(
    *,
    approver: str | None,
    approver_kind: str = "human",
    claimed_author: str | None = None,
    status: str = "pending",
    verdict: str = "quarantine",
    content_hash: str = "",
    approver_key_fingerprint: str | None = None,
    author_key_fingerprint: str | None = None,
    signature_mode: str = "unauthenticated-name-only",
    allow_legacy_unsigned: bool = False,
) -> dict:
    """Canonical (normalized) input both decisions are made over."""
    return {
        "approver": normalize_name(approver),
        "approverKind": (approver_kind or "").strip().casefold(),
        "claimedAuthor": normalize_name(claimed_author),
        "status": status,
        "verdict": verdict,
        "contentHash": content_hash or "",
        "approverKeyFingerprint": (approver_key_fingerprint or "").strip().casefold(),
        "authorKeyFingerprint": (author_key_fingerprint or "").strip().casefold(),
        "signatureMode": (signature_mode or "").strip().casefold(),
        "legacyUnsignedOptOut": bool(allow_legacy_unsigned),
    }


def input_hash(canonical: dict) -> str:
    """SHA-256 of the canonical input + policy version, for reporting."""
    payload = json.dumps(
        {"policyVersion": POLICY_VERSION, "input": canonical},
        sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def cedar_approval_decision(
    *,
    approver: str | None,
    approver_kind: str = "human",
    claimed_author: str | None = None,
    status: str = "pending",
    verdict: str = "quarantine",
    content_hash: str = "",
    policy_text: str | None = None,
    approver_key_fingerprint: str | None = None,
    author_key_fingerprint: str | None = None,
    signature_mode: str = "unauthenticated-name-only",
    allow_legacy_unsigned: bool = False,
) -> dict:
    """Evaluate the Cedar policy. Raises CedarUnavailableError if the
    optional cedarpy dependency is absent -- never returns a pass."""
    cedarpy = _load_cedarpy()
    canonical = approval_input(
        approver=approver, approver_kind=approver_kind,
        claimed_author=claimed_author, status=status, verdict=verdict,
        content_hash=content_hash,
        approver_key_fingerprint=approver_key_fingerprint,
        author_key_fingerprint=author_key_fingerprint,
        signature_mode=signature_mode,
        allow_legacy_unsigned=allow_legacy_unsigned,
    )
    principal_type = "Human" if canonical["approverKind"] == "human" else "Agent"
    request = {
        "principal": {"type": principal_type, "id": canonical["approver"] or "(unnamed)"},
        "action": {"type": "Action", "id": "approve"},
        "resource": {"type": "QuarantinedSkill", "id": content_hash or "quarantined-skill"},
        "context": {},
    }
    entities = [
        {
            "uid": {"type": principal_type, "id": canonical["approver"] or "(unnamed)"},
            "attrs": {"name": canonical["approver"],
                      "keyFingerprint": canonical["approverKeyFingerprint"],
                      "signatureMode": canonical["signatureMode"],
                      "legacyUnsignedOptOut": canonical["legacyUnsignedOptOut"]},
            "parents": [],
        },
        {
            "uid": {"type": "QuarantinedSkill", "id": content_hash or "quarantined-skill"},
            "attrs": {
                "status": canonical["status"],
                "verdict": canonical["verdict"],
                "claimedAuthor": canonical["claimedAuthor"],
                "authorKeyFingerprint": canonical["authorKeyFingerprint"],
                "contentHash": canonical["contentHash"],
            },
            "parents": [],
        },
    ]
    result = cedarpy.is_authorized(
        request, policy_text if policy_text is not None else load_policy(),
        entities, load_schema(),
    )
    errors = [str(e) for e in (result.diagnostics.errors or [])]
    return {
        "decision": "allow" if str(result.decision).endswith("Allow") else "deny",
        "policyVersion": POLICY_VERSION,
        "inputHash": input_hash(canonical),
        "input": canonical,
        "diagnostics": errors,
    }


def validate_policy(policy_text: str | None = None) -> dict:
    """Cedar schema validation of the policy. Raises if cedarpy absent."""
    cedarpy = _load_cedarpy()
    result = cedarpy.validate_policies(
        policy_text if policy_text is not None else load_policy(), load_schema())
    return {
        "valid": bool(result.validation_passed),
        "errors": [str(e.error) for e in (result.errors or [])],
        "policyVersion": POLICY_VERSION,
    }


def analyze_self_approval(policy_text: str | None = None) -> dict:
    """Check the policy for a forbidden self-approval path.

    Method: exhaustive evaluation over the finite modelled domain --
    approver/author names {alice, bob, ''} (already normalized, so
    equality is the only name relation the policy can observe),
    approver kind {human, agent}, status {pending, approved}, verdict
    {quarantine, allow}, under a signed-trusted approval with
    distinct approver/author keys: 72 requests; plus a key-identity
    sweep (approver/author key fingerprints {key-a, key-b, ''},
    signed-trusted, distinct display names): 9 requests; plus an
    authentication sweep (signature mode {unauthenticated-name-only,
    signed-untrusted-key, signed-trusted} x legacy opt-out
    {false, true}, distinct names and keys): 6 requests; 87 total.
    A counterexample is any Allow where the approver is the claimed
    author by name or by key, is unnamed, is not human, the item is
    not a pending quarantine, or -- without the labelled legacy
    opt-out -- the approval is not signed-trusted with both key
    fingerprints present and distinct. This is a complete check of
    the modelled domain, not a symbolic proof over all strings;
    cedarpy exposes no symbolic (SymCC) analysis, and that limit is
    stated rather than papered over.
    """
    names = ["alice", "bob", ""]
    counterexamples = []
    checked = 0

    def record(outcome, forbidden):
        if forbidden and outcome["decision"] == "allow":
            counterexamples.append({
                "input": outcome["input"],
                "inputHash": outcome["inputHash"],
                "policyVersion": POLICY_VERSION,
            })

    for approver, author, kind, status, verdict in itertools.product(
        names, names, ["human", "agent"], ["pending", "approved"],
        ["quarantine", "allow"],
    ):
        checked += 1
        outcome = cedar_approval_decision(
            approver=approver, approver_kind=kind, claimed_author=author,
            status=status, verdict=verdict, policy_text=policy_text,
            approver_key_fingerprint="key-b",
            author_key_fingerprint="key-a",
            signature_mode="signed-trusted",
        )
        record(outcome, (
            (approver and approver == author)
            or not approver
            or kind != "human"
            or status != "pending"
            or verdict != "quarantine"
        ))
    for approver_fp, author_fp in itertools.product(
            ["key-a", "key-b", ""], ["key-a", "key-b", ""]):
        checked += 1
        outcome = cedar_approval_decision(
            approver="alice", approver_kind="human", claimed_author="bob",
            status="pending", verdict="quarantine", policy_text=policy_text,
            approver_key_fingerprint=approver_fp,
            author_key_fingerprint=author_fp,
            signature_mode="signed-trusted",
        )
        record(outcome, not (
            approver_fp and author_fp and approver_fp != author_fp))
    for mode, legacy in itertools.product(
            ["unauthenticated-name-only", "signed-untrusted-key",
             "signed-trusted"], [False, True]):
        checked += 1
        outcome = cedar_approval_decision(
            approver="alice", approver_kind="human", claimed_author="bob",
            status="pending", verdict="quarantine", policy_text=policy_text,
            approver_key_fingerprint="key-b",
            author_key_fingerprint="key-a",
            signature_mode=mode, allow_legacy_unsigned=legacy,
        )
        record(outcome, not legacy and mode != "signed-trusted")
    return {
        "method": "exhaustive finite-domain evaluation (87 modelled requests)",
        "checked": checked,
        "selfApprovalPathFound": bool(counterexamples),
        "counterexamples": counterexamples,
        "policyVersion": POLICY_VERSION,
    }


def compare_on_fixtures(cases: list[dict]) -> dict:
    """Compare Cedar vs the Python reference decision on fixture cases.

    Every disagreement is reported with the policy version and the
    input hash so it can be reproduced exactly. Raises
    CedarUnavailableError if cedarpy is absent.
    """
    _load_cedarpy()  # fail honestly up front, before any partial report
    rows = []
    disagreements = []
    for case in cases:
        kwargs = {
            "approver": case.get("approver"),
            "approver_kind": case.get("approverKind", "human"),
            "claimed_author": case.get("claimedAuthor"),
            "status": case.get("status", "pending"),
            "verdict": case.get("verdict", "quarantine"),
            "approver_key_fingerprint": case.get("approverKeyFingerprint"),
            "author_key_fingerprint": case.get("authorKeyFingerprint"),
            "signature_mode": case.get(
                "signatureMode", "unauthenticated-name-only"),
            "allow_legacy_unsigned": bool(case.get("legacyUnsignedOptOut")),
        }
        python = python_approval_decision(**kwargs)
        cedar = cedar_approval_decision(
            **kwargs, content_hash=case.get("contentHash", ""))
        row = {
            "case": case.get("name", "(unnamed)"),
            "pythonDecision": python["decision"],
            "cedarDecision": cedar["decision"],
            "expected": case.get("expected"),
            "agree": python["decision"] == cedar["decision"],
            "policyVersion": POLICY_VERSION,
            "inputHash": cedar["inputHash"],
        }
        rows.append(row)
        if not row["agree"]:
            disagreements.append(row)
    return {
        "policyVersion": POLICY_VERSION,
        "cases": rows,
        "disagreements": disagreements,
        "agreement": f"{len(rows) - len(disagreements)}/{len(rows)}",
    }
