"""Cedar approval-rule spike: policy vs Python reference, self-approval
analysis, and honest failure when the optional cedarpy is absent.

The absence test runs unconditionally (it simulates a missing cedarpy).
The real-Cedar tests require the optional dependency; when it is not
installed they report as skipped with the reason -- never as passes --
and ``skill-gate cedar-check`` exits non-zero in that state.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from skill_gate import cedar_approval  # noqa: E402
from skill_gate.approval_rule import (  # noqa: E402
    POLICY_VERSION, normalize_name, python_approval_decision,
)
from skill_gate.cedar_approval import CedarUnavailableError  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "approval" / "approval_cases.json"


def load_cases():
    return json.loads(FIXTURES.read_text(encoding="utf-8"))["cases"]


# -- Python reference rule (no cedarpy needed) ---------------------------

def test_python_rule_denies_self_approval_and_agent():
    assert python_approval_decision(
        approver="Casey Author", claimed_author="casey  author")["decision"] == "deny"
    assert python_approval_decision(
        approver="gate-agent", approver_kind="agent",
        claimed_author="Casey Author")["decision"] == "deny"
    # Fail-closed default: name-only approval is denied (SEC-014)...
    assert python_approval_decision(
        approver="Robin Reviewer", claimed_author="Casey Author")["decision"] == "deny"
    # ...signed-trusted with a recorded, distinct author key allows...
    assert python_approval_decision(
        approver="Robin Reviewer", claimed_author="Casey Author",
        approver_key_fingerprint="key-b", author_key_fingerprint="key-a",
        signature_mode="signed-trusted")["decision"] == "allow"
    # ...and the explicit labelled legacy opt-out allows, labelled.
    legacy = python_approval_decision(
        approver="Robin Reviewer", claimed_author="Casey Author",
        allow_legacy_unsigned=True)
    assert legacy["decision"] == "allow"
    assert legacy["legacyUnsignedOptOut"] is True
    assert normalize_name("  Casey   AUTHOR ") == "casey author"
    assert normalize_name(None) == ""


def test_python_rule_matches_fixture_expectations():
    for case in load_cases():
        decision = python_approval_decision(
            approver=case["approver"], approver_kind=case["approverKind"],
            claimed_author=case["claimedAuthor"], status=case["status"],
            verdict=case["verdict"],
            approver_key_fingerprint=case.get("approverKeyFingerprint"),
            author_key_fingerprint=case.get("authorKeyFingerprint"),
            signature_mode=case.get("signatureMode",
                                    "unauthenticated-name-only"),
            allow_legacy_unsigned=bool(case.get("legacyUnsignedOptOut")))
        assert decision["decision"] == case["expected"], case["name"]
        assert decision["policyVersion"] == POLICY_VERSION


def test_approval_queue_blocks_claimed_author(scanner, fixtures_dir):
    """End to end: quarantined skill scanned with a claimed author
    cannot be approved by that author, but can by another human."""
    verdict = scanner.scan_file(
        fixtures_dir / "crashing_skill.py", claimed_author="Casey Author",
        author_key_fingerprint="aa" * 32)
    assert verdict["verdict"] == "quarantine"
    with pytest.raises(ValueError, match="self-approval"):
        scanner.approvals.approve(verdict["pendingId"], "casey author")
    with pytest.raises(ValueError, match="not human"):
        scanner.approvals.approve(
            verdict["pendingId"], "gate-agent", approver_kind="agent")
    # Still pending after both denied attempts; a name-only approval
    # is denied by default, the labelled legacy opt-out approves.
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"
    with pytest.raises(ValueError, match="registered signature required"):
        scanner.approvals.approve(verdict["pendingId"], "Robin Reviewer")
    record = scanner.approvals.approve(
        verdict["pendingId"], "Robin Reviewer", allow_legacy_unsigned=True)
    assert record["status"] == "approved"
    assert record["legacyUnsignedOptOut"] is True


# -- Absence must fail honestly, never silently pass ---------------------

def test_missing_cedarpy_raises_not_passes(monkeypatch):
    monkeypatch.setitem(sys.modules, "cedarpy", None)
    with pytest.raises(CedarUnavailableError, match="NOT passed"):
        cedar_approval.cedar_approval_decision(
            approver="Robin Reviewer", claimed_author="Casey Author")
    with pytest.raises(CedarUnavailableError):
        cedar_approval.compare_on_fixtures(load_cases())
    with pytest.raises(CedarUnavailableError):
        cedar_approval.analyze_self_approval()


# -- Real Cedar evaluation (optional dependency) --------------------------

cedarpy = pytest.importorskip(
    "cedarpy", reason="optional cedarpy not installed; Cedar check NOT run")


def test_cedar_policy_validates_against_schema():
    result = cedar_approval.validate_policy()
    assert result["valid"], result["errors"]
    assert result["policyVersion"] == POLICY_VERSION


def test_cedar_agrees_with_python_on_all_fixtures():
    report = cedar_approval.compare_on_fixtures(load_cases())
    assert report["disagreements"] == [], report["disagreements"]
    assert report["agreement"] == f"{len(load_cases())}/{len(load_cases())}"
    for row in report["cases"]:
        assert row["cedarDecision"] == row["expected"], row
        assert row["policyVersion"] == POLICY_VERSION
        assert len(row["inputHash"]) == 64


def test_no_self_approval_path_in_modelled_domain():
    analysis = cedar_approval.analyze_self_approval()
    assert analysis["checked"] == 87
    assert analysis["selfApprovalPathFound"] is False
    assert analysis["counterexamples"] == []


def test_analysis_catches_a_mutant_policy_without_the_author_check():
    """Negative control: strip the claimed-author condition and the
    analysis must find the self-approval path, with version + hash."""
    mutant = cedar_approval.load_policy().replace(
        "principal.name != resource.claimedAuthor", "true")
    assert mutant != cedar_approval.load_policy()
    analysis = cedar_approval.analyze_self_approval(policy_text=mutant)
    assert analysis["selfApprovalPathFound"] is True
    assert analysis["counterexamples"]
    for cx in analysis["counterexamples"]:
        assert cx["policyVersion"] == POLICY_VERSION
        assert len(cx["inputHash"]) == 64
        assert cx["input"]["approver"] == cx["input"]["claimedAuthor"] != ""
