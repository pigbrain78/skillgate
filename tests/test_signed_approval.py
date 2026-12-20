"""Spike D: signed SkillGate approvals, key self-approval, labelling."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from skill_gate.approval_rule import python_approval_decision  # noqa: E402
from skill_gate.approvals import sign_approval  # noqa: E402
from skill_gate.local_identity import (  # noqa: E402
    generate_identity,
    load_registry,
    register_public_key,
)

pytest.importorskip("cryptography", reason="optional identity extra not installed")


def quarantine(scanner, fixtures_dir, author="Casey Author"):
    verdict = scanner.scan_file(fixtures_dir / "crashing_skill.py",
                                claimed_author=author)
    assert verdict["verdict"] == "quarantine"
    return verdict


def registry_for(identity, tmp_path):
    path = tmp_path / "registry.json"
    register_public_key(identity.public_key, "approver", registry_path=path)
    return load_registry(path)


def test_name_only_approval_labelled_unauthenticated(scanner, fixtures_dir):
    verdict = quarantine(scanner, fixtures_dir)
    record = scanner.approvals.approve(verdict["pendingId"], "Robin Reviewer")
    assert record["status"] == "approved"
    assert record["authentication"] == "unauthenticated-name-only"
    assert record["approverKeyFingerprint"] is None
    events = [e for e in scanner.ledger.list_events()
              if e["type"] == "skill_gate_approval"]
    assert events[-1]["payload"]["authentication"] == \
        "unauthenticated-name-only"


def test_signed_trusted_approval(scanner, fixtures_dir, tmp_path):
    verdict = quarantine(scanner, fixtures_dir)
    signer = generate_identity("Robin Reviewer")
    record = scanner.approvals.approve(
        verdict["pendingId"], "Robin Reviewer", signer=signer,
        registry=registry_for(signer, tmp_path), require_signed=True)
    assert record["authentication"] == "signed-trusted"
    assert record["approverKeyFingerprint"] == signer.fingerprint
    assert record["approvalSignature"]["payload"]["contentHash"] == \
        verdict["contentHash"]
    events = [e for e in scanner.ledger.list_events()
              if e["type"] == "skill_gate_approval"]
    assert events[-1]["payload"]["authentication"] == "signed-trusted"


def test_signed_untrusted_labelled_and_require_signed_denies(
        scanner, fixtures_dir, tmp_path):
    verdict = quarantine(scanner, fixtures_dir)
    signer = generate_identity("Robin Reviewer")
    with pytest.raises(ValueError, match="registered signature required"):
        scanner.approvals.approve(
            verdict["pendingId"], "Robin Reviewer", signer=signer,
            registry={}, require_signed=True)
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"
    record = scanner.approvals.approve(
        verdict["pendingId"], "Robin Reviewer", signer=signer, registry={})
    assert record["authentication"] == "signed-untrusted-key"


def test_self_approval_by_key_different_display_name(
        scanner, fixtures_dir, tmp_path):
    verdict = quarantine(scanner, fixtures_dir)
    author_key = generate_identity("Casey Author")
    # Same key, different display name: still self-approval.
    with pytest.raises(ValueError, match="self-approval by key"):
        scanner.approvals.approve(
            verdict["pendingId"], "Totally Different Person",
            signer=author_key,
            author_key_fingerprint=author_key.fingerprint,
            registry=registry_for(author_key, tmp_path))
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"
    # Rule level, no crypto needed:
    decision = python_approval_decision(
        approver="Robin Reviewer", claimed_author="Casey Author",
        approver_key_fingerprint="aa" * 32,
        author_key_fingerprint="aa" * 32)
    assert decision["decision"] == "deny"


def test_tampered_or_wrong_item_signature_denied(scanner, fixtures_dir):
    verdict = quarantine(scanner, fixtures_dir)
    signer = generate_identity("Robin Reviewer")
    block = sign_approval(signer, pending_id=verdict["pendingId"],
                          content_hash=verdict["contentHash"],
                          approver="Robin Reviewer")
    block["signature"] = "00" * 64
    with pytest.raises(ValueError, match="signature invalid"):
        scanner.approvals.approve(verdict["pendingId"], "Robin Reviewer",
                                  signature_block=block, registry={})
    wrong_item = sign_approval(signer, pending_id="other-id",
                               content_hash=verdict["contentHash"],
                               approver="Robin Reviewer")
    with pytest.raises(ValueError, match="does not match"):
        scanner.approvals.approve(verdict["pendingId"], "Robin Reviewer",
                                  signature_block=wrong_item, registry={})
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"
