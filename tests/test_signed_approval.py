"""Signed SkillGate approvals: fail-closed default (SEC-014), stored
author-key authority, labelled legacy opt-out, key self-approval."""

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

AUTHOR_FP = "aa" * 32


def quarantine(scanner, fixtures_dir, author="Casey Author",
               author_key_fingerprint=AUTHOR_FP):
    verdict = scanner.scan_file(
        fixtures_dir / "crashing_skill.py", claimed_author=author,
        author_key_fingerprint=author_key_fingerprint)
    assert verdict["verdict"] == "quarantine"
    assert verdict["authorKeyFingerprint"] == author_key_fingerprint
    return verdict


def registry_for(identity, tmp_path):
    path = tmp_path / "registry.json"
    register_public_key(identity.public_key, "approver", registry_path=path)
    return load_registry(path)


def test_name_only_approval_denied_by_default_legacy_labelled(
        scanner, fixtures_dir):
    verdict = quarantine(scanner, fixtures_dir)
    with pytest.raises(ValueError, match="registered signature required"):
        scanner.approvals.approve(verdict["pendingId"], "Robin Reviewer")
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"
    # require_signed=False alone is not an unlabelled opt-out.
    with pytest.raises(ValueError, match="allow_legacy_unsigned"):
        scanner.approvals.approve(verdict["pendingId"], "Robin Reviewer",
                                  require_signed=False)
    record = scanner.approvals.approve(
        verdict["pendingId"], "Robin Reviewer", allow_legacy_unsigned=True)
    assert record["status"] == "approved"
    assert record["authentication"] == "unauthenticated-name-only"
    assert record["legacyUnsignedOptOut"] is True
    assert record["approverKeyFingerprint"] is None
    events = [e for e in scanner.ledger.list_events()
              if e["type"] == "skill_gate_approval"]
    assert events[-1]["payload"]["authentication"] == \
        "unauthenticated-name-only"
    assert events[-1]["payload"]["legacyUnsignedOptOut"] is True


def test_signed_trusted_approval_is_the_default(scanner, fixtures_dir, tmp_path):
    verdict = quarantine(scanner, fixtures_dir)
    signer = generate_identity("Robin Reviewer")
    record = scanner.approvals.approve(
        verdict["pendingId"], "Robin Reviewer", signer=signer,
        registry=registry_for(signer, tmp_path))
    assert record["authentication"] == "signed-trusted"
    assert record["legacyUnsignedOptOut"] is False
    assert record["approverKeyFingerprint"] == signer.fingerprint
    assert record["authorKeyFingerprint"] == AUTHOR_FP
    assert record["approvalSignature"]["payload"]["contentHash"] == \
        verdict["contentHash"]
    events = [e for e in scanner.ledger.list_events()
              if e["type"] == "skill_gate_approval"]
    assert events[-1]["payload"]["authentication"] == "signed-trusted"


def test_signed_untrusted_denied_by_default_legacy_labelled(
        scanner, fixtures_dir):
    verdict = quarantine(scanner, fixtures_dir)
    signer = generate_identity("Robin Reviewer")
    with pytest.raises(ValueError, match="registered signature required"):
        scanner.approvals.approve(
            verdict["pendingId"], "Robin Reviewer", signer=signer,
            registry={})
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"
    record = scanner.approvals.approve(
        verdict["pendingId"], "Robin Reviewer", signer=signer, registry={},
        allow_legacy_unsigned=True)
    assert record["authentication"] == "signed-untrusted-key"
    assert record["legacyUnsignedOptOut"] is True


def test_missing_author_key_denied_by_default(scanner, fixtures_dir, tmp_path):
    verdict = quarantine(scanner, fixtures_dir, author_key_fingerprint=None)
    signer = generate_identity("Robin Reviewer")
    with pytest.raises(ValueError, match="author key fingerprint required"):
        scanner.approvals.approve(
            verdict["pendingId"], "Robin Reviewer", signer=signer,
            registry=registry_for(signer, tmp_path))
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"


def test_caller_author_fingerprint_cannot_override_or_fill_stored(
        scanner, fixtures_dir, tmp_path):
    # Stored author key is AUTHOR_FP; caller tries to substitute another.
    verdict = quarantine(scanner, fixtures_dir)
    signer = generate_identity("Robin Reviewer")
    with pytest.raises(ValueError, match="stored submission metadata"):
        scanner.approvals.approve(
            verdict["pendingId"], "Robin Reviewer", signer=signer,
            author_key_fingerprint="bb" * 32,
            registry=registry_for(signer, tmp_path))
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"
    # A matching caller value is a harmless consistency check.
    record = scanner.approvals.approve(
        verdict["pendingId"], "Robin Reviewer", signer=signer,
        author_key_fingerprint=AUTHOR_FP,
        registry=registry_for(signer, tmp_path))
    assert record["authentication"] == "signed-trusted"


def test_caller_author_fingerprint_cannot_fill_missing_stored(
        scanner, fixtures_dir, tmp_path):
    verdict = quarantine(scanner, fixtures_dir, author_key_fingerprint=None)
    signer = generate_identity("Robin Reviewer")
    with pytest.raises(ValueError, match="stored submission metadata"):
        scanner.approvals.approve(
            verdict["pendingId"], "Robin Reviewer", signer=signer,
            author_key_fingerprint="bb" * 32,
            registry=registry_for(signer, tmp_path))
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"


def test_self_approval_by_key_different_display_name(
        scanner, fixtures_dir, tmp_path):
    author_key = generate_identity("Casey Author")
    verdict = quarantine(scanner, fixtures_dir,
                         author_key_fingerprint=author_key.fingerprint)
    # Same key, different display name: still self-approval, from the
    # stored author fingerprint alone (no caller-supplied value).
    with pytest.raises(ValueError, match="self-approval by key"):
        scanner.approvals.approve(
            verdict["pendingId"], "Totally Different Person",
            signer=author_key, registry=registry_for(author_key, tmp_path))
    # Caller override cannot launder it either.
    with pytest.raises(ValueError, match="stored submission metadata"):
        scanner.approvals.approve(
            verdict["pendingId"], "Totally Different Person",
            signer=author_key, author_key_fingerprint="bb" * 32,
            registry=registry_for(author_key, tmp_path))
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"
    # Rule level, no crypto needed:
    decision = python_approval_decision(
        approver="Robin Reviewer", claimed_author="Casey Author",
        approver_key_fingerprint="aa" * 32,
        author_key_fingerprint="aa" * 32,
        signature_mode="signed-trusted")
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
    wrong_approver = sign_approval(signer, pending_id=verdict["pendingId"],
                                   content_hash=verdict["contentHash"],
                                   approver="Someone Else")
    with pytest.raises(ValueError, match="does not match"):
        scanner.approvals.approve(verdict["pendingId"], "Robin Reviewer",
                                  signature_block=wrong_approver, registry={})
    assert scanner.approvals.get(verdict["pendingId"])["status"] == "pending"
