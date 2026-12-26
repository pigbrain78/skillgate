"""SEC-006 / SEC-014 / SEC-025 regression tests.

- SEC-006: batch submissions each keep separate evidence; only
  exact-byte analysis is reused, AST-normalized lookalikes share
  nothing.
- SEC-014: allow-listing follows the signed-approval rule; unsigned
  or unlabelled allow entries are refused / not honoured.
- SEC-025: SkillGate has its own default signer/registry paths and
  does not consult the old shared spike-d locations or env vars.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from skill_gate import local_identity  # noqa: E402
from skill_gate.local_identity import (  # noqa: E402
    default_key_path,
    default_registry_path,
    load_identity,
    load_registry,
    register_public_key,
)

AUTHOR_FP = "aa" * 32
BENIGN = "def repair(context):\n    return {'ok': True}\n"
CRASHING = "def repair(context):\n    return 1 / 0\n"
INSTALLER = "import subprocess\n\ndef repair(context):\n    return {}\n"


def write(tmp_path, name, code):
    path = tmp_path / name
    path.write_text(code, encoding="utf-8")
    return path


# -- SEC-006: separate evidence per exact-byte submission -------------

def test_batch_normalized_lookalike_not_covered_by_allowlist(scanner, tmp_path):
    """Comment-only variant of allow-listed code is a different exact
    hash: it must be judged on its own (deny), not copy the allow."""
    original = write(tmp_path, "installer_a.py", INSTALLER)
    variant = write(tmp_path, "installer_b.py",
                    "# reviewed variant\n" + INSTALLER)
    scanner.scan_file(original, claimed_author="Casey Author",
                      author_key_fingerprint=AUTHOR_FP)
    scanner.allowlist_add(original, approver="Robin Reviewer",
                          reason="known pattern", allow_legacy_unsigned=True)
    results = scanner.scan_batch([original, variant])
    by_name = {Path(p).name: v for p, v in results}
    assert by_name["installer_a.py"]["verdict"] == "allow"
    assert by_name["installer_a.py"]["allowListHit"] is True
    assert by_name["installer_b.py"]["verdict"] == "deny"
    assert by_name["installer_b.py"]["allowListHit"] is False
    assert by_name["installer_b.py"]["contentHash"] != \
        by_name["installer_a.py"]["contentHash"]
    assert by_name["installer_b.py"]["source"] == str(variant)
    assert by_name["installer_b.py"]["duplicateOf"] is None
    assert by_name["installer_b.py"]["analysisReused"] is False
    # Each submission has its own ledger verdict record.
    verdicts = scanner.ledger.list_verdicts()
    batch_sources = [v["source"] for v in verdicts[-2:]]
    assert batch_sources == [str(original), str(variant)]


def test_batch_exact_duplicates_separate_quarantine_evidence(scanner, tmp_path):
    """Identical crashing files: analysis reused, but each gets its
    own verdict, ledger event and pending approval id."""
    a = write(tmp_path, "crash_a.py", CRASHING)
    b = write(tmp_path, "crash_b.py", CRASHING)
    results = scanner.scan_batch([a, b], claimed_author="Casey Author",
                                 author_key_fingerprint=AUTHOR_FP)
    verdicts = [v for _p, v in results]
    assert [v["verdict"] for v in verdicts] == ["quarantine", "quarantine"]
    assert verdicts[0]["source"] != verdicts[1]["source"]
    assert verdicts[0]["contentHash"] == verdicts[1]["contentHash"]
    assert verdicts[0]["pendingId"] != verdicts[1]["pendingId"]
    assert verdicts[1]["duplicateOf"] == str(a)
    assert verdicts[1]["analysisReused"] is True
    assert scanner.approvals.get(verdicts[0]["pendingId"])["status"] == "pending"
    assert scanner.approvals.get(verdicts[1]["pendingId"])["status"] == "pending"
    assert len(scanner.ledger.list_verdicts()) == 2


def test_batch_exact_duplicates_separate_allow_evidence(scanner, tmp_path):
    a = write(tmp_path, "ok_a.py", BENIGN)
    b = write(tmp_path, "ok_b.py", BENIGN)
    results = scanner.scan_batch([a, b])
    verdicts = [v for _p, v in results]
    assert [v["verdict"] for v in verdicts] == ["allow", "allow"]
    assert verdicts[0]["analysisReused"] is False
    assert verdicts[1]["analysisReused"] is True
    assert len(scanner.ledger.list_verdicts()) == 2


# -- SEC-014: allow-listing under the signed rule ---------------------

def test_allowlist_add_unsigned_denied_by_default(scanner, tmp_path):
    path = write(tmp_path, "installer.py", INSTALLER)
    scanner.scan_file(path, claimed_author="Casey Author",
                      author_key_fingerprint=AUTHOR_FP)
    with pytest.raises(ValueError, match="registered signature"):
        scanner.allowlist_add(path, approver="Robin Reviewer",
                              reason="known pattern")
    assert scanner.allow_list.list_entries() == []


def test_allowlist_add_signed_trusted_and_self_by_key(scanner, tmp_path):
    pytest.importorskip("cryptography", reason="optional identity extra")
    from skill_gate.local_identity import generate_identity

    path = write(tmp_path, "installer.py", INSTALLER)
    author_key = generate_identity("Casey Author")
    scanner.scan_file(path, claimed_author="Casey Author",
                      author_key_fingerprint=author_key.fingerprint)
    registry_path = tmp_path / "registry.json"
    register_public_key(author_key.public_key, "author",
                        registry_path=registry_path)
    # Author key under a different display name: still self-approval.
    with pytest.raises(ValueError, match="self-approval by key"):
        scanner.allowlist_add(
            path, approver="Totally Different Person",
            reason="known pattern", signer=author_key,
            registry=load_registry(registry_path))
    approver_key = generate_identity("Robin Reviewer")
    register_public_key(approver_key.public_key, "approver",
                        registry_path=registry_path)
    entry = scanner.allowlist_add(
        path, approver="Robin Reviewer", reason="known pattern",
        signer=approver_key, registry=load_registry(registry_path))
    assert entry["authentication"] == "signed-trusted"
    assert entry["approverKeyFingerprint"] == approver_key.fingerprint
    assert entry["authorKeyFingerprint"] == author_key.fingerprint
    assert entry["legacyUnsignedOptOut"] is False
    assert scanner.scan_file(path)["verdict"] == "allow"


def test_allowlist_add_without_stored_author_key_denied(scanner, tmp_path):
    pytest.importorskip("cryptography", reason="optional identity extra")
    from skill_gate.local_identity import generate_identity

    path = write(tmp_path, "installer.py", INSTALLER)
    # Scanned without author metadata: nothing stored to compare.
    scanner.scan_file(path)
    signer = generate_identity("Robin Reviewer")
    registry_path = tmp_path / "registry.json"
    register_public_key(signer.public_key, "approver",
                        registry_path=registry_path)
    with pytest.raises(ValueError, match="author key fingerprint required"):
        scanner.allowlist_add(
            path, approver="Robin Reviewer", reason="known pattern",
            signer=signer, registry=load_registry(registry_path))


def test_unsigned_unlabelled_allow_entry_not_honoured(tmp_path):
    """A pre-v3 allow_list.json entry with no authentication record
    must not silently allow denied code."""
    from skill_gate.intake import read_intake
    from skill_gate.scanner import SkillGateScanner

    path = write(tmp_path, "installer.py", INSTALLER)
    _data, intake = read_intake(path)
    state = tmp_path / "state"
    state.mkdir()
    (state / "allow_list.json").write_text(json.dumps({
        intake.content_hash: {
            "contentHash": intake.content_hash,
            "approver": "Robin Reviewer",
            "reason": "old unsigned entry",
            "addedDate": "2026-12-01",
            "addedDateTime": "2026-12-01T00:00:00+00:00",
        }}), encoding="utf-8")
    gate = SkillGateScanner(state)
    try:
        verdict = gate.scan_file(path)
    finally:
        gate.close()
    assert verdict["verdict"] == "deny"
    assert verdict["allowListHit"] is False
    assert "not honoured" in " ".join(verdict["reasons"])


def test_pattern_allowlist_store_refuses_unsigned_entry(scanner):
    with pytest.raises(ValueError, match="registered signature"):
        scanner.allow_list.add("ab" * 32, approver="Robin Reviewer",
                               reason="known pattern")


# -- SEC-025: distinct SkillGate signer/registry ----------------------

def test_default_identity_paths_are_skillgate_specific(monkeypatch):
    for var in ("SKILLGATE_PRIVATE_KEY_HEX", "SKILLGATE_PRIVATE_KEY_FILE",
                "SKILLGATE_REGISTRY_FILE", "SPIKE_D_PRIVATE_KEY_HEX",
                "SPIKE_D_PRIVATE_KEY_FILE", "SPIKE_D_REGISTRY_FILE"):
        monkeypatch.delenv(var, raising=False)
    assert default_key_path() == \
        Path.home() / ".config" / "skillgate" / "identity.key"
    assert default_registry_path() == \
        Path.home() / ".config" / "skillgate" / "registry.json"
    assert "spike-d" not in str(default_key_path())
    assert local_identity.ENV_KEY_FILE == "SKILLGATE_PRIVATE_KEY_FILE"
    assert local_identity.ENV_REGISTRY_FILE == "SKILLGATE_REGISTRY_FILE"
    assert local_identity.ENV_KEY_HEX == "SKILLGATE_PRIVATE_KEY_HEX"


def test_old_spike_d_env_not_consulted(monkeypatch, tmp_path):
    """SPIKE_D_* pointing at real files must be ignored: the SkillGate
    default (pointed at a missing tmp file) is what load uses."""
    monkeypatch.setenv("SPIKE_D_PRIVATE_KEY_FILE", str(tmp_path / "old.key"))
    monkeypatch.setenv("SPIKE_D_REGISTRY_FILE", str(tmp_path / "old.json"))
    monkeypatch.delenv("SKILLGATE_PRIVATE_KEY_HEX", raising=False)
    monkeypatch.setenv("SKILLGATE_PRIVATE_KEY_FILE",
                       str(tmp_path / "missing.key"))
    monkeypatch.setenv("SKILLGATE_REGISTRY_FILE",
                       str(tmp_path / "missing-registry.json"))
    assert default_key_path() == tmp_path / "missing.key"
    assert default_registry_path() == tmp_path / "missing-registry.json"
    with pytest.raises(Exception, match="no SkillGate identity key"):
        load_identity("Robin Reviewer")
    assert load_registry() == {}


def test_ensure_identity_ceremony_in_tmp(tmp_path):
    pytest.importorskip("cryptography", reason="optional identity extra")
    from skill_gate.local_identity import ensure_local_identity

    key_path = tmp_path / "skillgate" / "identity.key"
    registry_path = tmp_path / "skillgate" / "registry.json"
    identity = ensure_local_identity(
        "Robin Reviewer", key_path=key_path, registry_path=registry_path)
    assert key_path.exists()
    assert oct(key_path.stat().st_mode)[-3:] == "600"
    registry = load_registry(registry_path)
    assert identity.fingerprint in registry
    # Idempotent: same key, never overwritten.
    again = ensure_local_identity(
        "Robin Reviewer", key_path=key_path, registry_path=registry_path)
    assert again.fingerprint == identity.fingerprint
    # Group/other-readable key files are refused on load.
    key_path.chmod(0o644)
    with pytest.raises(Exception, match="refusing to use"):
        load_identity("Robin Reviewer", key_path=key_path)
