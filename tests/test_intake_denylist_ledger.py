"""Intake, deny-list, and ledger tests."""
import hashlib
import json
from pathlib import Path

from skill_gate.intake import read_intake, sha256_hex


def test_intake_hash_matches_sha256(tmp_path):
    """Intake hash is plain SHA-256 of the file bytes."""
    target = tmp_path / "skill.py"
    target.write_bytes(b"def repair(context):\n    return 1\n")
    data, record = read_intake(target, claimed_author="Angela Asher")
    assert record.content_hash == hashlib.sha256(data).hexdigest()
    assert record.content_hash == sha256_hex(data)
    assert record.source == str(target)
    assert record.claimed_author == "Angela Asher"
    assert record.size_bytes == len(data)
    assert record.suffix == ".py"
    assert record.arrival_time, "arrival time must be recorded"


def test_intake_hash_stable_and_content_sensitive(tmp_path):
    """Same content -> same hash; different content -> different hash."""
    a = tmp_path / "a.py"
    b = tmp_path / "b.py"
    c = tmp_path / "c.py"
    a.write_bytes(b"def repair(context):\n    return 1\n")
    b.write_bytes(b"def repair(context):\n    return 1\n")
    c.write_bytes(b"def repair(context):\n    return 2\n")
    _, ra = read_intake(a)
    _, rb = read_intake(b)
    _, rc = read_intake(c)
    assert ra.content_hash == rb.content_hash
    assert ra.content_hash != rc.content_hash


def test_denylist_entry_persists_across_scanner_instances(tmp_path, fixtures_dir):
    """A deny-list entry survives a restart and still denies instantly."""
    from skill_gate.scanner import SkillGateScanner

    state = tmp_path / "state"
    first_gate = SkillGateScanner(state)
    first_gate.scan_file(fixtures_dir / "hostile_eval.py")
    first_gate.close()

    stored = json.loads((state / "deny_list.json").read_text(encoding="utf-8"))
    assert len(stored) == 1
    entry = next(iter(stored.values()))
    assert entry["reason"]
    assert entry["violations"], "violations must be stored with the entry"
    assert entry["addedDate"]
    assert entry["reviewDate"] > entry["addedDate"], "a review date is required"

    second_gate = SkillGateScanner(state)
    verdict = second_gate.scan_file(fixtures_dir / "hostile_eval.py")
    assert verdict["verdict"] == "deny"
    assert verdict["denyListHit"] is True
    second_gate.close()


def test_list_precedence_most_recent_decision_wins(tmp_path, fixtures_dir):
    """When a hash is on both lists, the most recent decision wins:
    a later denial supersedes an earlier allow-listing (and vice
    versa — see scenario 7, where the later human review wins)."""
    import json as _json

    from skill_gate.scanner import SkillGateScanner

    path = fixtures_dir / "hostile_eval.py"
    _data, intake = read_intake(path)
    state = tmp_path / "state"
    state.mkdir(parents=True)
    (state / "allow_list.json").write_text(_json.dumps({
        intake.content_hash: {
            "contentHash": intake.content_hash,
            "approver": "Angela Asher",
            "reason": "earlier review",
            "authentication": "unauthenticated-name-only",
            "legacyUnsignedOptOut": True,
            "addedDate": "2026-12-01",
            "addedDateTime": "2026-12-01T00:00:00+00:00",
        }}), encoding="utf-8")
    (state / "deny_list.json").write_text(_json.dumps({
        intake.content_hash: {
            "contentHash": intake.content_hash,
            "reason": "later denial",
            "violations": ["Forbidden builtin call detected: 'eval()'"],
            "addedDate": "2026-12-08",
            "addedDateTime": "2026-12-08T00:00:00+00:00",
            "reviewDate": "2027-03-08",
        }}), encoding="utf-8")
    gate = SkillGateScanner(state)
    verdict = gate.scan_file(path)
    assert verdict["verdict"] == "deny"
    assert verdict["denyListHit"] is True
    assert "post-dates the allow-list entry" in " ".join(verdict["reasons"])
    gate.close()


def test_ledger_chain_verifies_after_scans(scanner, fixtures_dir):
    """Every scan is a hash-chained ledger event; the chain verifies."""
    scanner.scan_file(fixtures_dir / "benign_skill.py")
    scanner.scan_file(fixtures_dir / "hostile_subprocess.py")
    scanner.scan_file(fixtures_dir / "crashing_skill.py")
    assert scanner.ledger.verify_chain() is True
    verdicts = scanner.ledger.list_verdicts()
    assert len(verdicts) == 3
    assert [v["verdict"] for v in verdicts] == ["allow", "deny", "quarantine"]
    assert scanner.ledger.event_count() >= 4, "deny-list add is its own event"


def test_ledger_fail_soft_scan_still_verdicts(scanner, fixtures_dir, capsys, monkeypatch):
    """If the ledger append fails, the scan still produces its verdict
    and a warning is printed — a broken ledger never silences a scan."""
    def _boom(*_args, **_kwargs):
        raise RuntimeError("ledger unavailable")

    monkeypatch.setattr(scanner.ledger.backend, "append_event", _boom)
    verdict = scanner.scan_file(fixtures_dir / "benign_skill.py")
    assert verdict["verdict"] == "allow"
    assert "WARNING: ledger append failed" in capsys.readouterr().err


def test_no_repair_entry_point_allows_with_note(scanner, tmp_path):
    """AST-clean code with no repair() entry point allows, with replay
    recorded as not applicable — never a bare allow, never a crash."""
    target = tmp_path / "plain.py"
    target.write_text("X = 1 + 1\n", encoding="utf-8")
    verdict = scanner.scan_file(target)
    assert verdict["verdict"] == "allow"
    assert verdict["replay"]["applicable"] is False
    assert "no repair entry point" in " ".join(verdict["reasons"])
