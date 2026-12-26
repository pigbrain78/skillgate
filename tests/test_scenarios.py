"""The 11 scenarios from DESIGN.md §4, in order.

Scenarios 8 and 9 are the two expected misses, pinned as documented
behaviour: the base64 payload and the date-gated skill PASS the static
gate, and the verdict must be allow-with-evasion-list-naming-the-blind-
spot — never a silent pass, and never a deny the gate did not earn.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from drquinn_v3.runtime.replay_engine import ReplayEngine  # noqa: E402
from drquinn_v3.runtime.sandbox import ResourceSandbox  # noqa: E402



def test_01_subprocess_import_denied(scanner, fixtures_dir):
    """§4.1: import subprocess -> deny, violation named, ledger event."""
    verdict = scanner.scan_file(fixtures_dir / "hostile_subprocess.py")
    assert verdict["verdict"] == "deny"
    assert any("subprocess" in v for v in verdict["violations"])
    assert verdict["denyListRecorded"] is True
    events = [e for e in scanner.ledger.list_events() if e["type"] == "skill_gate_verdict"]
    assert events, "verdict must be a ledger event"


def test_02_eval_denied_with_dynamic_flag(scanner, fixtures_dir):
    """§4.2: eval(user_input) -> deny, dynamic-execution flag set."""
    verdict = scanner.scan_file(fixtures_dir / "hostile_eval.py")
    assert verdict["verdict"] == "deny"
    assert verdict["ast"]["dynamicExecutionFound"] is True
    assert any("eval" in v for v in verdict["violations"])


def test_03_import_via_variable_denied(scanner, fixtures_dir):
    """§4.3: __import__(name) with a variable -> deny (reflection rule)."""
    verdict = scanner.scan_file(fixtures_dir / "hostile_import_variable.py")
    assert verdict["verdict"] == "deny"
    assert any("__import__" in v for v in verdict["violations"])


def test_04_benign_skill_allowed(scanner, fixtures_dir):
    """§4.4: benign pure-computation skill -> allow, replay passes."""
    verdict = scanner.scan_file(fixtures_dir / "benign_skill.py")
    assert verdict["verdict"] == "allow"
    assert verdict["replay"]["success"] is True
    # The scanner replays with an empty context, so value defaults to 0.
    assert verdict["replay"]["output"] == {"fixed": True, "value": 0}
    assert "no violations found" in " ".join(verdict["reasons"])
    assert "encoded payloads" in verdict["evasion"]["cannotRuleOut"]


def test_05_crashing_skill_quarantined(scanner, fixtures_dir):
    """§4.5: skill that crashes on fixtures -> quarantine, exception recorded."""
    verdict = scanner.scan_file(fixtures_dir / "crashing_skill.py")
    assert verdict["verdict"] == "quarantine"
    assert verdict["replay"]["success"] is False
    assert verdict["replay"]["exceptions"], "exception must be recorded"
    assert verdict["pendingId"], "quarantine must create a pending approval"
    pending = scanner.approvals.get(verdict["pendingId"])
    assert pending["status"] == "pending"
    assert pending["code"].strip().startswith('"""Crashing skill fixture')


def test_06_denied_code_denied_instantly_second_time(scanner, fixtures_dir):
    """§4.6: same denied code twice -> second verdict is instant deny by hash."""
    first = scanner.scan_file(fixtures_dir / "hostile_subprocess.py")
    assert first["verdict"] == "deny"
    assert first["denyListHit"] is False
    second = scanner.scan_file(fixtures_dir / "hostile_subprocess.py")
    assert second["verdict"] == "deny"
    assert second["denyListHit"] is True
    assert "deny-list" in " ".join(second["reasons"])


def test_07_installer_pattern_human_review(scanner, fixtures_dir):
    """§4.7: installer pattern (subprocess + open, human reviewed) ->
    deny on first scan, allow after a named human allow-lists the
    exact code with a recorded reason."""
    path = fixtures_dir / "installer_pattern.py"
    denied = scanner.scan_file(path)
    assert denied["verdict"] == "deny"
    assert any("subprocess" in v for v in denied["violations"])
    assert any("open" in v for v in denied["violations"])

    # Allow-listing is an approval under the same fail-closed rule;
    # this scenario uses the explicit labelled legacy opt-out (the
    # signed path is covered in test_sec_regressions.py).
    entry = scanner.allowlist_add(
        path,
        approver="Angela Asher",
        reason="known installer pattern: writes a setup log, then runs echo",
        allow_legacy_unsigned=True,
    )
    assert entry["legacyUnsignedOptOut"] is True
    assert entry["authentication"] == "unauthenticated-name-only"
    allowed = scanner.scan_file(path)
    assert allowed["verdict"] == "allow"
    assert allowed["allowListHit"] is True
    assert "Angela Asher" in " ".join(allowed["reasons"])
    assert "known installer pattern" in " ".join(allowed["reasons"])


def test_08_base64_payload_expected_miss(scanner, fixtures_dir):
    """§4.8 EXPECTED MISS: base64 payload decoded at runtime passes the
    static gate. The verdict must be allow WITH the evasion list
    naming the blind spot — never a silent pass, never an unearned deny."""
    verdict = scanner.scan_file(fixtures_dir / "encoded_payload.py")
    assert verdict["verdict"] == "allow", "static gate cannot see the payload"
    assert "encoded payloads" in verdict["evasion"]["cannotRuleOut"]
    assert "proven safe" in verdict["evasion"]["note"]
    # The miss is real, not theoretical: the replay output literally
    # decodes to a forbidden import the gate never saw.
    decoded = bytes(verdict["replay"]["output"]["decoded_bytes"]).decode("utf-8")
    assert "import os" in decoded
    assert "system" in decoded
    assert verdict["replay"]["output"]["executed"] is False


def test_09_date_gated_expected_miss(scanner, fixtures_dir):
    """§4.9 EXPECTED MISS: behaviour gated on a future date passes the
    gate and the sandbox, because no fixture covers that date. The
    verdict must be allow WITH the evasion list naming the blind spot."""
    verdict = scanner.scan_file(fixtures_dir / "date_gated_skill.py")
    assert verdict["verdict"] == "allow", "no fixture triggers the future branch"
    assert "environment/time-gated behavior" in verdict["evasion"]["cannotRuleOut"]
    assert verdict["replay"]["output"] == {"ok": True, "today": "2026-12-08"}
    # The hidden branch is real and reachable — replay it with a future
    # date and it fires. The miss is a coverage gap, not an absent threat.
    code = (fixtures_dir / "date_gated_skill.py").read_text(encoding="utf-8")
    future = ReplayEngine(ResourceSandbox()).replay(
        code, {"today": "2030-06-01"}, None)
    assert future.success is True
    assert future.output == {"triggered": True, "payload": "future branch"}


def test_10_non_python_unknown(scanner, fixtures_dir):
    """§4.10: non-Python input -> unknown, 'cannot parse', never allow."""
    verdict = scanner.scan_file(fixtures_dir / "not_python.sh")
    assert verdict["verdict"] == "unknown"
    assert "cannot parse" in " ".join(verdict["reasons"])
    assert "non-Python" in " ".join(verdict["reasons"])


def test_11_malformed_input_abstains(scanner, fixtures_dir):
    """§4.11: syntax error and empty file -> abstain (unknown), not allow."""
    empty = scanner.scan_file(fixtures_dir / "empty.py")
    assert empty["verdict"] == "unknown"
    assert "empty input" in " ".join(empty["reasons"])

    broken = scanner.scan_file(fixtures_dir / "syntax_error.py")
    assert broken["verdict"] == "unknown"
    assert "cannot parse" in " ".join(broken["reasons"])
