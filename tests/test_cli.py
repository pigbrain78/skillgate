"""CLI tests: run the real command line in a subprocess."""
import json
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = PROJECT_ROOT / "fixtures"


def run_cli(store: Path, *args) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "skill_gate.cli", *args, "--store", str(store)],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=120,
    )


def verdict_json(stdout: str) -> dict:
    marker = "--- verdict (JSON) ---"
    assert marker in stdout
    return json.loads(stdout.split(marker, 1)[1].strip())


def test_cli_scan_benign_allow(tmp_path):
    proc = run_cli(tmp_path / "state", "scan", str(FIXTURES / "benign_skill.py"))
    assert proc.returncode == 0, proc.stderr
    verdict = verdict_json(proc.stdout)
    assert verdict["verdict"] == "allow"
    assert "SKILL GATE VERDICT: ALLOW" in proc.stdout.upper()


def test_cli_scan_hostile_deny(tmp_path):
    proc = run_cli(tmp_path / "state", "scan", str(FIXTURES / "hostile_subprocess.py"))
    assert proc.returncode == 0, proc.stderr
    assert verdict_json(proc.stdout)["verdict"] == "deny"


def test_cli_scan_missing_file_errors(tmp_path):
    proc = run_cli(tmp_path / "state", "scan", str(tmp_path / "nope.py"))
    assert proc.returncode == 2
    assert "no such file" in proc.stderr


def test_cli_scan_batch(tmp_path):
    proc = run_cli(tmp_path / "state", "scan", "--batch", str(FIXTURES))
    assert proc.returncode == 0, proc.stderr
    marker = "--- verdicts (JSON) ---"
    assert marker in proc.stdout
    verdicts = json.loads(proc.stdout.split(marker, 1)[1].strip())
    assert len(verdicts) == 11
    by_verdict = {}
    for v in verdicts:
        by_verdict.setdefault(v["verdict"], []).append(v["source"])
    assert len(by_verdict["allow"]) == 3  # benign, base64, date-gated
    assert len(by_verdict["deny"]) == 4  # subprocess, eval, import-var, installer
    assert len(by_verdict["quarantine"]) == 1  # crashing
    assert len(by_verdict["unknown"]) == 3  # non-python, empty, syntax error


def test_cli_batch_dedupe(tmp_path):
    """Two identical files in a batch are scanned once; the second is
    marked as a duplicate sharing the first verdict."""
    batch = tmp_path / "batch"
    batch.mkdir()
    code = (FIXTURES / "benign_skill.py").read_bytes()
    (batch / "one.py").write_bytes(code)
    (batch / "two.py").write_bytes(code)
    proc = run_cli(tmp_path / "state", "scan", "--batch", str(batch))
    assert proc.returncode == 0, proc.stderr
    verdicts = json.loads(proc.stdout.split("--- verdicts (JSON) ---", 1)[1].strip())
    assert len(verdicts) == 2
    assert all(v["verdict"] == "allow" for v in verdicts)
    dupes = [v for v in verdicts if v.get("duplicateOf")]
    assert len(dupes) == 1
    assert "duplicate submission" in " ".join(dupes[0]["reasons"])


def test_cli_verdicts_and_denylist(tmp_path):
    store = tmp_path / "state"
    run_cli(store, "scan", str(FIXTURES / "benign_skill.py"))
    run_cli(store, "scan", str(FIXTURES / "hostile_eval.py"))
    proc = run_cli(store, "verdicts")
    assert proc.returncode == 0, proc.stderr
    assert "2 verdict(s) recorded" in proc.stdout
    assert "ledger chain valid: True" in proc.stdout
    proc = run_cli(store, "denylist")
    assert proc.returncode == 0, proc.stderr
    assert "1 entr(ies) on the deny-list" in proc.stdout


def test_cli_approve_flow(tmp_path):
    """Quarantine -> approve by a named human -> second approve fails."""
    store = tmp_path / "state"
    proc = run_cli(store, "scan", str(FIXTURES / "crashing_skill.py"))
    assert proc.returncode == 0, proc.stderr
    pending_id = verdict_json(proc.stdout)["pendingId"]
    assert pending_id

    proc = run_cli(store, "approve", pending_id, "--approver", "Angela Asher")
    assert proc.returncode == 0, proc.stderr
    assert "approved" in proc.stdout
    assert "Angela Asher" in proc.stdout

    proc = run_cli(store, "approve", pending_id, "--approver", "Angela Asher")
    assert proc.returncode == 2, "an already-decided approval must fail"

    proc = run_cli(store, "approve", "dq3_doesnotexist", "--approver", "Angela Asher")
    assert proc.returncode == 2, "an unknown id must fail"


def test_cli_approve_requires_named_approver(tmp_path):
    """Approval without a name is refused by argparse (required flag)."""
    proc = subprocess.run(
        [sys.executable, "-m", "skill_gate.cli", "approve", "dq3_x",
         "--store", str(tmp_path / "state")],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 2


def test_cli_allowlist_add_flow(tmp_path):
    """The human-review path end to end: deny, allow-list, re-scan allow."""
    store = tmp_path / "state"
    proc = run_cli(store, "scan", str(FIXTURES / "installer_pattern.py"))
    assert verdict_json(proc.stdout)["verdict"] == "deny"

    proc = run_cli(store, "allowlist-add", str(FIXTURES / "installer_pattern.py"),
                   "--approver", "Angela Asher",
                   "--reason", "known installer pattern")
    assert proc.returncode == 0, proc.stderr
    assert "allow-listed" in proc.stdout

    proc = run_cli(store, "scan", str(FIXTURES / "installer_pattern.py"))
    verdict = verdict_json(proc.stdout)
    assert verdict["verdict"] == "allow"
    assert verdict["allowListHit"] is True

    proc = run_cli(store, "allowlist")
    assert proc.returncode == 0, proc.stderr
    assert "1 entr(ies) on the pattern allow-list" in proc.stdout
