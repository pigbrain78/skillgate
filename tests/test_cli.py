"""CLI tests: run the real command line in a subprocess."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = PROJECT_ROOT / "fixtures"


def run_cli(store: Path, *args, env=None) -> subprocess.CompletedProcess:
    full_env = dict(os.environ)
    # Never let a developer/CI SkillGate identity leak into CLI tests:
    # signed paths must use only the explicit tmp identity a test sets.
    for var in ("SKILLGATE_PRIVATE_KEY_HEX", "SKILLGATE_PRIVATE_KEY_FILE",
                "SKILLGATE_REGISTRY_FILE"):
        full_env.pop(var, None)
    if env:
        full_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "skill_gate.cli", *args, "--store", str(store)],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=120,
        env=full_env,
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
    """Two identical files in a batch: analysis is reused for the
    second, but each submission keeps its own verdict record/source
    (SEC-006) and the second is marked as an exact-byte duplicate."""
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
    assert verdicts[0]["source"] != verdicts[1]["source"]
    assert verdicts[0]["contentHash"] == verdicts[1]["contentHash"]
    dupes = [v for v in verdicts if v.get("duplicateOf")]
    assert len(dupes) == 1
    assert dupes[0]["analysisReused"] is True
    assert "exact-byte duplicate" in " ".join(dupes[0]["reasons"])
    proc = run_cli(tmp_path / "state", "verdicts")
    assert "2 verdict(s) recorded" in proc.stdout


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
    """Quarantine -> default (signed) approve fails without a SkillGate
    identity -> labelled legacy opt-out approves -> second approve fails."""
    store = tmp_path / "state"
    proc = run_cli(store, "scan", str(FIXTURES / "crashing_skill.py"))
    assert proc.returncode == 0, proc.stderr
    pending_id = verdict_json(proc.stdout)["pendingId"]
    assert pending_id

    # No SKILLGATE identity in env and HOME is not consulted for a
    # fallback signer in this test environment if none exists; either
    # way an unsigned approval must not succeed by default. Point the
    # key file at a missing tmp path to make that deterministic.
    env = {"SKILLGATE_PRIVATE_KEY_FILE": str(tmp_path / "missing.key"),
           "SKILLGATE_REGISTRY_FILE": str(tmp_path / "missing-registry.json")}
    proc = run_cli(store, "approve", pending_id, "--approver", "Angela Asher",
                   env=env)
    assert proc.returncode == 2, proc.stdout
    assert "no SkillGate identity key" in proc.stderr

    proc = run_cli(store, "approve", pending_id, "--approver", "Angela Asher",
                   "--allow-legacy-unsigned-approval")
    assert proc.returncode == 0, proc.stderr
    assert "approved" in proc.stdout
    assert "Angela Asher" in proc.stdout
    assert "unauthenticated-name-only" in proc.stdout
    assert "legacy unsigned opt-out" in proc.stdout

    proc = run_cli(store, "approve", pending_id, "--approver", "Angela Asher",
                   "--allow-legacy-unsigned-approval")
    assert proc.returncode == 2, "an already-decided approval must fail"

    proc = run_cli(store, "approve", "dq3_doesnotexist", "--approver", "Angela Asher",
                   "--allow-legacy-unsigned-approval")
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
    """The human-review path end to end: deny, unsigned allow-list-add
    refused by default, labelled legacy opt-out allow-lists, re-scan allow."""
    store = tmp_path / "state"
    proc = run_cli(store, "scan", str(FIXTURES / "installer_pattern.py"))
    assert verdict_json(proc.stdout)["verdict"] == "deny"

    env = {"SKILLGATE_PRIVATE_KEY_FILE": str(tmp_path / "missing.key"),
           "SKILLGATE_REGISTRY_FILE": str(tmp_path / "missing-registry.json")}
    proc = run_cli(store, "allowlist-add", str(FIXTURES / "installer_pattern.py"),
                   "--approver", "Angela Asher",
                   "--reason", "known installer pattern", env=env)
    assert proc.returncode == 2, proc.stdout

    proc = run_cli(store, "allowlist-add", str(FIXTURES / "installer_pattern.py"),
                   "--approver", "Angela Asher",
                   "--reason", "known installer pattern",
                   "--allow-legacy-unsigned-approval")
    assert proc.returncode == 0, proc.stderr
    assert "allow-listed" in proc.stdout
    assert "legacy unsigned opt-out" in proc.stdout

    proc = run_cli(store, "scan", str(FIXTURES / "installer_pattern.py"))
    verdict = verdict_json(proc.stdout)
    assert verdict["verdict"] == "allow"
    assert verdict["allowListHit"] is True

    proc = run_cli(store, "allowlist")
    assert proc.returncode == 0, proc.stderr
    assert "1 entr(ies) on the pattern allow-list" in proc.stdout
    assert "legacy unsigned opt-out" in proc.stdout


def test_cli_signed_allowlist_add_flow(tmp_path):
    """Signed allow-listing: scan records author metadata, approver
    signs with a registered SkillGate identity in tmp config."""
    pytest.importorskip("cryptography", reason="optional identity extra")
    sys.path.insert(0, str(PROJECT_ROOT))
    from skill_gate.local_identity import ensure_local_identity

    key_path = tmp_path / "skillgate" / "identity.key"
    registry_path = tmp_path / "skillgate" / "registry.json"
    ensure_local_identity("Robin Reviewer", key_path=key_path,
                          registry_path=registry_path)
    env = {"SKILLGATE_PRIVATE_KEY_FILE": str(key_path),
           "SKILLGATE_REGISTRY_FILE": str(registry_path)}
    store = tmp_path / "state"
    proc = run_cli(store, "scan", str(FIXTURES / "installer_pattern.py"),
                   "--author", "Casey Author",
                   "--author-key-fingerprint", "aa" * 32)
    assert verdict_json(proc.stdout)["verdict"] == "deny"

    # The claimed author cannot allow-list their own code by name.
    proc = run_cli(store, "allowlist-add", str(FIXTURES / "installer_pattern.py"),
                   "--approver", "Casey Author",
                   "--reason", "known installer pattern", env=env)
    assert proc.returncode == 2, proc.stdout
    assert "self-approval" in proc.stderr

    proc = run_cli(store, "allowlist-add", str(FIXTURES / "installer_pattern.py"),
                   "--approver", "Robin Reviewer",
                   "--reason", "known installer pattern", env=env)
    assert proc.returncode == 0, proc.stderr
    assert "signed-trusted" in proc.stdout

    proc = run_cli(store, "scan", str(FIXTURES / "installer_pattern.py"))
    verdict = verdict_json(proc.stdout)
    assert verdict["verdict"] == "allow"
    assert verdict["allowListHit"] is True
