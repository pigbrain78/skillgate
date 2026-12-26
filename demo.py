#!/usr/bin/env python3
"""Skill Gate v1 demo.

Scans the fixture pack, prints a verdict table, demonstrates the
second scan of denied code hitting the deny-list instantly, and
verifies the ledger chain. Uses a throwaway state dir under /tmp so
the demo leaves no state behind. Exits 0.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from skill_gate.scanner import SkillGateScanner  # noqa: E402


def main() -> int:
    fixtures = sorted(p for p in (PROJECT_ROOT / "fixtures").iterdir() if p.is_file())
    state = Path(tempfile.mkdtemp(prefix="skillgate-demo-")) / "state"
    scanner = SkillGateScanner(state)
    try:
        print("Skill Gate v1 — fixture pack scan")
        print(f"{'FIXTURE':<28} {'VERDICT':<12} REASON")
        counts: dict[str, int] = {}
        for fixture in fixtures:
            verdict = scanner.scan_file(fixture)
            counts[verdict["verdict"]] = counts.get(verdict["verdict"], 0) + 1
            print(f"{fixture.name:<28} {verdict['verdict'].upper():<12} "
                  f"{verdict['reasons'][0]}")
        print()
        print("counts:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))

        denied = PROJECT_ROOT / "fixtures" / "hostile_subprocess.py"
        second = scanner.scan_file(denied)
        print()
        print("Second scan of hostile_subprocess.py:")
        print(f"  verdict: {second['verdict']} "
              f"(deny_list_hit={second['denyListHit']}) — instant deny, no re-scan")

        quarantined = scanner.scan_file(PROJECT_ROOT / "fixtures" / "crashing_skill.py")
        print()
        print("Quarantined skill is held as pending "
              f"{quarantined['pendingId']} — it leaves quarantine only by "
              "signed human approval (see `skill-gate approve`).")

        print()
        print(f"Ledger chain valid: {scanner.ledger.verify_chain()}")
        print(f"Verdicts recorded: {len(scanner.ledger.list_verdicts())}")
        print(f"Ledger events: {scanner.ledger.event_count()}")
        print()
        print("Cedar approval-rule check (policy skillgate-approval-v3):")
        try:
            import json as _json

            from skill_gate.cedar_approval import (
                CedarUnavailableError, analyze_self_approval,
                compare_on_fixtures, validate_policy,
            )
            cases = _json.loads(
                (PROJECT_ROOT / "fixtures" / "approval" / "approval_cases.json")
                .read_text(encoding="utf-8"))["cases"]
            comparison = compare_on_fixtures(cases)
            analysis = analyze_self_approval()
            print(f"  schema valid: {validate_policy()['valid']}; "
                  f"Cedar/Python agreement on approval fixtures: "
                  f"{comparison['agreement']}; disagreements: "
                  f"{len(comparison['disagreements'])}")
            for row in comparison["disagreements"]:
                print(f"  DISAGREEMENT {row['case']} "
                      f"policyVersion={row['policyVersion']} "
                      f"inputHash={row['inputHash']}")
            print(f"  self-approval analysis: {analysis['checked']} modelled "
                  f"requests checked, path found: "
                  f"{analysis['selfApprovalPathFound']}")
            if comparison["disagreements"] or analysis["selfApprovalPathFound"]:
                return 1
        except CedarUnavailableError as exc:
            # Honest, explicit, and not a pass -- but the core demo is
            # standard-library only, so it still completes.
            print(f"  NOT RUN: {exc}")

        print()
        print("A clean verdict means 'no violation found' with the evasion "
              "list attached — never 'proven safe'.")
        return 0
    finally:
        scanner.close()


if __name__ == "__main__":
    raise SystemExit(main())
