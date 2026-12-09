"""Skill Gate v1 CLI.

    skill-gate scan <path> [--author NAME] [--store DIR]
    skill-gate scan --batch <dir> [--store DIR]
    skill-gate verdicts [--store DIR]
    skill-gate approve <id> --approver <name> [--store DIR]
    skill-gate denylist [--store DIR]
    skill-gate allowlist [--store DIR]
    skill-gate allowlist-add <path> --approver <name> --reason <text> [--store DIR]

State lives under the state dir (default ./skillgate-state): the
deny-list and allow-list JSON files, the NexusOne ledger SQLite
file, and the pending-approvals SQLite file. The state dir is
git-ignored; nothing in it is ever pushed anywhere.

Exit codes: 0 when the requested operation completed (a deny or
quarantine verdict is a completed scan, not an error); non-zero on
usage errors, missing files, unknown approval ids, already-decided
approvals, or a missing approver name.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .approvals import ApprovalQueue
from .denylist import DenyList, PatternAllowList
from .intake import read_intake
from .ledger import ALLOWLIST_EVENT, SkillGateLedger
from .scanner import SkillGateScanner
from .verdicts import EVASION_CLASSES

DEFAULT_STORE = "./skillgate-state"


def _report(verdict: dict) -> str:
    lines = [
        f"Skill Gate verdict: {verdict['verdict'].upper()}",
        f"  source: {verdict['source']}",
        f"  content hash: {verdict['contentHash']}",
        f"  arrival: {verdict['arrivalTime']}",
    ]
    if verdict.get("claimedAuthor"):
        lines.append(f"  claimed author: {verdict['claimedAuthor']}")
    lines.append("  reasons:")
    for reason in verdict["reasons"]:
        lines.append(f"    - {reason}")
    if verdict.get("violations"):
        lines.append("  violations:")
        for violation in verdict["violations"]:
            lines.append(f"    - {violation}")
    replay = verdict.get("replay")
    if replay is not None:
        if replay.get("applicable") is False:
            lines.append(f"  replay: {replay.get('note')}")
        else:
            lines.append(f"  replay: success={replay.get('success')} "
                         f"in {replay.get('executionTimeMs')} ms")
            if replay.get("exceptions"):
                lines.append(f"  replay exceptions: {replay['exceptions']}")
    if verdict.get("denyListHit"):
        lines.append("  deny-list: instant deny by content hash (no re-scan)")
    if verdict.get("allowListHit"):
        lines.append("  allow-list: human-reviewed known pattern")
    if verdict.get("pendingId"):
        lines.append(f"  pending approval: {verdict['pendingId']}")
    lines.append("  evasion blind spots (cannot rule out): "
                 + ", ".join(EVASION_CLASSES))
    lines.append("  A clean verdict means 'no violation found' with these blind "
                 "spots remaining — never 'proven safe'.")
    return "\n".join(lines)


def _scanner(store: str) -> SkillGateScanner:
    return SkillGateScanner(store)


def _cmd_scan(args) -> int:
    scanner = _scanner(args.store)
    try:
        if args.batch:
            batch_dir = Path(args.batch)
            if not batch_dir.is_dir():
                print(f"error: not a directory: {args.batch}", file=sys.stderr)
                return 2
            files = sorted(p for p in batch_dir.iterdir() if p.is_file())
            if not files:
                print(f"no files in {args.batch}")
                return 0
            results = scanner.scan_batch(files)
            print(f"{'FILE':<32} {'VERDICT':<12} REASON")
            for path, verdict in results:
                print(f"{Path(path).name:<32} {verdict['verdict'].upper():<12} "
                      f"{verdict['reasons'][0] if verdict['reasons'] else ''}")
            print("--- verdicts (JSON) ---")
            print(json.dumps([v for _p, v in results], indent=2))
            return 0
        if not args.path:
            print("error: scan needs a <path> or --batch <dir>", file=sys.stderr)
            return 2
        try:
            verdict = scanner.scan_file(args.path, claimed_author=args.author)
        except FileNotFoundError:
            print(f"error: no such file: {args.path}", file=sys.stderr)
            return 2
        except IsADirectoryError:
            print(f"error: {args.path} is a directory; use scan --batch <dir>",
                  file=sys.stderr)
            return 2
        print(_report(verdict))
        print("--- verdict (JSON) ---")
        print(json.dumps(verdict, indent=2))
        return 0
    finally:
        scanner.close()


def _cmd_verdicts(args) -> int:
    ledger = SkillGateLedger(Path(args.store) / "ledger.db")
    try:
        verdicts = ledger.list_verdicts()
        if not verdicts:
            print("no verdicts recorded")
            return 0
        print(f"{'VERDICT':<12} {'HASH':<16} SOURCE")
        for v in verdicts:
            print(f"{v['verdict'].upper():<12} {v['contentHash'][:16]:<16} {v['source']}")
        print(f"{len(verdicts)} verdict(s) recorded; "
              f"ledger chain valid: {ledger.verify_chain()}")
        return 0
    finally:
        ledger.close()


def _cmd_approve(args) -> int:
    ledger = SkillGateLedger(Path(args.store) / "ledger.db")
    queue = ApprovalQueue(Path(args.store) / "pending_approvals.db", ledger)
    try:
        try:
            record = queue.approve(args.id, args.approver)
        except KeyError:
            print(f"error: no pending approval {args.id}", file=sys.stderr)
            return 2
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"approved {args.id} by {record['approver']}")
        print(f"  candidate: {record['candidateName']}")
        print(f"  status: {record['status']}")
        print("  recorded as a ledger event; the skill leaves quarantine "
              "by this approval only.")
        return 0
    finally:
        ledger.close()


def _cmd_denylist(args) -> int:
    entries = DenyList(Path(args.store) / "deny_list.json").list_entries()
    if not entries:
        print("deny-list is empty")
        return 0
    print(f"{'HASH':<16} {'ADDED':<12} {'REVIEW BY':<12} REASON")
    for e in entries:
        print(f"{e['contentHash'][:16]:<16} {e['addedDate']:<12} "
              f"{e['reviewDate']:<12} {e['reason']}")
    print(f"{len(entries)} entr(ies) on the deny-list")
    return 0


def _cmd_allowlist(args) -> int:
    entries = PatternAllowList(Path(args.store) / "allow_list.json").list_entries()
    if not entries:
        print("pattern allow-list is empty")
        return 0
    print(f"{'HASH':<16} {'ADDED':<12} {'APPROVER':<16} REASON")
    for e in entries:
        print(f"{e['contentHash'][:16]:<16} {e['addedDate']:<12} "
              f"{e['approver']:<16} {e['reason']}")
    print(f"{len(entries)} entr(ies) on the pattern allow-list")
    return 0


def _cmd_allowlist_add(args) -> int:
    try:
        _data, intake = read_intake(args.path, None)
    except FileNotFoundError:
        print(f"error: no such file: {args.path}", file=sys.stderr)
        return 2
    allow_list = PatternAllowList(Path(args.store) / "allow_list.json")
    ledger = SkillGateLedger(Path(args.store) / "ledger.db")
    try:
        try:
            entry = allow_list.add(intake.content_hash,
                                   approver=args.approver, reason=args.reason)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        ledger.append(ALLOWLIST_EVENT, entry)
        print(f"allow-listed {args.path} (hash {intake.content_hash[:16]}…) "
              f"by {entry['approver']}: {entry['reason']}")
        print("  This covers this exact content only. Re-scan the file to "
              "see the allow verdict with the reason recorded.")
        return 0
    finally:
        ledger.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-gate",
        description="Skill Gate v1: pre-execution scanner for Python skills. "
                    "Local-only; a clean verdict means 'no violation found', "
                    "never 'proven safe'.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan a file, or a directory with --batch")
    p_scan.add_argument("path", nargs="?", help="file to scan")
    p_scan.add_argument("--batch", metavar="DIR", help="scan every file in DIR")
    p_scan.add_argument("--author", default=None, help="claimed author of the code")
    p_scan.add_argument("--store", default=DEFAULT_STORE, help="state directory")
    p_scan.set_defaults(func=_cmd_scan)

    p_verdicts = sub.add_parser("verdicts", help="list recorded verdicts")
    p_verdicts.add_argument("--store", default=DEFAULT_STORE, help="state directory")
    p_verdicts.set_defaults(func=_cmd_verdicts)

    p_approve = sub.add_parser("approve", help="approve a quarantined skill")
    p_approve.add_argument("id", help="pending id from the quarantine verdict")
    p_approve.add_argument("--approver", required=True,
                           help="name of the approving human (required)")
    p_approve.add_argument("--store", default=DEFAULT_STORE, help="state directory")
    p_approve.set_defaults(func=_cmd_approve)

    p_deny = sub.add_parser("denylist", help="list the deny-list")
    p_deny.add_argument("--store", default=DEFAULT_STORE, help="state directory")
    p_deny.set_defaults(func=_cmd_denylist)

    p_allow = sub.add_parser("allowlist", help="list the pattern allow-list")
    p_allow.add_argument("--store", default=DEFAULT_STORE, help="state directory")
    p_allow.set_defaults(func=_cmd_allowlist)

    p_allow_add = sub.add_parser(
        "allowlist-add",
        help="human-review path: allow-list one exact file after reading it")
    p_allow_add.add_argument("path", help="file to allow-list")
    p_allow_add.add_argument("--approver", required=True,
                             help="name of the reviewing human (required)")
    p_allow_add.add_argument("--reason", required=True,
                             help="why this exact code is a known pattern")
    p_allow_add.add_argument("--store", default=DEFAULT_STORE, help="state directory")
    p_allow_add.set_defaults(func=_cmd_allowlist_add)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
