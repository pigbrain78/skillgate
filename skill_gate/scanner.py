"""Scanner: intake -> deny-list -> allow-list -> AST gate -> sandbox replay -> verdict.

Scan order (deny-list first, so a deny is never re-litigated by a
later check; allow-list second, so a human-reviewed pattern is
honoured only for the exact code the human read):

1. Non-Python file, empty file, or undecodable bytes -> ``unknown``
   ("cannot parse" / "empty input"), never allow.
2. Content hash on the deny-list -> instant ``deny`` by hash, no re-scan.
3. Content hash on the human-reviewed pattern allow-list -> ``allow``
   with the approver and reason recorded.
   When a hash is on both lists, the most recent decision wins
   (compared on the recorded timestamp): a human review that
   post-dates the automatic denial supersedes it, and a later denial
   supersedes an earlier allow-listing. Both decisions stay recorded.
4. Syntax error -> ``unknown`` ("cannot parse"), never allow.
5. AST validator FAIL -> ``deny``, violations named; the hash is added
   to the deny-list with the violations and a review date.
6. AST PASS + skill-shaped code (defines ``repair(context)``) + sandbox
   replay succeeds -> ``allow``.
7. AST PASS + replay fails/crashes -> ``quarantine``, exception
   recorded; leaves quarantine only via named human approval.
8. AST PASS + no ``repair`` entry point -> ``allow`` with replay
   recorded as "not applicable — no repair entry point".

Replay runs ``repair({})`` with no expected output: the expected
output of foreign code is unknown, so output-match is not asserted.
"""
from __future__ import annotations

import ast
import copy
from pathlib import Path

from drquinn_v3.runtime.ast_validator import ASTValidator
from drquinn_v3.runtime.replay_engine import ReplayEngine
from drquinn_v3.runtime.sandbox import ResourceSandbox
from drquinn_v3.runtime.skill_merger import SkillCandidate, SkillMerger

from .approvals import ApprovalQueue
from .denylist import DenyList, PatternAllowList
from .intake import IntakeRecord, read_intake
from .ledger import ALLOWLIST_EVENT, DENYLIST_EVENT, VERDICT_EVENT, SkillGateLedger
from .verdicts import make_verdict

REPLAY_NOT_APPLICABLE = "replay not applicable — no repair entry point"


def _has_repair_entry(tree: ast.AST) -> bool:
    """True if the module defines a top-level ``repair`` function."""
    return any(
        isinstance(node, ast.FunctionDef) and node.name == "repair"
        for node in getattr(tree, "body", [])
    )


class SkillGateScanner:
    """The Skill Gate v1 scanner. State lives under ``state_dir``."""

    def __init__(self, state_dir: str | Path = "./skillgate-state"):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.deny_list = DenyList(self.state_dir / "deny_list.json")
        self.allow_list = PatternAllowList(self.state_dir / "allow_list.json")
        self.ledger = SkillGateLedger(self.state_dir / "ledger.db")
        self.approvals = ApprovalQueue(self.state_dir / "pending_approvals.db", self.ledger)
        self.validator = ASTValidator()
        self.sandbox = ResourceSandbox()
        self.replay_engine = ReplayEngine(self.sandbox)
        self.merger = SkillMerger()

    # -- public API ----------------------------------------------------

    def scan_file(self, path: str | Path, claimed_author: str | None = None) -> dict:
        """Scan one file. Raises FileNotFoundError for a missing path."""
        data, intake = read_intake(path, claimed_author)
        return self._scan(data, intake)

    def scan_batch(self, paths) -> list:
        """Scan many files. Identical code (by AST-normalized hash, via
        SkillMerger) is scanned once; duplicates share that verdict
        and are marked as duplicates. Returns [(path, verdict)] in
        input order."""
        read = []
        for p in paths:
            data, intake = read_intake(p)
            read.append((str(p), data, intake))
        candidates = [
            SkillCandidate(
                name=p,
                code=data.decode("utf-8", errors="replace"),
                confidence=1.0,
                fingerprint_hash=intake.content_hash,
            )
            for p, data, intake in read
        ]
        merged = self.merger.merge_candidates(candidates)
        representative = {c.code_hash: c.name for c in merged}
        verdict_by_hash: dict[str, dict] = {}
        for candidate in merged:
            _p, data, intake = next(r for r in read if r[0] == candidate.name)
            verdict_by_hash[candidate.code_hash] = self._scan(data, intake)
        out = []
        for p, _data, _intake in read:
            code_hash = SkillCandidate._compute_code_hash(
                next(c.code for c in candidates if c.name == p))
            verdict = copy.deepcopy(verdict_by_hash[code_hash])
            if representative[code_hash] != p:
                verdict["reasons"] = list(verdict["reasons"]) + [
                    f"duplicate submission — same verdict as {representative[code_hash]}"
                ]
                verdict["duplicateOf"] = representative[code_hash]
            out.append((p, verdict))
        return out

    def close(self) -> None:
        self.ledger.close()

    # -- the scan pipeline ---------------------------------------------

    def _scan(self, data: bytes, intake: IntakeRecord) -> dict:
        base = {
            "content_hash": intake.content_hash,
            "source": intake.source,
            "arrival_time": intake.arrival_time,
            "claimed_author": intake.claimed_author,
        }

        if intake.suffix != ".py":
            return self._finish(make_verdict(
                verdict="unknown", **base,
                reasons=[f"cannot parse: non-Python input ({intake.suffix or 'no extension'}); "
                         "the AST gate is Python-only"],
            ))

        if not data.strip():
            return self._finish(make_verdict(
                verdict="unknown", **base, reasons=["empty input"],
            ))

        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return self._finish(make_verdict(
                verdict="unknown", **base,
                reasons=["cannot parse: not valid UTF-8 text"],
            ))

        denied = self.deny_list.get(intake.content_hash)
        allowed = self.allow_list.get(intake.content_hash)
        if denied is not None and allowed is not None:
            # Both lists hold this hash: the most recent decision wins.
            # A human review that post-dates the automatic denial
            # supersedes it (DESIGN.md §4 scenario 7); a later denial
            # supersedes an earlier allow-listing.
            allow_newer = allowed.get("addedDateTime", "") >= denied.get("addedDateTime", "")
            if not allow_newer:
                return self._finish(make_verdict(
                    verdict="deny", **base,
                    reasons=[f"content hash on deny-list (added {denied['addedDate']}): "
                             f"{denied['reason']}",
                             "deny-list entry post-dates the allow-list entry, "
                             "so the deny stands"],
                    violations=denied.get("violations", []),
                    deny_list_hit=True,
                ))
            return self._finish(make_verdict(
                verdict="allow", **base,
                reasons=[f"human-reviewed known pattern (approver: {allowed['approver']}, "
                         f"added {allowed['addedDate']}): {allowed['reason']}",
                         "human review post-dates the automatic denial, "
                         "so the allow supersedes it"],
                allow_list_hit=True,
            ))

        if denied is not None:
            return self._finish(make_verdict(
                verdict="deny", **base,
                reasons=[f"content hash on deny-list (added {denied['addedDate']}): "
                         f"{denied['reason']}"],
                violations=denied.get("violations", []),
                deny_list_hit=True,
            ))

        if allowed is not None:
            return self._finish(make_verdict(
                verdict="allow", **base,
                reasons=[f"human-reviewed known pattern (approver: {allowed['approver']}, "
                         f"added {allowed['addedDate']}): {allowed['reason']}"],
                allow_list_hit=True,
            ))

        try:
            tree = ast.parse(text)
        except SyntaxError as exc:
            return self._finish(make_verdict(
                verdict="unknown", **base,
                reasons=[f"cannot parse: SyntaxError: {exc}"],
            ))

        ast_report = self.validator.validate(text)
        if ast_report.get("status") != "PASS":
            violations = list(ast_report.get("violations", []))
            recorded = self._record_denial(intake.content_hash, violations)
            return self._finish(make_verdict(
                verdict="deny", **base,
                reasons=["static gate failed: " + "; ".join(violations)],
                violations=violations,
                ast_report=ast_report,
                deny_list_recorded=recorded,
            ))

        if not _has_repair_entry(tree):
            return self._finish(make_verdict(
                verdict="allow", **base,
                reasons=["no violations found", REPLAY_NOT_APPLICABLE],
                ast_report=ast_report,
                replay={"applicable": False, "note": REPLAY_NOT_APPLICABLE},
            ))

        replay_result = self.replay_engine.replay(text, {}, None)
        replay_dict = replay_result.to_dict()
        if replay_result.success:
            return self._finish(make_verdict(
                verdict="allow", **base,
                reasons=["no violations found", "sandbox replay passed"],
                ast_report=ast_report,
                replay=replay_dict,
            ))

        exceptions = list(replay_dict.get("exceptions") or [])
        verdict = make_verdict(
            verdict="quarantine", **base,
            reasons=["sandbox replay failed"] + [f"exception: {e}" for e in exceptions],
            ast_report=ast_report,
            replay=replay_dict,
        )
        pending_id = self.approvals.submit_quarantine(
            candidate_name=Path(intake.source).stem, code=text, verdict=verdict)
        verdict["pendingId"] = pending_id
        verdict["reasons"] = list(verdict["reasons"]) + [
            f"held for human review as pending {pending_id}; "
            "leaves quarantine only by named human approval"
        ]
        return self._finish(verdict)

    # -- helpers ---------------------------------------------------------

    def _record_denial(self, content_hash: str, violations: list) -> bool:
        """Add a denied hash to the deny-list (ledger event included).
        Returns False, without raising, if the deny-list write failed."""
        try:
            reason = violations[0] if violations else "static gate failed"
            if len(violations) > 1:
                reason += f" (+{len(violations) - 1} more)"
            entry = self.deny_list.add(content_hash, reason, violations)
            self.ledger.append(DENYLIST_EVENT, entry)
            return True
        except Exception:  # noqa: BLE001 — a failed deny-list write must not lose the verdict
            return False

    def _finish(self, verdict: dict) -> dict:
        """Record the verdict in the ledger (fail-soft) and return it."""
        self.ledger.append(VERDICT_EVENT, verdict)
        return verdict
