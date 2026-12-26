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
   recorded; leaves quarantine only via signed human approval by
   default (see ``approvals.py``).
8. AST PASS + no ``repair`` entry point -> ``allow`` with replay
   recorded as "not applicable — no repair entry point".

Batch scans (SEC-006): every submission gets its own evidence --
its own verdict record with its own exact-byte content hash, source,
arrival time and author metadata, its own ledger event, its own
deny/allow-list lookup by exact hash, and its own pending approval
if quarantined. Files are never grouped by AST-normalized hash and
a representative's verdict is never copied to another submission:
a comment-only variant of allow-listed code is a different exact
hash and is judged on its own. The only reuse is *analysis* (the
AST report and sandbox replay result) for a later submission whose
bytes are identical to an earlier one in the same batch, marked
``analysisReused`` on that submission's own verdict.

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

from .approval_rule import normalize_fingerprint, normalize_name
from .approvals import (
    ALLOWLIST_SIGNATURE_DOMAIN,
    ApprovalQueue,
    sign_allowlist,
    verify_signed_block,
)
from .denylist import DenyList, PatternAllowList
from .intake import IntakeRecord, read_intake
from .ledger import ALLOWLIST_EVENT, DENYLIST_EVENT, VERDICT_EVENT, SkillGateLedger
from .verdicts import make_verdict

REPLAY_NOT_APPLICABLE = "replay not applicable — no repair entry point"


def _allow_entry_honoured(entry: dict) -> bool:
    """True only for signed-trusted or labelled-legacy allow entries."""
    if entry.get("legacyUnsignedOptOut") is True:
        return True
    author_fp = normalize_fingerprint(entry.get("authorKeyFingerprint"))
    approver_fp = normalize_fingerprint(entry.get("approverKeyFingerprint"))
    return (
        entry.get("authentication") == "signed-trusted"
        and bool(author_fp) and bool(approver_fp)
        and author_fp != approver_fp
    )


def _has_repair_entry(tree: ast.AST) -> bool:
    """True if the module defines a top-level ``repair`` function."""
    return any(
        isinstance(node, ast.FunctionDef) and node.name == "repair"
        for node in getattr(tree, "body", [])
    )


class SkillGateScanner:
    """The Skill Gate scanner. State lives under ``state_dir``."""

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

    # -- public API ----------------------------------------------------

    def scan_file(self, path: str | Path, claimed_author: str | None = None,
                  author_key_fingerprint: str | None = None) -> dict:
        """Scan one file. Raises FileNotFoundError for a missing path.

        ``claimed_author`` / ``author_key_fingerprint`` are the
        submission metadata stored on the verdict; the approval rule
        later compares the approver against exactly these stored
        values.
        """
        data, intake = read_intake(path, claimed_author, author_key_fingerprint)
        return self._scan(data, intake)

    def scan_batch(self, paths, claimed_author: str | None = None,
                   author_key_fingerprint: str | None = None) -> list:
        """Scan many files, one verdict record per submission.

        Returns [(path, verdict)] in input order. Each submission is
        judged and recorded separately (SEC-006): own exact-byte
        hash, source, ledger event, list lookups and pending
        approval. Only the AST/replay *analysis* of an exact-byte
        duplicate of an earlier submission in the batch is reused,
        and that verdict is marked ``analysisReused`` with
        ``duplicateOf`` naming the first submission of those bytes.
        AST-normalized lookalikes with different bytes share nothing.
        """
        read = []
        for p in paths:
            data, intake = read_intake(p, claimed_author, author_key_fingerprint)
            read.append((str(p), data, intake))
        analysis_cache: dict[str, dict] = {}
        first_source_by_hash: dict[str, str] = {}
        out = []
        for p, data, intake in read:
            duplicate_of = first_source_by_hash.get(intake.content_hash)
            verdict = self._scan(
                data, intake,
                analysis_cache=analysis_cache,
                duplicate_of=duplicate_of)
            first_source_by_hash.setdefault(intake.content_hash, p)
            out.append((p, verdict))
        return out

    def allowlist_add(self, path: str | Path, *, approver: str, reason: str,
                      signer=None, signature_block: dict | None = None,
                      registry=None, allow_legacy_unsigned: bool = False,
                      timestamp: str | None = None) -> dict:
        """Allow-list one exact file after human review.

        This is an approval, under the same fail-closed rule as
        quarantine approval (SEC-014): by default a ``signed-trusted``
        signature over (content hash, approver, reason, claimed
        author, author key fingerprint) is required, and the author
        metadata comes from the stored verdict(s) for this exact
        content hash -- scan the file first, with its author
        metadata. The approver may not be the claimed author by name
        or by key. Ambiguous stored author metadata (more than one
        distinct author key for the hash) fails closed.
        ``allow_legacy_unsigned=True`` is the explicit, labelled
        compatibility opt-out; the entry records it.
        """
        if not approver or not approver.strip():
            raise ValueError("an allow-list entry requires a named human approver")
        if not reason or not reason.strip():
            raise ValueError("an allow-list entry requires a recorded reason")
        _data, intake = read_intake(path)
        claimed_author, author_fp = self._stored_author_metadata(
            intake.content_hash)
        if claimed_author and normalize_name(approver) == normalize_name(claimed_author):
            raise ValueError(
                "self-approval is forbidden: approver is the claimed author")
        signature_mode = "unauthenticated-name-only"
        approver_fp = None
        block = signature_block
        if signer is not None and block is None:
            block = sign_allowlist(
                signer, content_hash=intake.content_hash,
                approver=approver.strip(), reason=reason.strip(),
                claimed_author=claimed_author,
                author_key_fingerprint=author_fp, timestamp=timestamp)
        if block is not None:
            signature_mode, approver_fp = verify_signed_block(
                block, ALLOWLIST_SIGNATURE_DOMAIN,
                {"contentHash": intake.content_hash,
                 "decision": "allowlist-add",
                 "approver": approver.strip(),
                 "reason": reason.strip(),
                 "claimedAuthor": claimed_author,
                 "authorKeyFingerprint": author_fp},
                registry)
        if author_fp and approver_fp and author_fp == approver_fp:
            raise ValueError(
                "self-approval by key is forbidden: approver key is the "
                "author key, whatever display name was used")
        # PatternAllowList.add re-checks the fail-closed rule before
        # persisting (signed-trusted + both keys, unless labelled
        # legacy), so no path here can write an unsigned entry quietly.
        entry = self.allow_list.add(
            intake.content_hash, approver=approver, reason=reason,
            claimed_author=claimed_author,
            author_key_fingerprint=author_fp,
            approver_key_fingerprint=approver_fp,
            authentication=signature_mode,
            approval_signature=block,
            allow_legacy_unsigned=allow_legacy_unsigned)
        self.ledger.append(ALLOWLIST_EVENT, entry)
        return entry

    def _stored_author_metadata(self, content_hash: str):
        """(claimed_author, author_key_fingerprint) from stored verdicts.

        Only verdicts for this exact content hash count. Distinct
        author keys across submissions of the same bytes are
        ambiguous and fail closed; a missing author key stays
        missing (the caller then denies unless legacy opt-out).
        """
        authors = set()
        fingerprints = set()
        for verdict in self.ledger.list_verdicts():
            if verdict.get("contentHash") != content_hash:
                continue
            if verdict.get("claimedAuthor"):
                authors.add(verdict["claimedAuthor"])
            fp = normalize_fingerprint(verdict.get("authorKeyFingerprint"))
            if fp:
                fingerprints.add(fp)
        if len(fingerprints) > 1 or len({normalize_name(a) for a in authors}) > 1:
            raise ValueError(
                "ambiguous stored author metadata for this content hash: "
                "multiple distinct authors recorded; refusing to "
                "allow-list until that is resolved")
        claimed_author = sorted(authors)[0] if authors else None
        return claimed_author, (next(iter(fingerprints)) if fingerprints else None)

    def close(self) -> None:
        self.ledger.close()

    # -- the scan pipeline ---------------------------------------------

    def _scan(self, data: bytes, intake: IntakeRecord,
              analysis_cache: dict | None = None,
              duplicate_of: str | None = None) -> dict:
        base = {
            "content_hash": intake.content_hash,
            "source": intake.source,
            "arrival_time": intake.arrival_time,
            "claimed_author": intake.claimed_author,
            "author_key_fingerprint": intake.author_key_fingerprint,
            "duplicate_of": duplicate_of,
        }
        duplicate_note = (
            [f"exact-byte duplicate of {duplicate_of}; this submission "
             "is recorded separately"]
            if duplicate_of else [])

        if intake.suffix != ".py":
            return self._finish(make_verdict(
                verdict="unknown", **base,
                reasons=[f"cannot parse: non-Python input ({intake.suffix or 'no extension'}); "
                         "the AST gate is Python-only"] + duplicate_note,
            ))

        if not data.strip():
            return self._finish(make_verdict(
                verdict="unknown", **base,
                reasons=["empty input"] + duplicate_note,
            ))

        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return self._finish(make_verdict(
                verdict="unknown", **base,
                reasons=["cannot parse: not valid UTF-8 text"] + duplicate_note,
            ))

        denied = self.deny_list.get(intake.content_hash)
        allowed = self.allow_list.get(intake.content_hash)
        if allowed is not None and not _allow_entry_honoured(allowed):
            # Pre-v3 / hand-written unsigned entries were created
            # under the old bypass and are not honoured silently:
            # only signed-trusted entries and explicitly labelled
            # legacy opt-out entries allow. The code is judged on
            # its merits below.
            allowed = None
            duplicate_note = duplicate_note + [
                "an unsigned, unlabelled allow-list entry for this "
                "hash was not honoured (SEC-014)"]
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
                             "so the deny stands"] + duplicate_note,
                    violations=denied.get("violations", []),
                    deny_list_hit=True,
                ))
            return self._finish(make_verdict(
                verdict="allow", **base,
                reasons=[f"human-reviewed known pattern (approver: {allowed['approver']}, "
                         f"added {allowed['addedDate']}): {allowed['reason']}",
                         "human review post-dates the automatic denial, "
                         "so the allow supersedes it"] + duplicate_note,
                allow_list_hit=True,
            ))

        if denied is not None:
            return self._finish(make_verdict(
                verdict="deny", **base,
                reasons=[f"content hash on deny-list (added {denied['addedDate']}): "
                         f"{denied['reason']}"] + duplicate_note,
                violations=denied.get("violations", []),
                deny_list_hit=True,
            ))

        if allowed is not None:
            return self._finish(make_verdict(
                verdict="allow", **base,
                reasons=[f"human-reviewed known pattern (approver: {allowed['approver']}, "
                         f"added {allowed['addedDate']}): {allowed['reason']}"]
                        + duplicate_note,
                allow_list_hit=True,
            ))

        try:
            tree = ast.parse(text)
        except SyntaxError as exc:
            return self._finish(make_verdict(
                verdict="unknown", **base,
                reasons=[f"cannot parse: SyntaxError: {exc}"] + duplicate_note,
            ))

        # Analysis (AST report + replay) may be reused within a batch
        # for identical bytes only; the verdict built from it below
        # is always this submission's own record.
        cached = (analysis_cache or {}).get(intake.content_hash)
        analysis_reused = cached is not None
        if analysis_reused:
            ast_report = copy.deepcopy(cached["ast"])
            replay_dict = copy.deepcopy(cached["replay"])
            replay_success = cached["replaySuccess"]
            has_repair = cached["hasRepair"]
        else:
            ast_report = self.validator.validate(text)
            has_repair = _has_repair_entry(tree)
            replay_dict = None
            replay_success = None
            if ast_report.get("status") == "PASS" and has_repair:
                replay_result = self.replay_engine.replay(text, {}, None)
                replay_dict = replay_result.to_dict()
                replay_success = replay_result.success
            if analysis_cache is not None:
                analysis_cache[intake.content_hash] = {
                    "ast": copy.deepcopy(ast_report),
                    "replay": copy.deepcopy(replay_dict),
                    "replaySuccess": replay_success,
                    "hasRepair": has_repair,
                }
        reuse_note = (["analysis reused from the identical-byte "
                       "submission earlier in this batch; verdict "
                       "evidence recorded separately"]
                      if analysis_reused else [])

        if ast_report.get("status") != "PASS":
            violations = list(ast_report.get("violations", []))
            recorded = self._record_denial(intake.content_hash, violations)
            return self._finish(make_verdict(
                verdict="deny", **base,
                reasons=["static gate failed: " + "; ".join(violations)]
                        + duplicate_note + reuse_note,
                violations=violations,
                ast_report=ast_report,
                deny_list_recorded=recorded,
                analysis_reused=analysis_reused,
            ))

        if not has_repair:
            return self._finish(make_verdict(
                verdict="allow", **base,
                reasons=["no violations found", REPLAY_NOT_APPLICABLE]
                        + duplicate_note + reuse_note,
                ast_report=ast_report,
                replay={"applicable": False, "note": REPLAY_NOT_APPLICABLE},
                analysis_reused=analysis_reused,
            ))

        if replay_success:
            return self._finish(make_verdict(
                verdict="allow", **base,
                reasons=["no violations found", "sandbox replay passed"]
                        + duplicate_note + reuse_note,
                ast_report=ast_report,
                replay=replay_dict,
                analysis_reused=analysis_reused,
            ))

        exceptions = list((replay_dict or {}).get("exceptions") or [])
        verdict = make_verdict(
            verdict="quarantine", **base,
            reasons=["sandbox replay failed"]
                    + [f"exception: {e}" for e in exceptions]
                    + duplicate_note + reuse_note,
            ast_report=ast_report,
            replay=replay_dict,
            analysis_reused=analysis_reused,
        )
        pending_id = self.approvals.submit_quarantine(
            candidate_name=Path(intake.source).stem, code=text, verdict=verdict)
        verdict["pendingId"] = pending_id
        verdict["reasons"] = list(verdict["reasons"]) + [
            f"held for human review as pending {pending_id}; "
            "leaves quarantine only by signed human approval "
            "(explicit labelled legacy opt-out aside)"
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
