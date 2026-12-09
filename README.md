# Skill Gate v1 — Quinn Scan

Pre-execution scanner for Python skills: static analysis, one sandbox
run against fixtures, and a verdict — allow, quarantine, deny, or
unknown — before the code ever goes near real data. The verdict and
its evidence are sealed in a hash-chained ledger.

Local-only. Standard library only, plus the `drquinn_v3` and NexusOne
parent projects, imported via `sys.path` (never copied, never
modified). No network calls. No cloud lookups. Nothing leaves this
machine.

## Honest limits — read first

- **A clean verdict never means "safe".** Static analysis can prove
  the presence of danger, never its absence. Every verdict carries an
  evasion list — dynamic code construction, encoded payloads,
  environment/time-gated behavior, non-Python dependencies — that the
  scanner cannot rule out. A clean verdict means "no violation found"
  plus those blind spots.
- **Two expected misses are pinned in the tests, not hidden.**
  A base64-encoded payload decoded at runtime passes the static gate
  (the gate sees a string constant, not the `import os` it decodes
  to), and a date-gated skill passes because no fixture covers its
  future date. Both are `allow` verdicts *with the blind spot named
  on the verdict* — never silent passes. See `tests/test_scenarios.py`
  scenarios 8 and 9, and the fixtures `encoded_payload.py` and
  `date_gated_skill.py`.
- **Python only.** Anything that is not a `.py` file is `unknown`
  ("cannot parse"), never allow. Compiled binaries, shell scripts,
  JavaScript, and Swift are all out of scope for v1.
- **The sandbox is guardrails, not isolation.** It is a subprocess
  with restricted builtins, a wall-clock timeout, and an output
  limit. Memory/CPU/network limits are recorded, not enforced, and
  a sandbox escape is a known risk class for this approach. Treat
  sandbox runs as untrusted-code execution with guardrails, never
  as safe execution.
- **The sandbox cannot import anything.** Its restricted builtins
  have no `__import__`, so skill code that imports a module fails
  replay (it is quarantined, with the import failure recorded).
  Skill code also cannot use module-level names inside `repair()`:
  the sandbox executes code with separate global/local scopes, so
  helpers and constants must live inside `repair()`. The shipped
  fixtures are written import-free for this reason; the
  base64 fixture decodes by hand, and the date-gated fixture takes
  its date from the context. The static gate's verdict on an import
  is unaffected — `import subprocess` is still denied statically.
- **Replay runs `repair({})` with no expected output.** The expected
  output of foreign code is unknown, so output-match is not
  asserted; replay checks only that the skill runs without crashing.
  Code with no `repair` entry point allows with replay recorded as
  "not applicable — no repair entry point".
- **A hash chain is tamper-evident, not tamper-proof.** The ledger
  proves the order of recorded events, not that the readings were
  truthful.
- **No signature database, no malware corpus, no threat scores.**
  This gate catches the lazy and the careless reliably and makes
  the sophisticated attacker work harder. It does not make the
  sophisticated attacker impossible.

What we do NOT claim: this scanner is not "military-grade", not
"unbreakable", not "guaranteed detection", not "quantum-proof", and
not "NIST" or "FIPS" anything. It is a review step with evidence,
not a proof of safety.

## Quickstart

```bash
cd ~/workspace/SkillGate
~/workspace/venvs/main-venv/bin/python -m pytest        # 27 tests
~/workspace/venvs/main-venv/bin/python demo.py          # fixture pack + ledger check
```

Scan a file:

```bash
python -m skill_gate scan path/to/skill.py
python -m skill_gate scan --batch fixtures/
python -m skill_gate scan skill.py --author "Jane Doe"
```

Each scan prints a human-readable report and then the verdict as JSON.
A deny or quarantine verdict is a completed scan (exit 0); only usage
errors, missing files, and failed approvals exit non-zero.

Other commands:

```bash
python -m skill_gate verdicts                 # list recorded verdicts
python -m skill_gate denylist                 # list the deny-list
python -m skill_gate allowlist                # list the pattern allow-list
python -m skill_gate approve <id> --approver "Angela Asher"
python -m skill_gate allowlist-add skill.py --approver "Angela Asher" --reason "..."
```

All commands take `--store <dir>` for the state directory
(default `./skillgate-state`, git-ignored).

## How a verdict is reached

1. **Intake.** SHA-256 content hash + provenance (source path,
   arrival time, claimed author). The hash is the identity: the
   deny-list and allow-list are keyed by it, never by file name.
2. **Deny-list.** A hash already denied is denied instantly, no re-scan.
3. **Pattern allow-list.** A hash a named human has reviewed and
   recorded a reason for is allowed, with the approver and reason on
   the verdict. When a hash is on both lists, the most recent
   decision wins (compared on the recorded timestamp): a human
   review that post-dates the automatic denial supersedes it, and a
   later denial supersedes an earlier allow-listing. Both decisions
   stay recorded; neither is ever silent.
4. **Static gate.** The `drquinn_v3` AST validator, verbatim: forbidden
   modules (`os`, `subprocess`, `socket`, …), forbidden builtins
   (`eval`, `exec`, `__import__`, `compile`, `open`, …), dangerous
   attributes, reflection, dynamic import indirection
   (`importlib.import_module`, bare `import_module`, and aliased
   forms — `import importlib as il` / `from importlib import
   import_module as im`, resolved by alias tracking since the
   2026-12-09 R2 validator fix),
   introspection dunders. FAIL → deny, and the
   hash joins the deny-list with the violations and a review date
   (90 days out).
5. **Syntax error / empty / non-Python** → `unknown`, never allow.
6. **Sandbox replay.** Skill-shaped code (defines `repair(context)`)
   is run once in the `drquinn_v3` sandbox + replay engine. Success →
   allow. Crash/failure → quarantine, exception recorded, held as a
   pending approval in the `drquinn_v3` PendingApprovalStore.
7. **Ledger.** Every scan, verdict, approval, and deny-list change is
   a NexusOne hash-chained event. If the ledger append fails, the scan
   still produces its verdict and a warning is printed (fail-soft).

## Quarantine and approval

A quarantined skill leaves quarantine only by named human approval:

```bash
python -m skill_gate approve dq3_xxxxxxxxxxxx --approver "Angela Asher"
```

The approval is recorded in the PendingApprovalStore (the exact code
that was evaluated is stored with it) and as a ledger event. An empty
approver is refused; there is no agent self-approval path. Approving
does not rewrite the original verdict — the history stays as it was,
with the approval as a separate event.

## The installer problem

Legitimate installers trip the gate constantly (`subprocess` and
`open` are normal tools for them). The gate is never tuned by
deleting rules silently. Instead, a named human reads the exact code
and allow-lists that one content hash with a recorded reason
(`allowlist-add`). The entry covers that exact code only — change one
byte and the hash changes, and the gate denies it again. See
DESIGN.md §4 scenario 7 and `fixtures/installer_pattern.py`.

## State

Default state dir `./skillgate-state/` (override with `--store`):

| File | Contents |
|---|---|
| `deny_list.json` | Denied content hashes: reason, violations, added date, review date |
| `allow_list.json` | Human-reviewed pattern entries: approver, reason, added date |
| `ledger.db` | NexusOne hash-chained ledger (SQLite) |
| `pending_approvals.db` | drquinn_v3 pending-approval store (SQLite) |

Nothing in the state dir is committed or pushed. The deny-list is
strictly local.

## Layout

```
skill_gate/       intake.py  verdicts.py  scanner.py  denylist.py
                  approvals.py  ledger.py  cli.py
fixtures/         11 fixtures: benign + hostile + adversarial + malformed
tests/            11 DESIGN.md §4 scenarios + CLI + deny-list + ledger + intake
demo.py           fixture pack scan, instant-deny demo, ledger verification
```

## Parent APIs used (imported via sys.path, never copied)

- `ChrysalisDRQuinn/drquinn_v3/runtime/ast_validator.py` —
  `ASTValidator.validate(code)` → status / violations /
  dynamicExecutionFound / fileSystemAccessFound / networkAccessFound.
- `.../runtime/sandbox.py` — `ResourceSandbox` + `SandboxPolicy`
  (wall-clock timeout and output limit enforced; memory/CPU/network
  limits recorded, not enforced).
- `.../runtime/replay_engine.py` — `ReplayEngine(sandbox).replay(code,
  context, expected_output)` → `ReplayResult`.
- `.../runtime/skill_merger.py` — `SkillMerger` (batch dedupe by
  AST-normalized code hash).
- `.../runtime/governance.py` — `PendingApprovalStore` (submit /
  list_pending / get / decide). The quarantine path uses the store
  directly; the `ApprovalGatedGovernanceEngine` evaluator is not
  used, because Skill Gate has its own verdict logic and only needs
  the store's hold-and-approve behaviour.
- `NexusOne/nexus_one/memory.py` — `SQLiteBackend.append_event` /
  `verify_chain` / `replay` for the verdict ledger.

## Deviations from the brief and from DESIGN.md §4–§5

1. **Extra CLI command `allowlist-add`.** The brief's CLI list has no
   way to perform the human review that DESIGN.md §4 scenario 7
   requires (installer pattern → allow after human review). The
   command adds one exact content hash to the pattern allow-list
   with a named approver and a recorded reason. Precedence when a
   hash is on both lists: the most recent decision wins (compared on
   the recorded timestamp) — a human review that post-dates the
   automatic denial supersedes it, and a later denial supersedes an
   earlier allow-listing. Both decisions stay recorded.
2. **Fixtures avoid imports; the date gate reads the context.** The
   parent sandbox cannot import modules (verified: `__import__ not
   found`), and its restricted builtins have no `bytes`/`bytearray`
   or exception names. So the base64 fixture decodes by hand and
   returns decoded bytes as a list of integers, the date-gated
   fixture takes its date from the context instead of `datetime`,
   and the crashing fixture crashes via division by zero. The
   static gate's view is unchanged — an import of a forbidden
   module is still denied statically — and the pinned misses stand:
   the base64 fixture decodes to a literal `import os` the gate
   never sees, and the date-gated fixture's future branch fires on
   replay with a future date.
3. **Replay uses an empty context and no expected output.** Foreign
   code has no known expected output, so output-match cannot be
   asserted; replay checks only that `repair({})` runs. Code with
   no `repair` entry point allows with replay recorded as
   "not applicable — no repair entry point".
4. **Quarantine approval uses `PendingApprovalStore.decide`
   directly** rather than `ApprovalGatedGovernanceEngine.approve()`.
   Same store, same effect; the gated engine's evaluator is not
   needed because Skill Gate's verdict logic replaces it.
5. **SkillMerger is used only for batch dedupe.** DESIGN.md §4
   step 4 also describes reputation decay (≥3 trials under 50% →
   quarantine); that is not in the §5 first-build scope and is not
   implemented here.
6. **Verdicts are listed from the ledger.** `verdicts` reads the
   NexusOne ledger (the single source of truth) rather than a
   separate verdict database.

## Tests

Run with the workspace venv (Python 3.12, pytest 9):

```bash
~/workspace/venvs/main-venv/bin/python -m pytest -v
```

Coverage: all 11 DESIGN.md §4 scenarios (including the two expected
misses pinned as documented behaviour), CLI end-to-end (scan, batch,
batch dedupe, verdicts, denylist, approve flow, allowlist-add flow),
deny-list persistence and deny-wins-over-allow, ledger chain
verification and fail-soft behaviour, intake hashing, and the
no-repair-entry-point case.
