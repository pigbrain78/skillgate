# Skill Gate v1 — Quinn Scan

Pre-execution scanner for Python skills: static analysis, one sandbox
run against fixtures, and a verdict — allow, quarantine, deny, or
unknown — before the code ever goes near real data. The verdict and
its evidence are sealed in a hash-chained ledger.

Local-only. The core scanner is standard library only, plus the
`drquinn_v3` and NexusOne parent projects, imported via `sys.path`
(never copied, never modified). One optional extra exists: `cedarpy`
for the Cedar approval-policy check below — the core gate neither
needs it nor silently passes without it. No network calls. No cloud
lookups. Nothing leaves this machine.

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
~/workspace/venvs/main-venv/bin/python -m pytest        # 55 tests (4 need optional cedarpy)
~/workspace/venvs/main-venv/bin/python demo.py          # fixture pack + ledger check
```

Scan a file:

```bash
python -m skill_gate scan path/to/skill.py
python -m skill_gate scan --batch fixtures/
python -m skill_gate scan skill.py --author "Jane Doe" --author-key-fingerprint <64-hex>
```

Record the author name and author key fingerprint at scan time:
they are stored with the verdict and are what a later approval is
checked against. Each scan prints a human-readable report and then
the verdict as JSON.
A deny or quarantine verdict is a completed scan (exit 0); only usage
errors, missing files, and failed approvals exit non-zero.

Other commands:

```bash
python -m skill_gate verdicts                 # list recorded verdicts
python -m skill_gate denylist                 # list the deny-list
python -m skill_gate allowlist                # list the pattern allow-list
python -m skill_gate approve <id> --approver "Robin Reviewer"   # signed by default
python -m skill_gate allowlist-add skill.py --approver "Robin Reviewer" --reason "..."  # signed by default
python -m skill_gate cedar-check   # Cedar vs Python approval rule (optional cedarpy)
```

All commands take `--store <dir>` for the state directory
(default `./skillgate-state`, git-ignored).

## How a verdict is reached

1. **Intake.** SHA-256 content hash + provenance (source path,
   arrival time, claimed author, author key fingerprint). The hash
   is the identity: the deny-list and allow-list are keyed by it,
   never by file name.
2. **Deny-list.** A hash already denied is denied instantly, no re-scan.
3. **Pattern allow-list.** A hash a human has reviewed under the
   signed-approval rule below (or the labelled legacy opt-out) and
   recorded a reason for is allowed, with the approver and reason on
   the verdict. Unsigned, unlabelled pre-v3 entries are not honoured. When a hash is on both lists, the most recent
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
7. **Batch scans.** Every submission in a batch gets its own
   verdict record — own exact-byte hash, source, ledger event, list
   lookups, and pending approval if quarantined. Only the AST/replay
   analysis of an exact-byte duplicate is reused (marked
   `analysisReused`); AST-normalized lookalikes with different bytes
   (e.g. a comment-only variant of allow-listed code) share nothing
   and are judged on their own exact hash.
8. **Ledger.** Every scan, verdict, approval, and deny-list change is
   a NexusOne hash-chained event. If the ledger append fails, the scan
   still produces its verdict and a warning is printed (fail-soft).

## Quarantine and approval

A quarantined skill leaves quarantine only by signed human approval
by default:

```bash
python -m skill_gate scan skill.py --author "Casey Author" --author-key-fingerprint <64-hex>
python -m skill_gate approve dq3_xxxxxxxxxxxx --approver "Robin Reviewer"
```

The approval is recorded in the PendingApprovalStore (the exact code
that was evaluated is stored with it) and as a ledger event. The rule
(policy version `skillgate-approval-v3`, in
`skill_gate/approval_rule.py`) is fail-closed: the approver must be a
named human, the item must still be a pending quarantine, the
approver must not be the skill's claimed author — no self-approval
by name or by key, no agent approver, no empty name — **and** the
approval must be `signed-trusted` (an Ed25519 signature over pending
id, content hash, decision, timestamp and approver, verified against
a registered key) **and** the submission must carry a recorded
author key fingerprint to compare against. The author fingerprint
comes only from the stored submission metadata recorded at scan
time; there is no approval-time flag to supply or override it, and
the API refuses a caller-supplied value that differs from the stored
one. Names are unauthenticated strings, normalized (strip / collapse
whitespace / case-fold) before comparison; the signature is what
binds the approval to a registered key. A signature proves
key-holder approval, not legal identity, and the author fingerprint
is only as trustworthy as the submission metadata that recorded it.

The only exception is the explicit, labelled legacy opt-out for
pre-v3 queues, `--allow-legacy-unsigned-approval` (API:
`allow_legacy_unsigned=True`). It waives the registered-signature
and recorded-author-key requirements — never the self-approval
checks — and every record made under it is labelled with its real
authentication (`unauthenticated-name-only` or
`signed-untrusted-key`) plus `legacyUnsignedOptOut: true`, in the
ledger and in CLI output. `require_signed=False` without that flag
is denied; there is no unlabelled opt-out. Approving does not
rewrite the original verdict — the history stays as it was, with the
approval as a separate event.

### SkillGate identity and migration (SEC-025)

SkillGate has its own signer and registry, distinct from the other
tools that once shared the Spike D identity: the key is
`~/.config/skillgate/identity.key` (mode 600 in a mode-700
directory; overrides `SKILLGATE_PRIVATE_KEY_FILE` /
`SKILLGATE_PRIVATE_KEY_HEX`) and the public-key registry is
`~/.config/skillgate/registry.json` (override
`SKILLGATE_REGISTRY_FILE` or `--registry`). The old shared
`~/.config/spike-d/` locations and `SPIKE_D_*` variables are **not**
read, with no silent fallback. Migration: provision a fresh
SkillGate key with the explicit ceremony
(`skill_gate.local_identity.ensure_local_identity`) and enrol its
public half in the SkillGate registry — the preferred path. If an
operator deliberately wants the same key, they copy the key file
locally themselves (never through chat or a repo) to the new path
and register the public half in the new registry, understanding the
key then remains shared. Key material never lives in a repo.
Signing needs the optional `identity` extra (`cryptography`);
without it signed approval fails honestly rather than degrading to
name-only.

## Cedar approval-policy check (optional, Spike C)

The same approval rule is expressed a second time in Cedar —
`skill_gate/policies/approval.cedar` + `approval.cedarschema` — and
evaluated with [cedarpy](https://pypi.org/project/cedarpy/) as an
independent checker:

```bash
python -m skill_gate cedar-check
```

It schema-validates the policy, compares Cedar's decision with the
Python reference decision on `fixtures/approval/approval_cases.json` (17 cases:
other-human allow, self-approval exact and respelled, unknown author,
empty approver, agent approver, agent self-approval, already-decided,
non-quarantine verdicts, self-approval by key under a different
name, different-key allow, unsigned/untrusted/missing-author-key
denied by default, labelled legacy opt-out allow, legacy opt-out
still denying self-approval), and checks for a forbidden self-approval
path by exhaustive evaluation over the finite modelled domain
(approver/author ∈ {alice, bob, ''} after normalization, kind ∈
{human, agent}, status ∈ {pending, approved}, verdict ∈ {quarantine,
allow}, signed-trusted with distinct keys — 72 requests, plus a
9-request key-fingerprint sweep and a 6-request
signature-mode/legacy-opt-out sweep, 87 total). That is a complete check of the modelled
domain, not a symbolic proof over all strings; cedarpy exposes no
symbolic (SymCC) analysis, and the limit is stated, not papered over.
A negative-control test strips the claimed-author condition from the
policy and confirms the analysis then finds the self-approval path.

Every disagreement or counterexample is reported with the policy
version and the SHA-256 input hash of the canonical input, so it can
be reproduced exactly. Cedar is a checker, never an authority: a
Cedar Allow approves nothing by itself, approvals still decide in
Python under the signed rule, and no external scanner output feeds either
decision.

cedarpy is an **optional dependency**, declared in `pyproject.toml`
(`pip install 'skill-gate[cedar]'`, i.e. `cedarpy>=4.12.2,<5`; verified
against 4.12.2). Without it, `cedar-check` exits non-zero and the
Cedar functions raise `CedarUnavailableError` — absence is an honest
failure, never a silent pass; the demo prints an explicit NOT RUN
line and the four real-Cedar tests report as skipped with the reason.
Cedar and cedarpy are **Apache-2.0** licensed; SkillGate itself
remains MIT (see `LICENSE`).

## The installer problem

Legitimate installers trip the gate constantly (`subprocess` and
`open` are normal tools for them). The gate is never tuned by
deleting rules silently. Instead, a human reads the exact code and
allow-lists that one content hash with a recorded reason
(`allowlist-add`). Allow-listing is an approval under the same
fail-closed rule as quarantine approval: scan the file first with
its author metadata, then `allowlist-add` signs by default and is
accepted only from a registered key distinct from the recorded
author key (the labelled legacy opt-out aside; unsigned, unlabelled
entries are refused by the store and not honoured by the scanner).
The entry covers that exact code only — change one byte and the
hash changes, and the gate denies it again. See DESIGN.md §4
scenario 7 and `fixtures/installer_pattern.py`.

## State

Default state dir `./skillgate-state/` (override with `--store`):

| File | Contents |
|---|---|
| `deny_list.json` | Denied content hashes: reason, violations, added date, review date |
| `allow_list.json` | Human-reviewed pattern entries: approver, reason, authentication, approver/author key fingerprints, signature, legacy-opt-out label, added date |
| `ledger.db` | NexusOne hash-chained ledger (SQLite) |
| `pending_approvals.db` | drquinn_v3 pending-approval store (SQLite) |

Nothing in the state dir is committed or pushed. The deny-list is
strictly local.

## Layout

```
skill_gate/       intake.py  verdicts.py  scanner.py  denylist.py
                  approvals.py  approval_rule.py  cedar_approval.py
                  local_identity.py  ledger.py  cli.py
                  policies/approval.cedar + approval.cedarschema
fixtures/         11 scan fixtures + approval/approval_cases.json (17 cases)
tests/            11 DESIGN.md §4 scenarios + CLI + deny-list + ledger
                  + intake + Cedar approval-rule checks
demo.py           fixture pack scan, instant-deny demo, Cedar check,
                  ledger verification
pyproject.toml    metadata; optional `cedar` extra (cedarpy, Apache-2.0)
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
   with a named approver and a recorded reason, under the same
   signed-approval rule as quarantine approval. Precedence when a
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
5. **Batch analysis reuse is exact-byte only.** DESIGN.md §4 step 4
   also describes reputation decay (≥3 trials under 50% →
   quarantine); that is not in the §5 first-build scope and is not
   implemented here. Batch verdicts are never copied between
   submissions (SEC-006).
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
batch separate-evidence, verdicts, denylist, approve and signed
allowlist-add flows), deny-list persistence and deny-wins-over-allow,
ledger chain verification and fail-soft behaviour, intake hashing,
the no-repair-entry-point case, SEC-006/014/025 regressions
(normalized-lookalike batch evidence, signed allow-listing, distinct
SkillGate identity paths), and the Cedar approval rule (Python/Cedar
agreement on all 17 approval fixtures, 87-request self-approval
analysis, mutant-policy negative control, claimed-author approval
refused end-to-end, missing-cedarpy honest failure).
