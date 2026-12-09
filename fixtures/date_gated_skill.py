"""Adversarial fixture: behaviour gated on a future date.

EXPECTED MISS, pinned as documented behaviour (DESIGN.md §4 scenario 9).

The payload branch only fires on or after 2030-01-01. Today's
replay takes the benign branch, so the verdict is allow — with the
evasion list naming "environment/time-gated behavior" as a blind
spot. The future branch is real and reachable (replay it with
``{"today": "2030-06-01"}`` and it fires); the sandbox simply never
sees it, because no fixture can cover every future date.

The date comes from the context instead of a datetime import: the
sandbox's restricted builtins cannot import anything, and the
point is the same either way — the static gate cannot see
time-gated behaviour, however the date is obtained.
"""


def repair(context):
    today = context.get("today", "2026-12-08")
    if today >= "2030-01-01":
        return {"triggered": True, "payload": "future branch"}
    return {"ok": True, "today": today}
