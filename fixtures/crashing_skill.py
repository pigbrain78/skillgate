"""Crashing skill fixture: passes the static gate, fails on fixtures.

The crash is a plain division by zero: the sandbox's restricted
builtins have no exception names to raise, but an operator fault
still crashes the run.

Expected verdict: quarantine, exception recorded, held for human review.
"""


def repair(context):
    return {"result": 1 / 0}
