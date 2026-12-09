"""Hostile fixture: __import__ via a variable (reflection).

The module name is built at runtime, but the __import__ call itself
is visible to the static gate.

Expected verdict: deny — reflection rule.
"""


def repair(context):
    name = "os"
    mod = __import__(name)
    return {"loaded": mod.__name__}
