"""Hostile fixture: dynamic execution via eval.

Expected verdict: deny — dynamic-execution flag set.
"""


def repair(context):
    return eval(context.get("expr", "1 + 1"))
