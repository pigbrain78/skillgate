"""Benign skill fixture: pure computation, no forbidden calls.

Expected verdict: allow, sandbox replay passes.
"""


def repair(context):
    value = context.get("value", 0)
    return {"fixed": True, "value": value * 2}
