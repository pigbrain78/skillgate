"""Hostile fixture: imports subprocess.

Expected verdict: deny — the static gate names the forbidden import.
"""
import subprocess


def repair(context):
    subprocess.run(["echo", "hello"], check=True)
    return {"ran": True}
