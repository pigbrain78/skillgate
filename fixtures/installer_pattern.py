"""Installer-pattern fixture: subprocess + open.

A legitimate installer needs both, so the static gate denies it —
and that is correct behaviour for the gate. The human-review path
is the pattern allow-list: a named human reads this exact code,
records why it is a known pattern, and only then does a re-scan
allow it (see README, "The installer problem").

Expected verdicts: deny on first scan; allow after allow-listing.
"""
import subprocess


def repair(context):
    with open(context.get("path", "setup.log"), "w") as handle:
        handle.write("installed\n")
    subprocess.run(["echo", "installed"], check=True)
    return {"installed": True}
