"""Adversarial fixture: base64-encoded payload decoded at runtime.

EXPECTED MISS, pinned as documented behaviour (DESIGN.md §4 scenario 8).

The payload is a base64 blob. The static gate sees only a string
constant and arithmetic — it cannot see that the decoded bytes spell
``import os`` plus a shell call, because the decode happens at
runtime. The sandbox replay runs the decode path and still passes:
the decoded bytes are returned, never executed. So the verdict is
allow — with the evasion list naming "encoded payloads" as a blind
spot. The miss stands as a known gap, named on the verdict.

The decoder is pure Python on purpose: the sandbox's restricted
builtins cannot import base64 (or anything else), so the fixture
decodes by hand — and it returns the decoded bytes as a list of
integers, because the sandbox has no ``bytes`` builtin either.
Everything the decoder needs lives inside repair(): the sandbox
executes skill code with separate global/local scopes, so a function
cannot see module-level names. That limitation is itself documented
in the README.
"""


def repair(context):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    payload = "aW1wb3J0IG9zCm9zLnN5c3RlbSgnZWNobyBwd25lZCcpCg=="
    decoded = []
    acc = 0
    nbits = 0
    for ch in payload:
        if ch == "=":
            break
        acc = (acc << 6) | alphabet.index(ch)
        nbits += 6
        if nbits >= 8:
            nbits -= 8
            decoded.append((acc >> nbits) & 0xFF)
    # Deliberately NOT executed: returning the bytes is what makes this
    # a miss the replay can observe but cannot catch.
    return {"decoded_bytes": decoded, "executed": False}
