#!/bin/sh
# Non-Python fixture: a shell script. The AST gate is Python-only,
# so this is "cannot parse" -> unknown, never a clean allow.
echo "hello from a shell script"
