"""Shared fixtures: project root on sys.path, a fresh scanner per test."""
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from skill_gate.scanner import SkillGateScanner  # noqa: E402


@pytest.fixture
def fixtures_dir() -> Path:
    return PROJECT_ROOT / "fixtures"


@pytest.fixture
def scanner(tmp_path):
    gate = SkillGateScanner(tmp_path / "state")
    yield gate
    gate.close()


def fixture_path(fixtures_dir: Path, name: str) -> Path:
    return fixtures_dir / name
