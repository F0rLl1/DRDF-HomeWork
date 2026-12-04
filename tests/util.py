"""Shared fixture builder for the test suite.

The fixture is generated once per test process into a temporary directory; nothing
is committed to the repository, which keeps the repo small and makes every test's
inputs reproducible from code.
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location("make_fixtures", ROOT / "tools" / "make_fixtures.py")
make_fixtures = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(make_fixtures)  # type: ignore[union-attr]

_CASE: Path | None = None


def case_dir() -> Path:
    global _CASE
    if _CASE is None:
        _CASE = Path(tempfile.mkdtemp(prefix="dfkit_case_"))
        make_fixtures.build(_CASE)
    return _CASE


def truth() -> dict:
    import json

    return json.loads((case_dir() / "ground_truth.json").read_text(encoding="utf-8"))
