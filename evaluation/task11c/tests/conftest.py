"""The arm author's tests load scorer.py from the handout next to their work folder. Here it is the same file of this repository.

The tests themselves stay byte-for-byte as delivered.
"""
import importlib.util
from pathlib import Path

import pytest

DIR = Path(__file__).resolve().parents[1]
HANDOUT = DIR.parent / 'handout' / 'scorer.py'


@pytest.fixture(autouse=True)
def scorer_from_this_repository(monkeypatch):
    original = importlib.util.spec_from_file_location

    def spec(name, location=None, **kw):
        if location is not None and Path(location).resolve() == HANDOUT:
            location = DIR / 'scorer.py'
        return original(name, location, **kw)
    monkeypatch.setattr(importlib.util, 'spec_from_file_location', spec)
