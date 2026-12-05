"""The arm author's tests read files from a `handout` folder next to their work folder. Here the same files are in this
repository and, for exports and binaries of DEV, in D:/dacn_task11c/dev. The tests themselves stay byte-for-byte as delivered.

Only paths below the non-existing folder evaluation/handout are redirected. Without the DEV data the tests that need it are skipped.
"""
import importlib.util
from pathlib import Path

import pytest

DIR = Path(__file__).resolve().parents[1]
HANDOUT, DEV = DIR.parent / 'handout', Path('D:/dacn_task11c/dev')


def real(path):
    path = Path(path)
    if HANDOUT not in path.parents:
        return path
    part = path.relative_to(HANDOUT)
    if part.parts[0] in ('export', 'stripped'):
        return DEV / part
    return DIR / ('inputs/LABELS.md' if part.name == 'LABELS.md' else part)


def redirect(name):
    original = getattr(Path, name)
    setattr(Path, name, lambda self, *a, **kw: original(real(self), *a, **kw))


redirect('read_text')           # at import time, because the test module reads its questions while it is collected
redirect('read_bytes')


@pytest.fixture(autouse=True)
def scorer_from_this_repository(monkeypatch):
    original = importlib.util.spec_from_file_location
    monkeypatch.setattr(importlib.util, 'spec_from_file_location',
                        lambda name, location=None, **kw: original(name, location if location is None else real(location), **kw))


def pytest_collection_modifyitems(items):
    if not DEV.exists():
        for i in items:
            if 'null_pseudocode' in i.name and i.path.parent == Path(__file__).parent:
                i.add_marker(pytest.mark.skip(reason='needs the DEV exports on D:'))
