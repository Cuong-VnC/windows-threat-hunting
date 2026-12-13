import copy

import pytest

from wth.core import ROOT, read_json


@pytest.fixture
def raw_events():
    return copy.deepcopy(read_json(ROOT / "data/samples/demo-events.json"))


@pytest.fixture
def source():
    return {
        "source_id": "src-" + "a" * 24,
        "file_name": "synthetic.json",
        "sha256": "a" * 64,
        "synthetic": True,
    }
