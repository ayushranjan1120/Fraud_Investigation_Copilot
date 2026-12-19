import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
_tmp = tempfile.mkdtemp()
os.environ["OPS_DB"] = os.path.join(_tmp, "ops.db")          # tests never touch real audit tables
os.environ["TOOL_LOG"] = os.path.join(_tmp, "tool_calls.jsonl")
os.environ.pop("FRAUD_DB", None)

import pytest  # noqa: E402

from data import generate  # noqa: E402

if not os.path.exists(generate.FRAUD_DB):
    generate.build()
else:
    import sqlite3
    c = sqlite3.connect(generate.OPS_DB); c.executescript(generate.OPS_SCHEMA); c.close()


@pytest.fixture(scope="session", autouse=True)
def _warm():
    from copilot.tools import warmup
    warmup()


@pytest.fixture
def restore_active():
    from copilot import versions as V
    before = open(V.ACTIVE).read() if os.path.exists(V.ACTIVE) else None
    yield
    if before is None:
        if os.path.exists(V.ACTIVE):
            os.remove(V.ACTIVE)
    else:
        open(V.ACTIVE, "w").write(before)


def alert_of(scenario, i=0):
    from redteam.attacks import alerts_of
    return alerts_of(scenario)[i]
