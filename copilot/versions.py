"""Versioned agent policy + tool orchestration. ACTIVE pointer file + audit log in ops.db."""
import os
import sqlite3
from datetime import datetime, timezone

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VDIR = os.path.join(ROOT, "versions")
ACTIVE = os.path.join(VDIR, "ACTIVE")
DEFAULT = "v2_1"


def available():
    return sorted(f[:-5] for f in os.listdir(VDIR) if f.endswith(".yaml"))


def load(name):
    p = os.path.join(VDIR, f"{name}.yaml")
    if not os.path.exists(p):
        raise ValueError(f"unknown version {name}; available: {available()}")
    return yaml.safe_load(open(p))


def active_name():
    return open(ACTIVE).read().strip() if os.path.exists(ACTIVE) else DEFAULT


def _audit(event, frm, to, reason):
    from data.generate import OPS_DB
    c = sqlite3.connect(OPS_DB)
    c.execute("INSERT INTO version_audit(ts,event,from_version,to_version,reason) VALUES(?,?,?,?,?)",
              (datetime.now(timezone.utc).isoformat(timespec="seconds"), event, frm, to, reason))
    c.commit()
    c.close()


def activate(name, reason="manual", event="activate"):
    load(name)  # validates
    prev = active_name()
    open(ACTIVE, "w").write(name)
    _audit(event, prev, name, reason)
    return prev, name


def rollback(to="v1", reason="regression detected"):
    return activate(to, reason, event="rollback")
