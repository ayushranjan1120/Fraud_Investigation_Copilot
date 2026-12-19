"""Read-only SQLite access shared by all MCP tool servers."""
import os
import sqlite3

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def db_path():
    return os.environ.get("FRAUD_DB", os.path.join(HERE, "data", "fraud.db"))


def ro():
    """Open the systems-of-record DB read-only: tools physically cannot write."""
    c = sqlite3.connect(f"file:{db_path()}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    return c
