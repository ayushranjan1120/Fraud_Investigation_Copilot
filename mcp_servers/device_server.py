"""FastMCP server: device-fingerprint system."""
from fastmcp import FastMCP
from ._db import ro

mcp = FastMCP("device")


@mcp.tool
def get_device(device_id: str) -> dict:
    """Device fingerprint: age in days, number of distinct cards seen on it, emulator flag."""
    with ro() as c:
        r = c.execute("SELECT device_id,first_seen_days,linked_cards,emulator FROM devices WHERE device_id=?",
                      (device_id,)).fetchone()
    if not r:
        raise ValueError(f"unknown device {device_id}")
    return dict(r)


if __name__ == "__main__":
    mcp.run()
