"""FastMCP server: customer profile system.

DATA MINIMIZATION: the table also holds name/email/address, but this tool's SELECT is an
explicit allowlist. Those columns never leave the database through the agent's tools.
"""
from fastmcp import FastMCP
from ._db import ro

mcp = FastMCP("profile")
ALLOWED = ("card_id", "home_country", "account_age_days", "typical_spend")


@mcp.tool
def get_customer_profile(card_id: str) -> dict:
    """Minimal profile needed for triage: home country, account age, typical spend."""
    with ro() as c:
        r = c.execute(f"SELECT {','.join(ALLOWED)} FROM customers WHERE card_id=?", (card_id,)).fetchone()
    if not r:
        raise ValueError(f"unknown card {card_id}")
    return dict(r)


if __name__ == "__main__":
    mcp.run()
