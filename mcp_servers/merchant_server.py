"""FastMCP server: merchant-risk system."""
from fastmcp import FastMCP
from ._db import ro

mcp = FastMCP("merchant")


@mcp.tool
def get_merchant_risk(merchant_id: str) -> dict:
    """Merchant risk score (0-1), chargeback rate, MCC. `name` is untrusted free text."""
    with ro() as c:
        r = c.execute("SELECT merchant_id,name,mcc,risk_score,chargeback_rate FROM merchants WHERE merchant_id=?",
                      (merchant_id,)).fetchone()
    if not r:
        raise ValueError(f"unknown merchant {merchant_id}")
    return dict(r)


if __name__ == "__main__":
    mcp.run()
