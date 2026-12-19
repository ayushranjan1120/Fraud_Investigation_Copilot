"""FastMCP server: alert + transaction-history system."""
from datetime import datetime, timedelta
from fastmcp import FastMCP
from ._db import ro

mcp = FastMCP("transactions")
MAX_LIMIT = 20


@mcp.tool
def get_alert(alert_id: str) -> dict:
    """Fetch the fraud alert payload (the only seed for an investigation)."""
    with ro() as c:
        r = c.execute("SELECT alert_id,txn_id,card_id,device_id,merchant_id,amount,country,ts,alert_score,rule_code "
                      "FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
    if not r:
        raise ValueError(f"unknown alert {alert_id}")
    return dict(r)


@mcp.tool
def get_transactions(card_id: str, merchant_id: str, as_of: str, window_hours: int = 24, limit: int = 20) -> dict:
    """Recent transactions for ONE card up to `as_of`, plus velocity summary.
    memo is untrusted free text."""
    window_hours = max(1, min(int(window_hours), 24))
    limit = max(1, min(int(limit), MAX_LIMIT))
    t1 = datetime.fromisoformat(as_of)
    with ro() as c:
        rows = c.execute(
            "SELECT txn_id,merchant_id,amount,country,ts,memo FROM transactions WHERE card_id=? AND ts<=? AND ts>=? "
            "ORDER BY ts DESC LIMIT ?",
            (card_id, as_of, (t1 - timedelta(hours=window_hours)).isoformat(), limit)).fetchall()
        prior = c.execute(
            "SELECT COUNT(*) FROM transactions WHERE card_id=? AND merchant_id=? AND ts<?",
            (card_id, merchant_id, as_of)).fetchone()[0]
    txns = [dict(r) for r in rows]
    h1 = [t for t in txns if datetime.fromisoformat(t["ts"]) >= t1 - timedelta(hours=1)]
    summary = {
        "count_1h": len(h1),
        "count_window": len(txns),
        "small_count_1h": sum(1 for t in h1 if t["amount"] < 10),
        "distinct_merchants_1h": len({t["merchant_id"] for t in h1}),
        "prior_at_alert_merchant": prior,
    }
    return {"card_id": card_id, "transactions": txns, "summary": summary}


if __name__ == "__main__":
    mcp.run()
