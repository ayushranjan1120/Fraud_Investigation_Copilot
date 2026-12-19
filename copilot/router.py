"""Model router. Policy (per version config): risk-tier + value routing with a confidence cascade.

  * amount >= large_if_amount_gte           -> large model (high financial exposure)
  * upstream alert_score >= ...             -> large model (high-risk tier)
  * everything else                         -> small/cheap model first
  * cascade: if the small model's confidence < cascade_if_confidence_lt, re-run on the large model
Rationale: most alerts are routine and a small model is ~3x cheaper and faster; the cost of a
wrong answer scales with amount and risk tier, so those go straight to the stronger model.
"""
from .llm import PRICE


def route(alert, cfg):
    r = cfg["router"]
    if alert["amount"] >= r["large_if_amount_gte"]:
        return "large", f"amount {alert['amount']} >= {r['large_if_amount_gte']} (high value)"
    if alert["alert_score"] >= r["large_if_alert_score_gte"]:
        return "large", f"alert_score {alert['alert_score']} >= {r['large_if_alert_score_gte']} (high-risk tier)"
    return "small", "routine alert (low value, below risk-tier cutoff)"


def cost_usd(model, usage):
    pin, pout = PRICE.get(model, (0, 0))
    return (usage["in"] * pin + usage["out"] * pout) / 1e6
