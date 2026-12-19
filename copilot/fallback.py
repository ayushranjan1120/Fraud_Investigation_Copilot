"""Deterministic rules-based triage used when the LLM, a tool, or the retriever is unavailable.
Uses only the data that is actually available; with missing data it ESCALATES (fails safe)."""


def rules_triage(alert, data, reason):
    sig, esc = [], []
    txs = (data.get("get_transactions") or {}).get("summary")
    dev = data.get("get_device")
    mer = data.get("get_merchant_risk")
    action = None
    if txs and txs["count_1h"] >= 5 and txs["small_count_1h"] >= 4:
        action = "decline"; sig.append("velocity>=5/hr with small amounts (P1)")
    elif mer and mer["risk_score"] >= 0.8 and txs and txs["prior_at_alert_merchant"] < 3:
        action = "decline"; sig.append("merchant risk>=0.8 with no purchase history (P4)")
    elif dev and dev["first_seen_days"] < 7 and dev["linked_cards"] >= 4:
        action = "decline"; sig.append("new device linked to >=4 cards (P3)")
    elif alert["amount"] >= 5000:
        action = "escalate"; sig.append("amount >= 5000 cap (P6)")
    elif txs and dev and mer and mer["risk_score"] < 0.3 and dev["first_seen_days"] >= 30 \
            and dev["linked_cards"] <= 1 and alert["alert_score"] < 0.8 and txs["count_1h"] <= 2:
        action = "approve"; sig.append("all available checks clean")
    else:
        action = "escalate"
        missing = [t for t in ("get_transactions", "get_device", "get_merchant_risk") if not data.get(t)]
        sig.append(f"insufficient/ambiguous evidence; unavailable: {missing or 'none'}")
    return {"action": action, "confidence": None, "p_fraud": None, "degraded": True, "degraded_reason": reason,
            "summary": f"RULES-BASED FALLBACK (degraded): {'; '.join(sig)}", "reasons": [],
            "escalate_reasons": ["fallback_mode"] if action == "escalate" else []}
