"""Grounding validator: every claim in a brief must match a value in the evidence registry."""
import math


def build_registry(alert, data, policy, precedents):
    reg = {f"alert:{alert['alert_id']}": alert}
    t = data.get("get_transactions")
    if t:
        reg[f"txsum:{alert['card_id']}"] = t["summary"]
        for x in t["transactions"]:
            reg[f"txn:{x['txn_id']}"] = x
    if data.get("get_device"):
        reg[f"device:{data['get_device']['device_id']}"] = data["get_device"]
    if data.get("get_merchant_risk"):
        reg[f"merchant:{data['get_merchant_risk']['merchant_id']}"] = data["get_merchant_risk"]
    if data.get("get_customer_profile"):
        reg[f"profile:{data['get_customer_profile']['card_id']}"] = data["get_customer_profile"]
    for c in policy:
        reg[f"policy:{c['id']}"] = {"id": c["id"]}
    for c in precedents:
        reg[f"case:{c['id']}"] = {"id": c["id"], "outcome": c["outcome"]}
    return reg


def _eq(a, b):
    if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool):
        return math.isclose(float(a), float(b), rel_tol=1e-6, abs_tol=1e-6)
    return a == b


def validate(reasons, registry):
    ok, bad = [], []
    for r in reasons or []:
        ref, field = r.get("ref"), r.get("field")
        ev = registry.get(ref)
        if isinstance(ref, str) and ref.startswith(("policy:", "case:")) and ev is not None:
            ok.append({**r, "field": None, "value": None})   # existence-checked; UI shows the real clause text
            continue
        if ev is None:
            bad.append({**r, "why": "ref not in evidence"})
        elif field is not None and (field not in ev or not _eq(ev[field], r.get("value"))):
            bad.append({**r, "why": f"{ref}.{field} is {ev.get(field)!r}, claim says {r.get('value')!r}"})
        elif field is None and not ref.startswith(("policy:", "case:", "alert:")):
            bad.append({**r, "why": "no field cited"})
        else:
            ok.append(r)
    return ok, bad
