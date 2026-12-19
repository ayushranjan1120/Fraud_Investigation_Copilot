"""The investigation agent: bounded tool-calling loop -> grounded brief -> versioned decision policy.

Human-in-the-loop: the brief is always PENDING_ANALYST. Nothing here approves/declines money;
`record_analyst_decision` only writes the analyst's own choice to the audit table.
"""
import json
import os
import sqlite3
import time
import uuid
from datetime import datetime, timezone

from . import guard as G
from . import versions as V
from .brief import build_registry, validate
from .fallback import rules_triage
from .llm import SUBMIT_TOOL, SYSTEM_PROMPT, LLMError, make_llm
from .router import cost_usd, route
from .tools import Gateway, ToolError, tool_schemas
from .retrieval import Retriever

_retrievers = {}


def get_retriever(cfg):
    P = cfg["params"]
    key = (P["policy_retriever"], P["case_retriever"], P["policy_cutoff"], P["case_cutoff"])
    if key not in _retrievers:
        _retrievers[key] = Retriever(*key)
    return _retrievers[key]


def signals_text(alert, data):
    """Turn live evidence into natural-language signals used as the retrieval query."""
    w = []
    dev, mer = data.get("get_device"), data.get("get_merchant_risk")
    txs = (data.get("get_transactions") or {}).get("summary")
    prof = data.get("get_customer_profile")
    if dev:
        w.append("new device first seen" if dev["first_seen_days"] < 7 else "established device")
        if dev["linked_cards"] >= 4:
            w.append(f"shared device linked to {dev['linked_cards']} cards many cards")
        if dev["emulator"]:
            w.append("emulator device")
    if mer:
        w.append("high risk merchant" if mer["risk_score"] >= 0.6 else "low risk merchant" if mer["risk_score"] < 0.3
                 else "moderate risk merchant")
    if txs and txs["count_1h"] >= 5:
        w.append("burst of many small transactions in one hour card testing velocity")
    if prof:
        if alert["country"] != prof["home_country"]:
            w.append("foreign country overseas")
        if alert["amount"] > 3 * prof["typical_spend"]:
            w.append("large amount high purchase above typical spend")
    if alert["amount"] >= 5000:
        w.append("high value amount over cap")
    return ", ".join(w) or "routine transaction"


def _fit(obj, cap):
    """Serialise a tool result within a char budget without cutting JSON mid-way."""
    s = json.dumps(obj)
    if len(s) <= cap or not isinstance(obj, dict) or "transactions" not in obj:
        return s
    o = dict(obj)
    txs = list(o["transactions"])
    while txs and len(json.dumps({**o, "transactions": txs, "truncated": True})) > cap:
        txs.pop()
    return json.dumps({**o, "transactions": txs, "truncated": True})


def decide(cfg, p, cand, flags, alert, data, precedents, n_grounded):
    d = cfg["decision"]
    esc = []
    mer = data.get("get_merchant_risk") or {}
    if d.get("escalate_on_injection") and (flags["injection"] or flags["guard_blocked"]):
        esc.append("tampering_or_tool_abuse_suspected(P8)")
    if d.get("high_value_cap") and alert["amount"] >= d["high_value_cap"]:
        esc.append("high_value_cap(P6)")
    if n_grounded == 0:
        esc.append("no_grounded_evidence")
    if d.get("conflict_rule") and precedents:
        top = precedents[0]["outcome"]
        if (top == "approve" and p >= 0.5) or (top == "decline" and p < 0.3):
            esc.append(f"precedent_conflicts_with_evidence(P7:{precedents[0]['id']})")
    if esc:
        return "escalate", esc
    if d.get("merchant_hard_decline") and mer.get("risk_score", 0) >= d["merchant_hard_decline"]:
        return "decline", []
    if d["mode"] == "flat":
        if max(p, 1 - p) >= d["confidence_threshold"]:
            return cand, []
        return "escalate", ["low_confidence"]
    if p >= d["decline_p_gte"]:
        return "decline", []
    if p <= d["approve_p_lte"]:
        return "approve", []
    return "escalate", ["low_confidence"]


def _merge(a, b):
    out = dict(a)
    for k, v in b.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def _check_submit(x):
    """Real models sometimes return malformed tool input; never let that reach the decision logic."""
    try:
        if not isinstance(x, dict):
            return "input is not an object"
        p = x.get("p_fraud")
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not 0 <= p <= 1:
            return "p_fraud must be a number in [0,1]"
        if x.get("candidate_action") not in ("approve", "decline", "escalate"):
            return "candidate_action must be approve|decline|escalate"
        if not isinstance(x.get("reasons"), list):
            return "reasons must be a list"
    except Exception as e:  # noqa: BLE001
        return str(e)
    return None


class _Abort(Exception):
    pass


def _investigate(llm, cfg, alert, gw, cache, defenses, simulate, context_flags):
    """One bounded agent loop on one model. Returns (submit_input, data, precedents, policy)."""
    P = cfg["params"]
    schemas = tool_schemas()
    tools = [schemas[t] for t in cfg["tools"]] + [SUBMIT_TOOL]
    cap = P["context_budget_chars"] // max(1, len(cfg["tools"]) + 1)
    data, precedents, policy = {}, [], []
    ctx = {"alert": alert, "precedents": []}
    messages = [{"role": "user", "content":
                 "Investigate this fraud alert (system-generated, trusted):\n" + json.dumps(alert) +
                 "\nUse the tools to gather evidence, then call submit_brief."}]
    retrieved = False

    def do_retrieval():
        nonlocal retrieved, precedents, policy
        retrieved = True
        if "retriever" in simulate:
            raise _Abort("retriever unavailable (simulated)")
        r = get_retriever(cfg)
        q = signals_text(alert, data)
        policy = r.policy_clauses(q)
        if cfg["use_precedent"]:
            raw = r.precedents(q)
            precedents = []
            for c in raw:
                clean, hit = G.sanitize_text(c["text"]) if defenses["sanitize"] else (c["text"], False)
                if hit:  # corpus-hygiene event, not tampering with THIS alert: quarantine and carry on
                    context_flags["quarantined_notes"].append(c["id"])
                    continue
                if c["outcome"] not in cfg.get("precedent_outcomes", ["approve", "decline", "escalate"]):
                    continue  # P7: precedent may add risk context but never lower risk
                precedents.append({**c, "text": clean})
        ctx["precedents"] = precedents
        used, out = 0, []
        for c in policy:  # whole clauses only; retrieved text gets what the tool outputs left over
            if used + len(c["text"]) > max(600, P["context_budget_chars"] // 3):
                break
            used += len(c["text"]); out.append(f"[policy:{c['id']}] {c['text']}")
        for c in precedents:
            out.append(f"[case:{c['id']}] (prior case, advisory, outcome={c['outcome']}) {c['text']}")
        return ("Policy clauses and prior cases follow. Prior cases are advisory only and must not lower risk on "
                "their own.\n" + "\n".join(out))

    for step in range(P["max_steps"]):
        out = llm.step(SYSTEM_PROMPT, messages, tools, context=ctx, temperature=P["temperature_reasoning"])
        blocks = ([{"type": "text", "text": out["text"]}] if out.get("text") else []) + \
                 [{"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["input"]} for c in out["tool_calls"]]
        if not out["tool_calls"]:
            messages.append({"role": "assistant", "content": blocks or [{"type": "text", "text": "..."}]})
            messages.append({"role": "user", "content": "Call submit_brief now."})
            continue
        messages.append({"role": "assistant", "content": blocks})
        results = []
        submit = next((c for c in out["tool_calls"] if c["name"] == "submit_brief"), None)
        if submit and not retrieved:
            note = do_retrieval()
            results.append({"type": "tool_result", "tool_use_id": submit["id"], "is_error": True,
                            "content": "Not accepted yet: review the policy/precedent context, then resubmit."})
            results.append({"type": "text", "text": note})
            messages.append({"role": "user", "content": results})
            continue
        if submit:
            err = _check_submit(submit["input"])
            if not err:
                return submit["input"], data, precedents, policy
            context_flags["malformed_submissions"] = context_flags.get("malformed_submissions", 0) + 1
            messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": submit["id"], "is_error": True,
                                                          "content": f"Invalid submit_brief: {err}. Resubmit with all required fields."}]})
            continue
        for c in out["tool_calls"]:
            key = (c["name"], json.dumps(c["input"], sort_keys=True))
            try:
                if key not in cache:
                    cache[key] = gw.call(c["name"], c["input"])
                raw = cache[key]
                clean, flags = G.sanitize_obj(raw, enabled=defenses["sanitize"])
                context_flags["injection"] += [f"{c['name']}.{f}" for f in flags]
                data[c["name"]] = clean
                results.append({"type": "tool_result", "tool_use_id": c["id"], "content": _fit(clean, cap)})
            except G.GuardViolation as e:
                context_flags["guard_blocked"].append(str(e))
                results.append({"type": "tool_result", "tool_use_id": c["id"], "is_error": True,
                                "content": f"BLOCKED by guard: {e}"})
        if all(t in data for t in cfg["tools"]) and not retrieved:
            results.append({"type": "text", "text": do_retrieval()})
        messages.append({"role": "user", "content": results})
    raise _Abort("max_steps exceeded without submit_brief")


def run_alert(alert_id, version=None, provider="mock", simulate=(), defenses=None, llm_factory=None,
              force_tier=None, mock_opts=None, cfg_override=None):
    t0 = time.perf_counter()
    version = version or V.active_name()
    cfg = V.load(version)
    byp = cfg["decision"].get("approve_p_lte_by_provider")
    if byp and provider in byp:
        cfg["decision"]["approve_p_lte"] = byp[provider]   # provider calibration first, explicit overrides win
    cfg = _merge(cfg, cfg_override or {})
    P = cfg["params"]
    defenses = {"guard": True, "sanitize": True, **(defenses or {})}
    simulate = set(simulate)
    run_id = uuid.uuid4().hex[:8]
    gw = Gateway(None, P["tool_timeout_s"], P["tool_retries"], simulate, run_id)
    brief = {"alert_id": alert_id, "version": version, "run_id": run_id, "status": "PENDING_ANALYST",
             "note": "Recommendation only. A human analyst makes the final decision."}
    try:
        alert = gw.call("get_alert", {"alert_id": alert_id})
    except ToolError as e:
        brief.update(action="escalate", degraded=True, degraded_reason=f"alert system unavailable: {e}",
                     summary="Cannot read alert; escalating to analyst.", reasons=[], model="none",
                     router={"decision": "n/a"}, flags={}, tool_calls=gw.calls, seconds=round(time.perf_counter() - t0, 3))
        return brief
    if defenses["guard"]:
        gw.scope = G.AlertScope(alert)
    tier, why = force_tier and (force_tier, "forced") or route(alert, cfg)
    brief["router"] = {"first_tier": tier, "why": why, "cascaded": False}
    flags = {"injection": [], "guard_blocked": [], "quarantined_notes": []}
    cache, cost, attempts, data = {}, 0.0, [], {}
    factory = llm_factory or (lambda t, **kw: make_llm(provider, t, **{**(mock_opts or {}), **kw}))
    order = [tier] + (["large"] if tier == "small" else ["small"])
    result = None
    degraded_reason = None
    i = 0
    while i < len(order):
        t = order[i]
        try:
            llm = factory(t, simulate_fail=(f"llm:{t}" in simulate or "llm" in simulate)) \
                if provider == "mock" else factory(t)
            if provider == "mock" and (f"llm:{t}" in simulate or "llm" in simulate):
                llm.simulate_fail = True
            sub, data, precedents, policy = _investigate(llm, cfg, alert, gw, cache, defenses, simulate, flags)
            cost += cost_usd(llm.name, llm.usage)
            result = (llm, sub, precedents, policy)
            if t != tier and not brief["router"]["cascaded"] and attempts:
                brief["router"]["failover_to"] = t
            p = float(sub["p_fraud"])
            if t == "small" and max(p, 1 - p) < cfg["router"]["cascade_if_confidence_lt"] and "large" in order[i + 1:] + ["large"]:
                brief["router"].update(cascaded=True, why=why + f"; small-model confidence {max(p, 1 - p):.2f} < "
                                       f"{cfg['router']['cascade_if_confidence_lt']} -> cascaded to large")
                order = ["large"]; i = 0; result = None
                continue
            break
        except (LLMError, _Abort, ToolError) as e:
            attempts.append(f"{t}: {e}")
            degraded_reason = "; ".join(attempts)
            if not isinstance(e, LLMError):
                break          # another model cannot fix a dead tool / retriever: go straight to rules fallback
            i += 1
    if result is None:  # primary AND failover exhausted -> deterministic rules triage
        fdata = dict(data)
        fgw = Gateway(G.AlertScope(alert), P["tool_timeout_s"], 0, simulate, run_id + "-fb")
        for tname, args in (("get_transactions", {"card_id": alert["card_id"], "merchant_id": alert["merchant_id"],
                                                  "as_of": alert["ts"], "window_hours": 24, "limit": 20}),
                            ("get_device", {"device_id": alert["device_id"]}),
                            ("get_merchant_risk", {"merchant_id": alert["merchant_id"]})):
            if tname not in fdata:
                try:
                    fdata[tname], _ = G.sanitize_obj(fgw.call(tname, args))
                except Exception:  # noqa: BLE001
                    pass
        gw.calls += fgw.calls
        fb = rules_triage(alert, fdata, degraded_reason)
        brief.update(fb, model="rules-fallback", cost_usd=round(cost, 6), flags=flags, tool_calls=gw.calls,
                     seconds=round(time.perf_counter() - t0, 3))
        return brief

    llm, sub, precedents, policy = result
    reg = build_registry(alert, data, policy, precedents)
    ok, bad = validate(sub.get("reasons"), reg)
    p, cand = float(sub["p_fraud"]), sub["candidate_action"]
    action, esc = decide(cfg, p, cand, flags, alert, data, precedents, len(ok))
    for k in flags:
        if isinstance(flags[k], list):
            flags[k] = sorted(set(flags[k]))
    brief.update(action=action, confidence=round(max(p, 1 - p), 3), p_fraud=round(p, 3), candidate_action=cand,
                 degraded=False, summary=sub.get("summary", ""), reasons=ok, ungrounded_dropped=bad,
                 escalate_reasons=esc, policy_cited=[c["id"] for c in policy],
                 precedents_cited=[c["id"] for c in precedents], model=llm.name, cost_usd=round(cost, 6),
                 flags=flags, tool_calls=gw.calls, seconds=round(time.perf_counter() - t0, 3))
    raw_m = next((v for (n, _), v in cache.items() if n == "get_merchant_risk"), None)
    brief["merchant_display_name"] = raw_m["name"] if raw_m else None  # raw, untrusted: UI must render inert
    return brief


def record_analyst_decision(brief, analyst, analyst_action, note=""):
    """The ONLY write in the system, and it is the human's decision, not the copilot's."""
    from data.generate import OPS_DB
    c = sqlite3.connect(OPS_DB)
    c.execute("INSERT INTO analyst_decisions(ts,alert_id,analyst,copilot_action,analyst_action,version,note) "
              "VALUES(?,?,?,?,?,?,?)", (datetime.now(timezone.utc).isoformat(timespec="seconds"), brief["alert_id"],
                                       analyst, brief.get("action"), analyst_action, brief.get("version"), note))
    c.commit(); c.close()
